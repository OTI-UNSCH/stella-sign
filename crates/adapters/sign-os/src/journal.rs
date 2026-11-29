//! Audit log as JSON Lines: one object per signature attempt, append-only.

use std::path::PathBuf;

use serde_json::json;
use sign_domain::model::AuditEntry;
use sign_domain::ports::{AuditLog, BoxFuture};
use sign_domain::{DomainError, Result};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

/// Appends to `path`; the mutex keeps concurrent lines from interleaving.
pub struct JsonlAuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl JsonlAuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }
}

pub fn line(e: &AuditEntry) -> String {
    let time = jiff::Timestamp::from_second(e.time)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let mut s = json!({
        "time": time,
        "caller": e.caller,
        "certificate_id": e.certificate_id,
        "filename": e.filename,
        "success": e.success,
        "error": e.error,
        "cert_subject": e.cert_subject,
        "cert_serial": e.cert_serial,
        "pages": e.pages,
        "sha256": e.sha256,
        "trace_id": e.trace_id,
    })
    .to_string();
    s.push('\n');
    s
}

impl AuditLog for JsonlAuditLog {
    fn record(&self, entry: AuditEntry) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let io = |e: std::io::Error| DomainError::internal(format!("auditoría: {e}"));
            let _guard = self.lock.lock().await;
            if let Some(dir) = self.path.parent() {
                tokio::fs::create_dir_all(dir).await.map_err(io)?;
            }
            let mut f = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .await
                .map_err(io)?;
            f.write_all(line(&entry).as_bytes()).await.map_err(io)?;
            f.flush().await.map_err(io)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn appends_valid_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log = JsonlAuditLog::new(dir.path().join("audit/signatures.jsonl"));
        let e = AuditEntry {
            time: 1_778_100_837,
            caller: "sga".into(),
            filename: "o\"ficio\n.pdf".into(),
            success: true,
            pages: 2,
            ..Default::default()
        };
        log.record(e.clone()).await.unwrap();
        log.record(e).await.unwrap();
        let text = std::fs::read_to_string(&log.path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["filename"], "o\"ficio\n.pdf");
        assert_eq!(lines[0]["pages"], 2);
        assert!(
            lines[0]["time"]
                .as_str()
                .unwrap()
                .starts_with("2026-05-06T")
        );
    }
}
