//! API clients from the configuration; keys are compared by SHA-256 hash in constant time.

use sha2::{Digest, Sha256};
use sign_domain::model::ApiClient;
use sign_domain::ports::ClientDirectory;

use crate::settings::Client;

struct Entry {
    hash: [u8; 32],
    client: ApiClient,
}

pub struct ConfigClients {
    entries: Vec<Entry>,
}

/// SHA-256 hex of an API key (what goes in `key_sha256`).
pub fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// New random API key: `stk_` + 32 bytes in base64url.
pub fn generate_key() -> Result<String, String> {
    use base64::Engine as _;
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| format!("aleatoriedad del sistema: {e}"))?;
    Ok(format!(
        "stk_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
    ))
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl ConfigClients {
    /// Fails on duplicate ids/keys or hashes that are not 64 hex chars.
    pub fn new(clients: &[Client], known_certificates: &[String]) -> Result<Self, String> {
        let mut entries: Vec<Entry> = Vec::new();
        for c in clients.iter().filter(|c| c.enabled) {
            let raw = hex::decode(c.key_sha256.trim())
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .ok_or_else(|| {
                    format!(
                        "cliente '{}': key_sha256 debe ser SHA-256 en hex (64 caracteres)",
                        c.id
                    )
                })?;
            if entries.iter().any(|e| e.client.id == c.id) {
                return Err(format!("cliente '{}' repetido", c.id));
            }
            if entries.iter().any(|e| e.hash == raw) {
                return Err(format!(
                    "cliente '{}': la API key ya la usa otro cliente",
                    c.id
                ));
            }
            if let Some(unknown) = c
                .certificates
                .iter()
                .find(|id| *id != "*" && !known_certificates.contains(id))
            {
                return Err(format!(
                    "cliente '{}': el certificado '{unknown}' no está en [[certificates]]",
                    c.id
                ));
            }
            entries.push(Entry {
                hash: raw,
                client: ApiClient {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    certificates: c.certificates.clone(),
                },
            });
        }
        Ok(Self { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl ClientDirectory for ConfigClients {
    fn authenticate(&self, api_key: &str) -> Option<ApiClient> {
        let hash: [u8; 32] = Sha256::digest(api_key.as_bytes()).into();
        // Compare against every entry so timing does not depend on which one matches.
        let mut found = None;
        for e in &self.entries {
            if constant_time_eq(&e.hash, &hash) {
                found = Some(e.client.clone());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(id: &str, key: &str, certs: &[&str]) -> Client {
        Client {
            id: id.into(),
            name: id.to_uppercase(),
            key_sha256: hash_key(key),
            certificates: certs.iter().map(|c| c.to_string()).collect(),
            enabled: true,
        }
    }

    #[test]
    fn authenticates_by_hash() {
        let known = vec!["unsch".to_string()];
        let dir = ConfigClients::new(
            &[client("sga", "k1", &["unsch"]), client("web", "k2", &["*"])],
            &known,
        )
        .unwrap();
        assert_eq!(dir.authenticate("k1").unwrap().id, "sga");
        assert_eq!(dir.authenticate("k2").unwrap().id, "web");
        assert!(dir.authenticate("k3").is_none());
    }

    #[test]
    fn rejects_bad_config() {
        let known = vec!["unsch".to_string()];
        assert!(
            ConfigClients::new(&[client("a", "k", &[]), client("a", "j", &[])], &known).is_err()
        );
        assert!(
            ConfigClients::new(&[client("a", "k", &[]), client("b", "k", &[])], &known).is_err()
        );
        assert!(ConfigClients::new(&[client("a", "k", &["otro"])], &known).is_err());
        let mut bad = client("a", "k", &[]);
        bad.key_sha256 = "xyz".into();
        assert!(ConfigClients::new(&[bad], &known).is_err());
        let mut off = client("a", "k", &[]);
        off.enabled = false;
        assert_eq!(ConfigClients::new(&[off], &known).unwrap().len(), 0);
    }

    #[test]
    fn generated_keys_are_unique() {
        let (a, b) = (generate_key().unwrap(), generate_key().unwrap());
        assert!(a.starts_with("stk_") && a.len() > 40 && a != b);
    }
}
