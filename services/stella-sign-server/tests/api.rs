//! End to end: real server on a random port, test PKI, HTTP client.

use std::path::Path;

use reqwest::multipart::{Form, Part};
use serde_json::Value;
use stella_sign_server::{clients, settings};

const KEY: &str = "stk_prueba_sga";
const KEY_LIMITED: &str = "stk_prueba_otro";

fn repo() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

struct Server {
    base: String,
    _dir: tempfile::TempDir,
}

/// Same telemetry as the binary (OTLP off): spans get OpenTelemetry trace ids.
fn telemetry(s: &settings::Settings) {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let mut cfg = s.telemetry.clone();
        cfg.log.level = "warn".into();
        cfg.log.format = sign_platform::LogFormat::Compact;
        std::mem::forget(sign_platform::telemetry::init(&cfg, "test", "0").unwrap());
    });
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let pki = repo().join("testdata/test/pki");
    std::fs::write(dir.path().join("pfx-pass"), "prueba123\n").unwrap();
    // Literal strings ('…'): Windows paths contain backslashes, which TOML basic strings treat as escapes.
    let toml = format!(
        r#"
[signing]
trust_anchors = ['{root}']
validation_online = false
default_certificate = "unsch"

[audit]
path = '{audit}'

[[certificates]]
id = "unsch"
pfx = '{pfx}'
password_file = '{pass}'

[[clients]]
id = "sga"
name = "Sistema de Gestión Académica"
key_sha256 = "{h1}"
certificates = ["unsch"]

[[clients]]
id = "otro"
name = "Otro sistema"
key_sha256 = "{h2}"
certificates = []
"#,
        root = pki.join("root-ca.pem").display(),
        audit = dir.path().join("audit.jsonl").display(),
        pfx = pki.join("fir.p12").display(),
        pass = dir.path().join("pfx-pass").display(),
        h1 = clients::hash_key(KEY),
        h2 = clients::hash_key(KEY_LIMITED),
    );
    let file = dir.path().join("test.toml");
    std::fs::write(&file, toml).unwrap();
    let sources = sign_platform::Sources {
        app: "nada".into(),
        defaults: settings::DEFAULTS,
        system: None,
        dir: dir.path().into(),
        env: None,
        file: Some(file),
        list_keys: vec![],
    };
    let s: settings::Settings = sources.load().unwrap();
    telemetry(&s);
    let (app, summary) = stella_sign_server::build(&s).unwrap();
    assert_eq!(summary.clients, 2);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: format!("http://{addr}"),
        _dir: dir,
    }
}

fn pdf() -> Vec<u8> {
    std::fs::read(repo().join("testdata/pdf/vertical.pdf")).unwrap()
}

fn form(pdf: Vec<u8>, options: &str) -> Form {
    Form::new()
        .part(
            "document",
            Part::bytes(pdf)
                .file_name("constancia de estudios.pdf")
                .mime_str("application/pdf")
                .unwrap(),
        )
        .text("options", options.to_string())
}

#[tokio::test]
async fn sign_then_validate() {
    let srv = start().await;
    let http = reqwest::Client::new();

    let info: Value = http
        .get(format!("{}/v1/info", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["mode"], "server");
    assert_eq!(info["features"]["watermark"], true);

    let fonts: Value = http
        .get(format!("{}/v1/fonts", srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = fonts
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "liberation-sans",
            "liberation-serif",
            "dejavu-sans-condensed",
            "roboto",
            "agency-fb"
        ]
    );
    assert_eq!(fonts[0]["default"], true);

    let certs: Value = http
        .get(format!("{}/v1/certificates", srv.base))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(certs[0]["id"], "unsch");

    // PDF response, with a W3C parent trace.
    let res = http
        .post(format!("{}/v1/sign", srv.base))
        .bearer_auth(KEY)
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .multipart(form(
            pdf(),
            r#"{"reason":"Constancia","role":"Jefe de Registro","placements":[{"page":"last"},{"page":1,"x":0.05,"y":0.05}]}"#,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/pdf");
    assert_eq!(res.headers()["x-signature-level"], "PAdES-B-B");
    assert_eq!(res.headers()["x-watermarked"], "true");
    assert_eq!(
        res.headers()["x-trace-id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert!(res.headers().contains_key("x-request-id"));
    let disposition = res.headers()["content-disposition"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        disposition.contains("constancia%20de%20estudios%5BF%5D.pdf"),
        "{disposition}"
    );
    let signed = res.bytes().await.unwrap().to_vec();
    std::fs::create_dir_all(repo().join("target/test-out")).unwrap();
    std::fs::write(repo().join("target/test-out/server-signed.pdf"), &signed).unwrap();

    let v: Value = http
        .post(format!("{}/v1/validate", srv.base))
        .header("x-api-key", KEY)
        .multipart(form(signed, ""))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["valid"], true, "{v:#}");
    assert_eq!(v["signatures"][0]["trusted"], true, "{v:#}");
    assert_eq!(v["signatures"][0]["reason"], "Constancia");

    // JSON response.
    let j: Value = http
        .post(format!("{}/v1/sign", srv.base))
        .bearer_auth(KEY)
        .header("accept", "application/json")
        .multipart(form(
            pdf(),
            r#"{"font":"dejavu-sans-condensed","font_size":8,"logo":false,"watermark":false}"#,
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j["watermarked"], false);
    assert_eq!(j["fields"][0], "FirmaDigital1");
    assert!(j["document"].as_str().unwrap().len() > 1000);
}

#[tokio::test]
async fn errors_are_problem_json() {
    let srv = start().await;
    let http = reqwest::Client::new();
    let call = |key: Option<&'static str>, options: &'static str, doc: Vec<u8>| {
        let mut req = http
            .post(format!("{}/v1/sign", srv.base))
            .multipart(form(doc, options));
        if let Some(k) = key {
            req = req.bearer_auth(k);
        }
        req.send()
    };

    let res = call(None, "", pdf()).await.unwrap();
    assert_eq!(res.status(), 401);
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    let p: Value = res.json().await.unwrap();
    assert_eq!(p["type"], "unauthorized");
    assert_eq!(p["trace_id"].as_str().unwrap().len(), 32);

    let res = call(Some(KEY_LIMITED), "", pdf()).await.unwrap();
    assert_eq!(res.status(), 403);

    let res = call(Some(KEY), r#"{"placements":[{"page":"todas"}]}"#, pdf())
        .await
        .unwrap();
    assert_eq!(res.status(), 400);

    let res = call(Some(KEY), r#"{"certificate":"rectorado"}"#, pdf())
        .await
        .unwrap();
    assert_eq!(res.status(), 403);

    let res = call(Some(KEY), "", b"no soy un pdf".to_vec())
        .await
        .unwrap();
    assert_eq!(res.status(), 422);
    let p: Value = res.json().await.unwrap();
    assert_eq!(p["type"], "unsupported_document");
}

/// Entries (name, data) of a ZIP with stored entries.
fn unzip(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let le16 = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]) as usize;
    let le32 = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    let mut o = 0;
    while bytes[o..].starts_with(b"PK\x03\x04") {
        let (size, name_len, extra) = (le32(o + 18), le16(o + 26), le16(o + 28));
        let name = String::from_utf8(bytes[o + 30..o + 30 + name_len].to_vec()).unwrap();
        let start = o + 30 + name_len + extra;
        out.push((name, bytes[start..start + size].to_vec()));
        o = start + size;
    }
    out
}

#[tokio::test]
async fn batch_returns_a_zip_with_manifest() {
    let srv = start().await;
    let http = reqwest::Client::new();
    let doc = |name: &str, bytes: Vec<u8>| {
        Part::bytes(bytes)
            .file_name(name.to_string())
            .mime_str("application/pdf")
            .unwrap()
    };
    let batch = || {
        Form::new()
            .part("documents", doc("constancia 1.pdf", pdf()))
            .part("documents", doc("constancia 2.pdf", pdf()))
            .part("documents", doc("roto.pdf", b"nada".to_vec()))
            .part("documents", doc("constancia 1.pdf", pdf()))
            .text("options", r#"{"reason":"Lote","font":"agency-fb"}"#)
    };
    let res = http
        .post(format!("{}/v1/sign/batch", srv.base))
        .bearer_auth(KEY)
        .multipart(batch())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/zip");
    assert_eq!(res.headers()["x-batch-signed"], "3");
    assert_eq!(res.headers()["x-batch-failed"], "1");
    let zip = res.bytes().await.unwrap().to_vec();
    std::fs::write(repo().join("target/test-out/batch.zip"), &zip).unwrap();
    let entries = unzip(&zip);
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "constancia 1[F].pdf",
            "constancia 2[F].pdf",
            "constancia 1[F] (2).pdf",
            "resultado.json"
        ]
    );
    let manifest: Value = serde_json::from_slice(&entries[3].1).unwrap();
    assert_eq!(
        (manifest["signed"].as_u64(), manifest["failed"].as_u64()),
        (Some(3), Some(1))
    );
    assert_eq!(manifest["documents"][2]["status"], "failed");
    assert_eq!(
        manifest["documents"][2]["error"]["type"],
        "unsupported_document"
    );
    assert_eq!(
        manifest["documents"][3]["signed_filename"],
        "constancia 1[F] (2).pdf"
    );
    assert!(manifest["documents"][0].get("document").is_none());

    let v: Value = http
        .post(format!("{}/v1/validate", srv.base))
        .bearer_auth(KEY)
        .multipart(form(entries[1].1.clone(), ""))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["valid"], true, "{v:#}");

    // JSON answer: base64 documents.
    let j: Value = http
        .post(format!("{}/v1/sign/batch", srv.base))
        .bearer_auth(KEY)
        .header("accept", "application/json")
        .multipart(batch())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j["signed"], 3);
    assert!(j["documents"][0]["document"].as_str().unwrap().len() > 1000);

    // Nothing signable: an error, not an empty ZIP.
    let res = http
        .post(format!("{}/v1/sign/batch", srv.base))
        .bearer_auth(KEY)
        .multipart(Form::new().part("documents", doc("x.pdf", b"nada".to_vec())))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 422);
    let p: Value = res.json().await.unwrap();
    assert_eq!(p["type"], "batch_failed");

    // Two documents to the single endpoint: pointed at the batch one.
    let res = http
        .post(format!("{}/v1/sign", srv.base))
        .bearer_auth(KEY)
        .multipart(
            Form::new()
                .part("document", doc("a.pdf", pdf()))
                .part("document", doc("b.pdf", pdf())),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
}
