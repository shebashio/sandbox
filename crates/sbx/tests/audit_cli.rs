//! `sbx audit verify` against logs written by `sbx-audit`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use sbx_audit::{AuditLog, CURRENT, Event};

fn write_log(home: &Path, n: u64) {
    let log = AuditLog::open(&home.join("audit")).unwrap();
    for i in 0..n {
        let mut fields = serde_json::Map::new();
        fields.insert("n".to_owned(), i.into());
        log.append(Event::internal("sandbox.exec", fields)).unwrap();
    }
}

fn verify(home: &Path, json: bool) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbx"));
    cmd.arg("--home").arg(home).args(["audit", "verify"]);
    if json {
        cmd.arg("--json");
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn an_intact_log_verifies() {
    let home = tempfile::tempdir().unwrap();
    write_log(home.path(), 3);
    let (code, out, _) = verify(home.path(), false);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("audit log intact: 3 events (seq 1-3) in 1 file\n"),
        "{out}"
    );
    let (code, out, _) = verify(home.path(), true);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (v["ok"].as_bool(), v["records"].as_u64()),
        (Some(true), Some(3))
    );
}

#[test]
fn a_tampered_log_fails_with_its_location() {
    let home = tempfile::tempdir().unwrap();
    write_log(home.path(), 3);
    let file = home.path().join("audit").join(CURRENT);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("\"n\":1", "\"n\":9", 1)).unwrap();
    let (code, _, err) = verify(home.path(), false);
    assert_eq!(code, 1);
    assert!(err.contains("audit.jsonl:2: hash mismatch"), "{err}");
    let (code, out, _) = verify(home.path(), true);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["line"], 2);
}

#[test]
fn no_log_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let (code, _, err) = verify(home.path(), false);
    assert_eq!(code, 1);
    assert!(err.contains("no audit log"), "{err}");
}
