//! sbx-api's audit log: who asked for what. Each tenant's sbxd audits what
//! it does in its own chain; this one, hash-chained the same way
//! (`sbx-audit`), records the person behind each change made through the
//! web (verified email, tenant, call, target, outcome) and every admin and
//! provisioning action. Secret values never reach it: targets are names.

use std::path::Path;

use sbx_audit::{AuditLog, Event};
use sbx_web::{ApiError, Call, Principal};
use serde_json::{Map, Value, json};
use tracing::warn;

#[derive(Debug)]
pub struct Audit(AuditLog);

impl Audit {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        Ok(Self(AuditLog::open(dir)?))
    }

    fn append(&self, kind: &str, fields: Map<String, Value>) {
        if let Err(e) = self.0.append(Event {
            kind: kind.to_owned(),
            level: "INFO".to_owned(),
            target: "sbx_api".to_owned(),
            fields,
        }) {
            // Never fail the request over it, but say so loudly.
            warn!(event = "audit.append_failed", error = %e);
        }
    }

    /// A call made through the web API.
    pub fn call(&self, p: &Principal, call: Call, target: &str, outcome: Result<(), &ApiError>) {
        let mut f = Map::new();
        f.insert("email".into(), json!(p.email));
        f.insert("tenant".into(), json!(p.tenant));
        f.insert("call".into(), json!(call.to_string()));
        f.insert("target".into(), json!(target));
        f.insert("ok".into(), json!(outcome.is_ok()));
        if let Err(e) = outcome {
            f.insert("error".into(), json!(e.code));
        }
        self.append("api.call", f);
    }

    /// An admin's (or the host CLI's) change to a tenant.
    pub fn admin(&self, by: &str, action: &str, tenant: &str, detail: Value) {
        let mut f = Map::new();
        f.insert("by".into(), json!(by));
        f.insert("action".into(), json!(action));
        f.insert("tenant".into(), json!(tenant));
        f.insert("detail".into(), detail);
        self.append("api.admin", f);
    }

    pub fn shutdown(&self) {
        self.0.shutdown();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn records_who_did_what_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::open(dir.path()).unwrap();
        let p = Principal {
            id: "pat@example.com".into(),
            email: Some("pat@example.com".into()),
            tenant: Some("t1".into()),
            admin: false,
            suspended: false,
        };
        let call = Call {
            service: "Secrets",
            method: "Set",
            mutates: true,
        };
        a.call(&p, call, "anthropic", Ok(()));
        a.call(&p, call, "anthropic", Err(&ApiError::bad_request("no")));
        a.admin("admin@example.com", "quota", "t1", json!({"maxRunning": 3}));
        a.shutdown();
        let report = sbx_audit::verify(dir.path()).unwrap();
        assert!(format!("{report:?}").contains('3'), "{report:?}");
        let text: String = sbx_audit::files(dir.path())
            .unwrap()
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect();
        assert!(text.contains("\"email\":\"pat@example.com\""));
        assert!(text.contains("\"call\":\"Secrets.Set\""));
        assert!(text.contains("\"error\":\"INVALID_ARGUMENT\""));
        assert!(text.contains("\"action\":\"quota\""));
    }
}
