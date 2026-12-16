//! The egress policy as sbxd keeps it: one [`Policy`] in `policy.json`,
//! changed only through these methods, each change written atomically before
//! it takes effect.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sbx_policy::{Decision, Destination, Policy, PolicyError, Preset, Resource, Rule, Verdict};
use tracing::info;

use crate::daemon::{Error, Result};
use crate::store::{StoreError, write_json_atomic};

impl From<PolicyError> for Error {
    fn from(e: PolicyError) -> Self {
        match e {
            PolicyError::Invalid(m) => Error::Invalid(m),
            PolicyError::Conflict(m) => Error::Precondition(m),
        }
    }
}

/// The live policy. Each change swaps in a new [`Arc`], so a reader (the
/// gateways, on every DNS query and connection) takes a snapshot without
/// holding the lock.
#[derive(Debug)]
pub struct PolicyStore {
    path: PathBuf,
    policy: Mutex<Arc<Policy>>,
}

impl PolicyStore {
    pub fn load(path: &Path) -> std::result::Result<Self, StoreError> {
        let policy = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            policy: Mutex::new(Arc::new(policy)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Arc<Policy>> {
        self.policy.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn get(&self) -> Policy {
        Policy::clone(&self.lock())
    }

    /// Applies `f` to a copy, saves the copy, and only then makes it live: a
    /// change that fails, or cannot be saved, changes nothing.
    fn update<T>(&self, f: impl FnOnce(&mut Policy) -> Result<T>) -> Result<T> {
        let mut live = self.lock();
        let mut next = Policy::clone(&live);
        let out = f(&mut next)?;
        write_json_atomic(&self.path, &next)?;
        *live = Arc::new(next);
        Ok(out)
    }

    pub fn init(&self, preset: Preset) -> Result<Policy> {
        let p = self.update(|p| {
            if let Some(have) = p.preset {
                return Err(Error::Precondition(format!(
                    "the policy is already set up from {have}; `sbx policy reset` to start over"
                )));
            }
            *p = Policy::init(preset);
            Ok(p.clone())
        })?;
        info!(event = "policy.init", preset = %preset, rules = p.rules.len());
        Ok(p)
    }

    pub fn reset(&self) -> Result<Policy> {
        let p = self.update(|p| {
            *p = Policy::default();
            Ok(p.clone())
        })?;
        info!(event = "policy.reset");
        Ok(p)
    }

    /// Adds every rule or none.
    pub fn add(
        &self,
        decision: Decision,
        resources: &[Resource],
        sandbox: Option<String>,
    ) -> Result<Vec<Rule>> {
        if resources.is_empty() {
            return Err(Error::Invalid("name at least one resource".into()));
        }
        let rules = self.update(|p| {
            resources
                .iter()
                .map(|r| Ok(p.add(decision, r.clone(), sandbox.clone())?))
                .collect::<Result<Vec<_>>>()
        })?;
        for r in &rules {
            info!(event = "policy.rule.add", rule = %r.id, decision = %r.decision, resource = %r.resource, sandbox = r.sandbox.as_deref().unwrap_or(""));
        }
        Ok(rules)
    }

    pub fn remove_id(&self, id: &str) -> Result<Vec<Rule>> {
        let gone = self.update(|p| {
            p.remove_id(id)
                .map(|r| vec![r])
                .ok_or_else(|| Error::Invalid(format!("no rule with id {id:?}")))
        })?;
        log_removed(&gone);
        Ok(gone)
    }

    pub fn remove_resource(&self, resource: &Resource, sandbox: Option<&str>) -> Result<Vec<Rule>> {
        let gone = self.update(|p| {
            let gone = p.remove_resource(resource, sandbox);
            if gone.is_empty() {
                return Err(Error::Invalid(format!(
                    "no rule for {resource} in that scope (see `sbx policy ls`)"
                )));
            }
            Ok(gone)
        })?;
        log_removed(&gone);
        Ok(gone)
    }

    /// Drops a removed sandbox's own rules.
    pub fn remove_sandbox(&self, sandbox: &str) -> Result<()> {
        if !self
            .lock()
            .rules
            .iter()
            .any(|r| r.sandbox.as_deref() == Some(sandbox))
        {
            return Ok(());
        }
        let gone = self.update(|p| Ok(p.remove_sandbox(sandbox)))?;
        log_removed(&gone);
        Ok(())
    }

    pub fn check(&self, dest: &Destination, port: u16, sandbox: Option<&str>) -> Verdict {
        self.lock().check(dest, port, sandbox)
    }
}

impl sbx_gateway::PolicySource for PolicyStore {
    fn current(&self) -> Arc<Policy> {
        self.lock().clone()
    }
}

fn log_removed(rules: &[Rule]) {
    for r in rules {
        info!(event = "policy.rule.remove", rule = %r.id, decision = %r.decision, resource = %r.resource, sandbox = r.sandbox.as_deref().unwrap_or(""));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn res(s: &str) -> Resource {
        s.parse().unwrap()
    }

    #[test]
    fn persists_privately_and_reloads() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        let s = PolicyStore::load(&path).unwrap();
        assert!(!s.get().is_initialised());
        s.init(Preset::DenyAll).unwrap();
        s.add(Decision::Allow, &[res("a.com"), res("b.com:22")], None)
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let again = PolicyStore::load(&path).unwrap();
        assert_eq!(again.get(), s.get());
        assert_eq!(again.get().rules.len(), 2);
    }

    #[test]
    fn init_once_then_reset() {
        let t = tempfile::tempdir().unwrap();
        let s = PolicyStore::load(&t.path().join("p.json")).unwrap();
        s.init(Preset::Balanced).unwrap();
        assert!(matches!(
            s.init(Preset::AllowAll),
            Err(Error::Precondition(_))
        ));
        s.reset().unwrap();
        assert!(!s.get().is_initialised());
        s.init(Preset::AllowAll).unwrap();
    }

    #[test]
    fn a_failed_batch_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let s = PolicyStore::load(&t.path().join("p.json")).unwrap();
        s.init(Preset::DenyAll).unwrap();
        s.add(Decision::Deny, &[res("b.com")], None).unwrap();
        let before = s.get();
        let err = s
            .add(Decision::Allow, &[res("a.com"), res("b.com")], None)
            .unwrap_err();
        assert!(matches!(err, Error::Precondition(_)), "{err}");
        assert_eq!(s.get(), before);
    }

    #[test]
    fn removal() {
        let t = tempfile::tempdir().unwrap();
        let s = PolicyStore::load(&t.path().join("p.json")).unwrap();
        s.init(Preset::DenyAll).unwrap();
        let r = s.add(Decision::Allow, &[res("a.com")], None).unwrap();
        s.add(Decision::Allow, &[res("a.com")], Some("sb1".into()))
            .unwrap();
        assert!(s.remove_id("r999").is_err());
        assert_eq!(s.remove_id(&r[0].id).unwrap().len(), 1);
        assert!(s.remove_resource(&res("a.com"), None).is_err());
        s.remove_sandbox("sb1").unwrap();
        assert!(s.get().rules.is_empty());
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("p.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(PolicyStore::load(&path).is_err());
    }
}
