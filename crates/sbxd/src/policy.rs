//! The egress policies as sbxd keeps them: one [`Policy`] in `policy.json`
//! (the custom policies, sandboxes' own rules, which policy each sandbox
//! uses and the default), changed only through these methods, each change
//! written atomically before it takes effect. An older file is migrated on
//! load and written back.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sbx_policy::{
    Decision, Destination, Policy, PolicyError, Preset, Resource, Rule, Scope, Verdict,
};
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
        let (mut policy, exists) = match std::fs::read(path) {
            Ok(bytes) => (serde_json::from_slice::<Policy>(&bytes)?, true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Policy::default(), false),
            Err(e) => return Err(e.into()),
        };
        if policy.migrate() && exists {
            write_json_atomic(path, &policy)?;
            info!(
                event = "policy.migrate",
                version = policy.version,
                default = policy.default.as_deref().unwrap_or("")
            );
        }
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
            if let Some(have) = &p.default {
                return Err(Error::Precondition(format!(
                    "the default policy is already {have}; change it with `sbx policy use NAME --default`, or `sbx policy reset` to start over"
                )));
            }
            p.set_default(&preset.to_string())?;
            Ok(p.clone())
        })?;
        info!(event = "policy.init", preset = %preset);
        Ok(p)
    }

    pub fn reset(&self) -> Result<Policy> {
        let p = self.update(|p| {
            p.reset();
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
        scope: &Scope,
    ) -> Result<Vec<Rule>> {
        if resources.is_empty() {
            return Err(Error::Invalid("name at least one resource".into()));
        }
        let rules = self.update(|p| {
            resources
                .iter()
                .map(|r| Ok(p.add(decision, r.clone(), scope)?))
                .collect::<Result<Vec<_>>>()
        })?;
        for r in &rules {
            info!(event = "policy.rule.add", rule = %r.id, decision = %r.decision, resource = %r.resource, policy = r.policy.as_deref().unwrap_or(""), sandbox = r.sandbox.as_deref().unwrap_or(""));
        }
        Ok(rules)
    }

    pub fn remove_id(&self, id: &str) -> Result<Vec<Rule>> {
        let gone = self.update(|p| Ok(vec![p.remove_id(id)?]))?;
        log_removed(&gone);
        Ok(gone)
    }

    pub fn remove_resource(&self, resource: &Resource, scope: &Scope) -> Result<Vec<Rule>> {
        let gone = self.update(|p| {
            let gone = p.remove_resource(resource, scope)?;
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

    /// Drops a removed sandbox's own rules and which policy it used.
    pub fn remove_sandbox(&self, sandbox: &str) -> Result<()> {
        {
            let live = self.lock();
            if !live.assigned.contains_key(sandbox)
                && !live
                    .rules
                    .iter()
                    .any(|r| r.sandbox.as_deref() == Some(sandbox))
            {
                return Ok(());
            }
        }
        let gone = self.update(|p| Ok(p.remove_sandbox(sandbox)))?;
        log_removed(&gone);
        Ok(())
    }

    /// A new custom policy, copied from `from`.
    pub fn create(&self, name: &str, from: &str) -> Result<()> {
        self.update(|p| Ok(p.create(name, from)?))?;
        info!(event = "policy.create", policy = name, from);
        Ok(())
    }

    /// Deletes a custom policy no sandbox uses. `names` turns a sandbox id
    /// into its name for the refusal.
    pub fn delete(&self, name: &str, names: impl Fn(&str) -> String) -> Result<()> {
        self.update(|p| {
            let users: Vec<String> = p.users(name).map(&names).collect();
            if !users.is_empty() {
                return Err(Error::Precondition(format!(
                    "{name} is used by {}; give them another policy first (sbx policy use NAME --sandbox X)",
                    users.join(", ")
                )));
            }
            Ok(p.delete(name)?)
        })?;
        info!(event = "policy.delete", policy = name);
        Ok(())
    }

    /// Gives `sandbox` the policy `name`; from the next connection on.
    pub fn assign(&self, sandbox: &str, name: &str) -> Result<()> {
        let before = self.update(|p| {
            let before = p.policy_of(Some(sandbox)).map(str::to_owned);
            p.assign(sandbox, name)?;
            Ok(before)
        })?;
        info!(
            event = "policy.use",
            sandbox,
            policy = name,
            before = before.as_deref().unwrap_or("")
        );
        Ok(())
    }

    pub fn set_default(&self, name: &str) -> Result<()> {
        self.update(|p| Ok(p.set_default(name)?))?;
        info!(event = "policy.default", policy = name);
        Ok(())
    }

    /// The policy `sandbox` uses (`None`: the default), if any.
    pub fn policy_of(&self, sandbox: Option<&str>) -> Option<String> {
        self.lock().policy_of(sandbox).map(str::to_owned)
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
        info!(event = "policy.rule.remove", rule = %r.id, decision = %r.decision, resource = %r.resource, policy = r.policy.as_deref().unwrap_or(""), sandbox = r.sandbox.as_deref().unwrap_or(""));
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

    /// A store whose default is a custom copy of `preset`, so the default
    /// can be edited.
    fn editable(path: &Path, preset: Preset) -> PolicyStore {
        let s = PolicyStore::load(path).unwrap();
        s.create("mine", &preset.to_string()).unwrap();
        s.set_default("mine").unwrap();
        s
    }

    #[test]
    fn persists_privately_and_reloads() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("policy.json");
        let s = PolicyStore::load(&path).unwrap();
        assert!(!s.get().is_initialised());
        s.init(Preset::DenyAll).unwrap();
        // A built-in default is read-only.
        assert!(matches!(
            s.add(Decision::Allow, &[res("a.com")], &Scope::Default),
            Err(Error::Invalid(m)) if m.contains("built-in")
        ));
        s.create("mine", "deny-all").unwrap();
        s.set_default("mine").unwrap();
        s.add(
            Decision::Allow,
            &[res("a.com"), res("b.com:22")],
            &Scope::Default,
        )
        .unwrap();
        s.assign("sb1", "deny-all").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let again = PolicyStore::load(&path).unwrap();
        assert_eq!(again.get(), s.get());
        assert_eq!(again.get().rules.len(), 2);
        assert_eq!(again.policy_of(Some("sb1")).as_deref(), Some("deny-all"));
        assert_eq!(again.policy_of(Some("other")).as_deref(), Some("mine"));
    }

    #[test]
    fn init_once_then_reset_keeps_custom_policies() {
        let t = tempfile::tempdir().unwrap();
        let s = PolicyStore::load(&t.path().join("p.json")).unwrap();
        s.init(Preset::Balanced).unwrap();
        assert!(matches!(
            s.init(Preset::AllowAll),
            Err(Error::Precondition(_))
        ));
        s.create("mine", "balanced").unwrap();
        s.assign("sb1", "mine").unwrap();
        s.reset().unwrap();
        assert!(!s.get().is_initialised());
        assert_eq!(s.policy_of(Some("sb1")), None, "assignments go too");
        assert!(s.get().exists("mine"));
        s.init(Preset::AllowAll).unwrap();
    }

    #[test]
    fn a_failed_batch_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let s = editable(&t.path().join("p.json"), Preset::DenyAll);
        s.add(Decision::Deny, &[res("b.com")], &Scope::Default)
            .unwrap();
        let before = s.get();
        let err = s
            .add(
                Decision::Allow,
                &[res("a.com"), res("b.com")],
                &Scope::Default,
            )
            .unwrap_err();
        assert!(matches!(err, Error::Precondition(_)), "{err}");
        assert_eq!(s.get(), before);
        // Failed policy operations too.
        assert!(s.create("BAD", "balanced").is_err());
        assert!(s.create("other", "nope").is_err());
        assert!(s.assign("sb1", "nope").is_err());
        assert!(s.set_default("nope").is_err());
        assert_eq!(s.get(), before);
    }

    #[test]
    fn removal() {
        let t = tempfile::tempdir().unwrap();
        let s = editable(&t.path().join("p.json"), Preset::DenyAll);
        let r = s
            .add(Decision::Allow, &[res("a.com")], &Scope::Default)
            .unwrap();
        s.add(
            Decision::Allow,
            &[res("a.com")],
            &Scope::Sandbox("sb1".into()),
        )
        .unwrap();
        assert!(s.remove_id("r999").is_err());
        assert!(s.remove_id("balanced:1").is_err(), "built-in rules stay");
        assert_eq!(s.remove_id(&r[0].id).unwrap().len(), 1);
        assert!(s.remove_resource(&res("a.com"), &Scope::Default).is_err());
        s.assign("sb1", "deny-all").unwrap();
        s.remove_sandbox("sb1").unwrap();
        assert!(s.get().rules.is_empty());
        assert_eq!(
            s.policy_of(Some("sb1")).as_deref(),
            Some("mine"),
            "its assignment went with it"
        );
    }

    #[test]
    fn delete_is_refused_while_in_use_and_names_the_users() {
        let t = tempfile::tempdir().unwrap();
        let s = editable(&t.path().join("p.json"), Preset::Balanced);
        s.create("spare", "mine").unwrap();
        s.assign("sb1", "spare").unwrap();
        let err = s
            .delete("spare", |id| format!("name-of-{id}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("name-of-sb1"), "{err}");
        assert!(s.delete("mine", str::to_owned).is_err(), "the default");
        assert!(s.delete("balanced", str::to_owned).is_err(), "built-in");
        s.assign("sb1", "balanced").unwrap();
        s.delete("spare", str::to_owned).unwrap();
        assert!(!s.get().exists("spare"));
    }

    #[test]
    fn an_old_file_is_migrated_and_written_back() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("p.json");
        std::fs::write(
            &path,
            br#"{"preset":"deny-all","rules":[{"id":"r1","decision":"allow","resource":"a.com","origin":"added"}],"next_id":2}"#,
        )
        .unwrap();
        let s = PolicyStore::load(&path).unwrap();
        assert_eq!(s.policy_of(None).as_deref(), Some("custom"));
        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk["version"], sbx_policy::VERSION);
        assert_eq!(on_disk["default"], "custom");
        assert!(on_disk.get("preset").is_none(), "{on_disk}");
        // Loading again changes nothing.
        let before = std::fs::read(&path).unwrap();
        PolicyStore::load(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("p.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(PolicyStore::load(&path).is_err());
    }
}
