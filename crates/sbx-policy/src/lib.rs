//! Egress policy for SHE BASH Sandbox, modelled on Docker Sandboxes: deny by
//! default, named policies of allow/deny rules, and rules for one sandbox on
//! top.
//!
//! - **Named policies.** The built-ins (`allow-all`, `balanced`, `deny-all`,
//!   from [`Preset`]) are read-only; a custom policy starts as a copy of
//!   another and is edited freely. Each sandbox uses one: the one it was
//!   given ([`Policy::assign`]), else the default.
//! - **Deny beats allow**, from any scope: a policy's deny cannot be lifted
//!   by a sandbox's allow, nor the other way round.
//! - **Hard denies** ([`net::hard_deny`], and `localhost`) hold under every
//!   policy, `allow-all` included: a sandbox never reaches the host, its LAN
//!   or cloud metadata.
//! - No policy at all means no network: [`Policy::check`] denies everything
//!   until a preset is chosen.
//! - A name is checked twice: as the sandbox asked for it ([`Policy::check`]),
//!   then each address the host resolves it to ([`Policy::check_resolved`]),
//!   so DNS rebinding cannot turn an allowed name into a private address.
//! - The host itself is reachable only on ports an allow rule names exactly
//!   as `localhost:PORT` ([`Policy::check_host_loopback`]); `**` never covers
//!   it.
//!
//! This crate does no I/O. sbxd stores a [`Policy`] and asks it about each
//! connection and each DNS name.

#![forbid(unsafe_code)]

pub mod net;
pub mod presets;
pub mod resource;

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub use net::{Cidr, hard_deny};
pub use presets::Preset;
pub use resource::{Destination, HostPattern, Resource, Target};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

/// Where a rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Part of the preset.
    Default,
    /// Added by a person (`sbx policy allow|deny`).
    Added,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Default => "default",
            Self::Added => "added",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub decision: Decision,
    pub resource: Resource,
    /// The sandbox id this rule is limited to: a rule of that sandbox's own,
    /// on top of its policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// The named policy this rule belongs to; `None` for a sandbox's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub origin: Origin,
}

/// Where a rule is added or removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The default policy.
    Default,
    /// A named policy.
    Policy(String),
    /// One sandbox's own rules, on top of its policy.
    Sandbox(String),
}

/// A custom policy: what it was copied from. Its rules are in
/// [`Policy::rules`], tagged with its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomPolicy {
    pub from: String,
}

/// The file format this crate writes; older files are migrated on load.
pub const VERSION: u32 = 1;

/// The rules of a built-in policy, made once: ids `balanced:1` and so on,
/// stable across runs so the connection log can name them.
fn builtin_rules(preset: Preset) -> &'static [Rule] {
    static RULES: [OnceLock<Vec<Rule>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    let i = Preset::ALL.iter().position(|p| *p == preset).unwrap_or(0);
    RULES[i].get_or_init(|| {
        preset
            .rules()
            .into_iter()
            .enumerate()
            .map(|(n, resource)| Rule {
                id: format!("{preset}:{}", n + 1),
                decision: Decision::Allow,
                resource,
                sandbox: None,
                policy: Some(preset.to_string()),
                origin: Origin::Default,
            })
            .collect()
    })
}

/// Whether `name` is a built-in policy.
pub fn is_builtin(name: &str) -> bool {
    Preset::from_str(name).is_ok()
}

/// A custom policy's name: lowercase letters, digits and dashes, 1–32
/// characters, starting with a letter or digit, and not a built-in's.
pub fn validate_name(name: &str) -> Result<(), PolicyError> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-');
    if !ok {
        return Err(PolicyError::Invalid(format!(
            "{name:?} is not a policy name: use 1-32 lowercase letters, digits and dashes"
        )));
    }
    if is_builtin(name) {
        return Err(PolicyError::Conflict(format!(
            "{name} is a built-in policy; pick another name"
        )));
    }
    Ok(())
}

fn builtin_refusal(name: &str) -> PolicyError {
    PolicyError::Invalid(format!(
        "{name} is built-in and cannot change; copy it first: sbx policy create NAME --from {name}"
    ))
}

/// The answer for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    /// The rule that decided it, if one did.
    pub rule: Option<Rule>,
    pub reason: String,
}

impl Verdict {
    fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            rule: None,
            reason: reason.into(),
        }
    }
}

/// Everything sbxd keeps about egress: the custom policies and their rules,
/// sandboxes' own rules, which policy each sandbox uses, and the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub version: u32,
    /// The policy a sandbox uses when it was given none; `None` until one is
    /// chosen, and then sandboxes without one have no network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub custom: BTreeMap<String, CustomPolicy>,
    /// Sandbox id to the policy it uses.
    #[serde(default)]
    pub assigned: BTreeMap<String, String>,
    /// Custom policies' rules and sandboxes' own rules; built-in rules are
    /// never stored.
    pub rules: Vec<Rule>,
    #[serde(default)]
    next_id: u64,
    /// Version 0 only: the one policy's preset. [`Policy::migrate`] moves it.
    #[serde(default, rename = "preset", skip_serializing)]
    legacy_preset: Option<Preset>,
}

/// Names that always mean the machine itself.
fn is_localhost(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

impl Policy {
    /// A policy whose default is the built-in `preset`.
    pub fn init(preset: Preset) -> Self {
        Self {
            version: VERSION,
            default: Some(preset.to_string()),
            ..Self::default()
        }
    }

    /// Whether a default policy has been chosen.
    pub fn is_initialised(&self) -> bool {
        self.default.is_some()
    }

    /// Whether a policy called `name` exists.
    pub fn exists(&self, name: &str) -> bool {
        is_builtin(name) || self.custom.contains_key(name)
    }

    /// The policy `sandbox` uses (`None`: the default), if any.
    pub fn policy_of(&self, sandbox: Option<&str>) -> Option<&str> {
        sandbox
            .and_then(|s| self.assigned.get(s))
            .or(self.default.as_ref())
            .map(String::as_str)
    }

    /// The sandboxes given `name` explicitly.
    pub fn users<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.assigned
            .iter()
            .filter(move |(_, p)| p.as_str() == name)
            .map(|(s, _)| s.as_str())
    }

    /// The names of every policy: the built-ins, then the custom ones.
    pub fn names(&self) -> Vec<String> {
        Preset::ALL
            .iter()
            .map(ToString::to_string)
            .chain(self.custom.keys().cloned())
            .collect()
    }

    /// A named policy's rules; none for a name that does not exist.
    pub fn rules_of<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Rule> {
        let builtin = Preset::from_str(name).map_or(&[][..], builtin_rules);
        builtin.iter().chain(
            self.rules
                .iter()
                .filter(move |r| r.policy.as_deref() == Some(name)),
        )
    }

    /// Brings a file from an older version up to [`VERSION`], keeping every
    /// verdict as it was. Version 0 had one policy: its preset's rules
    /// (origin default, maybe edited) and added rules for every sandbox or
    /// one. Unchanged, that is the built-in; changed, it becomes the custom
    /// policy `custom`. Returns whether anything changed.
    pub fn migrate(&mut self) -> bool {
        if self.version >= VERSION {
            return false;
        }
        self.version = VERSION;
        let Some(preset) = self.legacy_preset.take() else {
            return true;
        };
        let global: Vec<&Rule> = self.rules.iter().filter(|r| r.sandbox.is_none()).collect();
        let untouched = global.len() == preset.rules().len()
            && global.iter().zip(preset.rules()).all(|(r, res)| {
                r.origin == Origin::Default && r.decision == Decision::Allow && r.resource == res
            });
        if untouched {
            self.rules.retain(|r| r.sandbox.is_some());
            self.default = Some(preset.to_string());
        } else {
            let name = "custom".to_owned();
            for r in self.rules.iter_mut().filter(|r| r.sandbox.is_none()) {
                r.policy = Some(name.clone());
            }
            self.custom.insert(
                name.clone(),
                CustomPolicy {
                    from: preset.to_string(),
                },
            );
            self.default = Some(name);
        }
        true
    }

    fn push(
        &mut self,
        decision: Decision,
        resource: Resource,
        sandbox: Option<String>,
        policy: Option<String>,
        origin: Origin,
    ) -> Rule {
        self.next_id += 1;
        let rule = Rule {
            id: format!("r{}", self.next_id),
            decision,
            resource,
            sandbox,
            policy,
            origin,
        };
        self.rules.push(rule.clone());
        rule
    }

    /// A custom policy that can be written to, from `scope`: (policy name,
    /// sandbox id) for a new rule.
    fn writable(&self, scope: &Scope) -> Result<(Option<String>, Option<String>), PolicyError> {
        let named = |name: &str| {
            if is_builtin(name) {
                Err(builtin_refusal(name))
            } else if self.custom.contains_key(name) {
                Ok((Some(name.to_owned()), None))
            } else {
                Err(PolicyError::Invalid(format!("no policy called {name}")))
            }
        };
        match scope {
            Scope::Default => match &self.default {
                Some(d) => named(d),
                None => Err(PolicyError::Invalid(
                    "no egress policy yet; run `sbx policy init <preset>` first".into(),
                )),
            },
            Scope::Policy(name) => named(name),
            Scope::Sandbox(id) => {
                if self.policy_of(Some(id)).is_none() {
                    return Err(PolicyError::Invalid(
                        "no egress policy yet; run `sbx policy init <preset>` first".into(),
                    ));
                }
                Ok((None, Some(id.clone())))
            }
        }
    }

    /// A deny can mask an allow in the same scope. Keep both IDs so the
    /// deny can be removed independently. Never add a new allow behind a
    /// deny: it would silently grant access when that deny was removed.
    pub fn add(
        &mut self,
        decision: Decision,
        resource: Resource,
        scope: &Scope,
    ) -> Result<Rule, PolicyError> {
        let (policy, sandbox) = self.writable(scope)?;
        let same = |r: &&Rule| r.resource == resource && r.sandbox == sandbox && r.policy == policy;
        for r in self.rules.iter().filter(same) {
            if r.decision == decision {
                return Ok(r.clone());
            }
            if decision == Decision::Deny {
                continue;
            }
            return Err(PolicyError::Conflict(format!(
                "{} {} already exists as rule {}; remove it first (sbx policy rm network --id {})",
                r.decision, r.resource, r.id, r.id
            )));
        }
        Ok(self.push(decision, resource, sandbox, policy, Origin::Added))
    }

    /// Removes the rule with `id`. Built-in rules refuse.
    pub fn remove_id(&mut self, id: &str) -> Result<Rule, PolicyError> {
        if let Some((name, _)) = id.split_once(':')
            && is_builtin(name)
        {
            return Err(builtin_refusal(name));
        }
        let i = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| PolicyError::Invalid(format!("no rule {id}")))?;
        Ok(self.rules.remove(i))
    }

    /// Removes every rule for `resource` in `scope`.
    pub fn remove_resource(
        &mut self,
        resource: &Resource,
        scope: &Scope,
    ) -> Result<Vec<Rule>, PolicyError> {
        let (policy, sandbox) = self.writable(scope)?;
        Ok(self.remove_where(|r| {
            &r.resource == resource && r.sandbox == sandbox && r.policy == policy
        }))
    }

    /// Forgets a sandbox: its own rules and which policy it used.
    pub fn remove_sandbox(&mut self, sandbox: &str) -> Vec<Rule> {
        self.assigned.remove(sandbox);
        self.remove_where(|r| r.sandbox.as_deref() == Some(sandbox))
    }

    /// A new custom policy `name`, a copy of every rule `from` has now.
    pub fn create(&mut self, name: &str, from: &str) -> Result<(), PolicyError> {
        validate_name(name)?;
        if self.custom.contains_key(name) {
            return Err(PolicyError::Conflict(format!(
                "a policy called {name} exists"
            )));
        }
        if !self.exists(from) {
            return Err(PolicyError::Invalid(format!("no policy called {from}")));
        }
        let copied: Vec<Rule> = self.rules_of(from).cloned().collect();
        for r in copied {
            self.push(
                r.decision,
                r.resource,
                None,
                Some(name.to_owned()),
                r.origin,
            );
        }
        self.custom.insert(
            name.to_owned(),
            CustomPolicy {
                from: from.to_owned(),
            },
        );
        Ok(())
    }

    /// Deletes the custom policy `name`, unless it is the default or a
    /// sandbox uses it.
    pub fn delete(&mut self, name: &str) -> Result<(), PolicyError> {
        if is_builtin(name) {
            return Err(PolicyError::Invalid(format!("{name} is built-in")));
        }
        if !self.custom.contains_key(name) {
            return Err(PolicyError::Invalid(format!("no policy called {name}")));
        }
        if self.default.as_deref() == Some(name) {
            return Err(PolicyError::Conflict(format!(
                "{name} is the default; make another the default first (sbx policy use NAME --default)"
            )));
        }
        let users = self.users(name).count();
        if users > 0 {
            return Err(PolicyError::Conflict(format!(
                "{name} is used by {users} sandbox(es); give them another first"
            )));
        }
        self.custom.remove(name);
        self.remove_where(|r| r.policy.as_deref() == Some(name));
        Ok(())
    }

    /// Gives `sandbox` the policy `name`.
    pub fn assign(&mut self, sandbox: &str, name: &str) -> Result<(), PolicyError> {
        if !self.exists(name) {
            return Err(PolicyError::Invalid(format!("no policy called {name}")));
        }
        self.assigned.insert(sandbox.to_owned(), name.to_owned());
        Ok(())
    }

    /// Makes `name` the default.
    pub fn set_default(&mut self, name: &str) -> Result<(), PolicyError> {
        if !self.exists(name) {
            return Err(PolicyError::Invalid(format!("no policy called {name}")));
        }
        self.default = Some(name.to_owned());
        Ok(())
    }

    /// Back to no network: no default, no sandbox given a policy, no
    /// sandbox rules. Custom policies are kept.
    pub fn reset(&mut self) {
        self.default = None;
        self.assigned.clear();
        self.rules.retain(|r| r.policy.is_some());
    }

    fn remove_where(&mut self, f: impl Fn(&Rule) -> bool) -> Vec<Rule> {
        let (gone, keep) = std::mem::take(&mut self.rules)
            .into_iter()
            .partition(|r| f(r));
        self.rules = keep;
        gone
    }

    /// Rules in force for `sandbox`: its policy's (`None`: the default's),
    /// then its own.
    pub fn rules_for<'a>(&'a self, sandbox: Option<&'a str>) -> impl Iterator<Item = &'a Rule> {
        self.rules_of(self.policy_of(sandbox).unwrap_or_default())
            .chain(self.rules.iter().filter(move |r| {
                r.policy.is_none() && r.sandbox.as_deref() == sandbox && sandbox.is_some()
            }))
    }

    /// Whether `sandbox` may connect to `dest` on `port`.
    pub fn check(&self, dest: &Destination, port: u16, sandbox: Option<&str>) -> Verdict {
        if self.policy_of(sandbox).is_none() {
            return Verdict::deny("no egress policy (run `sbx policy init`)");
        }
        match dest {
            Destination::Ip(ip) => {
                if let Some(why) = hard_deny(*ip) {
                    return Verdict::deny(format!("always blocked: {why}"));
                }
            }
            Destination::Host(h) if is_localhost(h) => {
                return Verdict::deny("always blocked: loopback");
            }
            Destination::Host(_) => {}
        }
        let matching = |d: Decision| {
            self.rules_for(sandbox)
                .find(|r| r.decision == d && r.resource.matches(dest, Some(port)))
        };
        if let Some(r) = matching(Decision::Deny) {
            return Verdict {
                allowed: false,
                rule: Some(r.clone()),
                reason: "denied by rule".into(),
            };
        }
        if let Some(r) = matching(Decision::Allow) {
            return Verdict {
                allowed: true,
                rule: Some(r.clone()),
                reason: "allowed by rule".into(),
            };
        }
        Verdict::deny("no matching allow rule (default deny)")
    }

    /// Whether a connection already allowed by name may use `ip`, one address
    /// the name resolved to on the host: not if the address is hard-denied, or
    /// an address (CIDR) deny rule covers it on `port`. Address allow rules
    /// are not needed here; the name's own rule allowed the connection.
    pub fn check_resolved(
        &self,
        ip: std::net::IpAddr,
        port: u16,
        sandbox: Option<&str>,
    ) -> Verdict {
        if self.policy_of(sandbox).is_none() {
            return Verdict::deny("no egress policy (run `sbx policy init`)");
        }
        if let Some(why) = hard_deny(ip) {
            return Verdict::deny(format!("always blocked: resolved to {why}"));
        }
        let dest = Destination::Ip(ip);
        let deny = self.rules_for(sandbox).find(|r| {
            r.decision == Decision::Deny
                && matches!(r.resource.target, Target::Net(_))
                && r.resource.matches(&dest, Some(port))
        });
        match deny {
            Some(r) => Verdict {
                allowed: false,
                rule: Some(r.clone()),
                reason: format!("resolved to {ip}, denied by rule"),
            },
            None => Verdict {
                allowed: true,
                rule: None,
                reason: "resolved address allowed".into(),
            },
        }
    }

    /// Whether the sandbox may reach the host's own `port` (through
    /// `host.docker.internal`): only with an allow rule written exactly
    /// `localhost:PORT`, and no deny rule for it. Wildcards, `**` and
    /// port-less rules never open the host.
    pub fn check_host_loopback(&self, port: u16, sandbox: Option<&str>) -> Verdict {
        if self.policy_of(sandbox).is_none() {
            return Verdict::deny("no egress policy (run `sbx policy init`)");
        }
        let exact = |r: &&Rule, d: Decision| {
            r.decision == d
                && r.resource.port == Some(port)
                && r.resource.target == Target::Host(HostPattern::Exact("localhost".into()))
        };
        if let Some(r) = self.rules_for(sandbox).find(|r| exact(r, Decision::Deny)) {
            return Verdict {
                allowed: false,
                rule: Some(r.clone()),
                reason: "denied by rule".into(),
            };
        }
        match self.rules_for(sandbox).find(|r| exact(r, Decision::Allow)) {
            Some(r) => Verdict {
                allowed: true,
                rule: Some(r.clone()),
                reason: "allowed by rule".into(),
            },
            None => Verdict::deny(format!(
                "the host is reachable only with an allow rule for localhost:{port}"
            )),
        }
    }

    /// Whether the sandbox's DNS should answer for `host` at all: some allow
    /// rule covers it on some port, and no deny rule covers it on every port.
    /// Everything else is NXDOMAIN, with this verdict's reason.
    pub fn check_name(&self, host: &str, sandbox: Option<&str>) -> Verdict {
        let Ok(Destination::Host(h)) = Destination::parse(host) else {
            return Verdict::deny("not a host name");
        };
        if self.policy_of(sandbox).is_none() {
            return Verdict::deny("no egress policy (run `sbx policy init`)");
        }
        if is_localhost(&h) {
            return Verdict::deny("always blocked: loopback");
        }
        let dest = Destination::Host(h);
        let covers = |r: &&Rule| r.resource.matches(&dest, None);
        if let Some(r) = self
            .rules_for(sandbox)
            .filter(covers)
            .find(|r| r.decision == Decision::Deny && r.resource.port.is_none())
        {
            return Verdict {
                allowed: false,
                rule: Some(r.clone()),
                reason: "denied by rule".into(),
            };
        }
        match self
            .rules_for(sandbox)
            .filter(covers)
            .find(|r| r.decision == Decision::Allow)
        {
            Some(r) => Verdict {
                allowed: true,
                rule: Some(r.clone()),
                reason: "allowed by rule".into(),
            },
            None => Verdict::deny("no matching allow rule (default deny)"),
        }
    }

    /// [`Policy::check_name`]'s answer alone.
    pub fn resolves(&self, host: &str, sandbox: Option<&str>) -> bool {
        self.check_name(host, sandbox).allowed
    }
}

/// Splits a `host[:port]` argument as `sbx policy check` takes it; the port
/// defaults to 443 (as in Docker).
pub fn parse_check_target(s: &str) -> Result<(Destination, u16), PolicyError> {
    const DEFAULT_PORT: u16 = 443;
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (addr, after) = rest
            .split_once(']')
            .ok_or_else(|| PolicyError::Invalid(format!("{s:?}: missing ']'")))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(PolicyError::Invalid(format!("{s:?}: expected ':port'"))),
        };
        (addr, port)
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').unwrap_or((s, ""));
        (h, Some(p))
    } else {
        (s, None)
    };
    let port = match port {
        Some(p) => match u16::from_str(p) {
            Ok(n) if n > 0 => n,
            _ => return Err(PolicyError::Invalid(format!("{s:?}: port must be 1-65535"))),
        },
        None => DEFAULT_PORT,
    };
    Ok((Destination::parse(host)?, port))
}

#[cfg(test)]
impl Policy {
    /// How version 0 decided, for checking a migration: every stored rule
    /// for every sandbox or its own, under the old preset.
    fn clone_v0_view(&self) -> Self {
        let mut p = self.clone();
        p.version = VERSION;
        p.default = p.legacy_preset.take().map(|_| "v0".to_owned());
        p.custom.insert(
            "v0".into(),
            CustomPolicy {
                from: String::new(),
            },
        );
        for r in &mut p.rules {
            if r.sandbox.is_none() {
                r.policy = Some("v0".into());
            }
        }
        p
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn res(s: &str) -> Resource {
        s.parse().unwrap()
    }
    fn dest(s: &str) -> Destination {
        Destination::parse(s).unwrap()
    }
    fn deny_all() -> Policy {
        editable(Preset::DenyAll)
    }
    /// A custom copy of `preset`, made the default, so rules can be added.
    fn editable(preset: Preset) -> Policy {
        let mut p = Policy::init(preset);
        p.create("test", &preset.to_string()).unwrap();
        p.set_default("test").unwrap();
        p
    }

    #[test]
    fn no_policy_means_no_network() {
        let p = Policy::default();
        assert!(!p.check(&dest("example.com"), 443, None).allowed);
        assert!(!p.resolves("example.com", None));
        assert!(
            Policy::default()
                .add(Decision::Allow, res("x.com"), &Scope::Default)
                .is_err()
        );
    }

    #[test]
    fn default_deny_then_allow() {
        let mut p = deny_all();
        let v = p.check(&dest("example.com"), 443, None);
        assert!(!v.allowed);
        assert_eq!(v.reason, "no matching allow rule (default deny)");
        let r = p
            .add(Decision::Allow, res("example.com"), &Scope::Default)
            .unwrap();
        let v = p.check(&dest("example.com"), 443, None);
        assert!(v.allowed);
        assert_eq!(v.rule.unwrap().id, r.id);
    }

    #[test]
    fn deny_beats_allow_in_any_scope() {
        let mut p = editable(Preset::AllowAll);
        p.add(Decision::Deny, res("**.evil.com"), &Scope::Default)
            .unwrap();
        p.add(
            Decision::Allow,
            res("x.evil.com"),
            &Scope::Sandbox("sbx1".into()),
        )
        .unwrap();
        assert!(!p.check(&dest("x.evil.com"), 443, Some("sbx1")).allowed);

        let mut p = deny_all();
        p.add(Decision::Allow, res("example.com"), &Scope::Default)
            .unwrap();
        p.add(
            Decision::Deny,
            res("example.com:22"),
            &Scope::Sandbox("sbx1".into()),
        )
        .unwrap();
        assert!(!p.check(&dest("example.com"), 22, Some("sbx1")).allowed);
        assert!(p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
        // Another sandbox is unaffected by sbx1's deny.
        assert!(p.check(&dest("example.com"), 22, Some("sbx2")).allowed);
    }

    #[test]
    fn sandbox_rules_stay_in_their_sandbox() {
        let mut p = deny_all();
        p.add(
            Decision::Allow,
            res("example.com"),
            &Scope::Sandbox("sbx1".into()),
        )
        .unwrap();
        assert!(p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
        assert!(!p.check(&dest("example.com"), 443, Some("sbx2")).allowed);
        assert!(!p.check(&dest("example.com"), 443, None).allowed);
        assert_eq!(p.remove_sandbox("sbx1").len(), 1);
        assert!(!p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
    }

    #[test]
    fn hard_denies_hold_under_allow_all() {
        let mut p = editable(Preset::AllowAll);
        p.add(Decision::Allow, res("169.254.169.254"), &Scope::Default)
            .unwrap();
        p.add(Decision::Allow, res("10.0.0.0/8"), &Scope::Default)
            .unwrap();
        for d in [
            "169.254.169.254",
            "10.1.2.3",
            "127.0.0.1",
            "[::1]",
            "localhost",
            "app.localhost",
        ] {
            let v = p.check(&dest(d), 80, None);
            assert!(!v.allowed, "{d} must stay blocked");
            assert!(v.reason.starts_with("always blocked"), "{d}: {}", v.reason);
        }
        assert!(p.check(&dest("8.8.8.8"), 53, None).allowed);
        assert!(!p.resolves("localhost", None));
    }

    #[test]
    fn a_deny_can_mask_an_exact_allow_without_destroying_it() {
        for scope in [
            Scope::Default,
            Scope::Policy("test".into()),
            Scope::Sandbox("s".into()),
        ] {
            let mut p = deny_all();
            let allow = p.add(Decision::Allow, res("Example.com"), &scope).unwrap();
            assert_eq!(
                p.add(Decision::Allow, res("example.com."), &scope).unwrap(),
                allow
            );
            let deny = p.add(Decision::Deny, res("example.com"), &scope).unwrap();
            assert_eq!(
                p.add(Decision::Deny, res("EXAMPLE.COM"), &scope).unwrap(),
                deny
            );
            assert_ne!(allow.id, deny.id);
            let mut restored: Policy =
                serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
            assert!(!restored.resolves("example.com", Some("s")));
            let verdict = restored.check(&dest("example.com"), 443, Some("s"));
            assert!(!verdict.allowed);
            assert_eq!(verdict.rule, Some(deny.clone()));
            restored.remove_id(&deny.id).unwrap();
            assert!(restored.resolves("example.com", Some("s")));
            assert_eq!(
                restored.check(&dest("example.com"), 443, Some("s")).rule,
                Some(allow)
            );
            assert_eq!(
                p.remove_resource(&res("example.com"), &scope)
                    .unwrap()
                    .len(),
                2
            );
        }
    }

    #[test]
    fn adding_an_allow_cannot_lift_an_existing_deny() {
        let mut p = deny_all();
        p.add(Decision::Deny, res("example.com"), &Scope::Default)
            .unwrap();
        assert!(matches!(
            p.add(Decision::Allow, res("example.com"), &Scope::Default),
            Err(PolicyError::Conflict(_))
        ));
    }

    #[test]
    fn removal_by_id_and_resource() {
        let mut p = deny_all();
        let r = p
            .add(Decision::Allow, res("a.com"), &Scope::Default)
            .unwrap();
        p.add(Decision::Allow, res("b.com"), &Scope::Default)
            .unwrap();
        p.add(Decision::Allow, res("b.com"), &Scope::Sandbox("s".into()))
            .unwrap();
        assert_eq!(p.remove_id(&r.id).unwrap().resource, res("a.com"));
        assert!(p.remove_id(&r.id).is_err());
        assert_eq!(
            p.remove_resource(&res("b.com"), &Scope::Default)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(p.rules_for(Some("s")).count(), 1);
    }

    #[test]
    fn resolution_follows_allow_rules() {
        let mut p = deny_all();
        p.add(Decision::Allow, res("**.example.com:443"), &Scope::Default)
            .unwrap();
        assert!(p.resolves("api.example.com", None));
        assert!(p.resolves("API.Example.com.", None));
        assert!(!p.resolves("example.com", None));
        assert!(!p.resolves("other.com", None));
        p.add(Decision::Deny, res("bad.example.com"), &Scope::Default)
            .unwrap();
        assert!(!p.resolves("bad.example.com", None));
        // A port-specific deny does not stop the name resolving.
        p.add(Decision::Deny, res("ok.example.com:80"), &Scope::Default)
            .unwrap();
        assert!(p.resolves("ok.example.com", None));
        assert!(!p.resolves("not a name", None));
    }

    #[test]
    fn resolved_addresses_are_checked_again() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let mut p = editable(Preset::AllowAll);
        // A public answer is fine; a rebinding answer is not, even under
        // allow-all; nor one an address deny rule covers.
        assert!(p.check_resolved(ip("140.82.112.3"), 443, None).allowed);
        for bad in [
            "127.0.0.1",
            "169.254.169.254",
            "10.1.2.3",
            "::1",
            "::ffff:192.168.1.1",
        ] {
            let v = p.check_resolved(ip(bad), 443, None);
            assert!(!v.allowed, "{bad}");
            assert!(
                v.reason.starts_with("always blocked"),
                "{bad}: {}",
                v.reason
            );
        }
        p.add(Decision::Deny, res("203.0.113.0/24:443"), &Scope::Default)
            .unwrap();
        let v = p.check_resolved(ip("203.0.113.9"), 443, None);
        assert!(!v.allowed);
        assert_eq!(v.rule.unwrap().resource, res("203.0.113.0/24:443"));
        assert!(p.check_resolved(ip("203.0.113.9"), 80, None).allowed);
        // A deny on a name says nothing about addresses.
        p.add(Decision::Deny, res("bad.example"), &Scope::Default)
            .unwrap();
        assert!(p.check_resolved(ip("140.82.112.3"), 443, None).allowed);
        assert!(
            !Policy::default()
                .check_resolved(ip("140.82.112.3"), 443, None)
                .allowed
        );
    }

    #[test]
    fn the_host_needs_an_exact_localhost_rule() {
        let mut p = editable(Preset::AllowAll);
        assert!(
            !p.check_host_loopback(8080, None).allowed,
            "** must not open the host"
        );
        p.add(Decision::Allow, res("localhost"), &Scope::Default)
            .unwrap();
        assert!(!p.check_host_loopback(8080, None).allowed, "port-less rule");
        p.add(Decision::Allow, res("*.localhost:8080"), &Scope::Default)
            .unwrap();
        assert!(!p.check_host_loopback(8080, None).allowed, "wildcard");
        p.add(
            Decision::Allow,
            res("localhost:8080"),
            &Scope::Sandbox("sb1".into()),
        )
        .unwrap();
        assert!(p.check_host_loopback(8080, Some("sb1")).allowed);
        assert!(!p.check_host_loopback(8080, Some("sb2")).allowed);
        assert!(!p.check_host_loopback(8081, Some("sb1")).allowed);
        p.add(Decision::Deny, res("localhost:8080"), &Scope::Default)
            .unwrap();
        assert!(!p.check_host_loopback(8080, Some("sb1")).allowed);
    }

    #[test]
    fn name_verdicts_say_why() {
        let mut p = deny_all();
        assert_eq!(
            p.check_name("github.com", None).reason,
            "no matching allow rule (default deny)"
        );
        let r = p
            .add(Decision::Allow, res("github.com:443"), &Scope::Default)
            .unwrap();
        let v = p.check_name("GitHub.com", None);
        assert!(v.allowed);
        assert_eq!(v.rule.unwrap().id, r.id);
        let d = p
            .add(Decision::Deny, res("github.com"), &Scope::Default)
            .unwrap();
        let v = p.check_name("github.com", None);
        assert!(!v.allowed);
        assert_eq!(v.rule.unwrap().id, d.id);
        assert_eq!(
            p.check_name("localhost", None).reason,
            "always blocked: loopback"
        );
        assert_eq!(p.check_name("10.0.0.1", None).reason, "not a host name");
        assert!(
            Policy::default()
                .check_name("github.com", None)
                .reason
                .contains("no egress policy")
        );
    }

    #[test]
    fn ids_are_never_reused() {
        let mut p = deny_all();
        let a = p
            .add(Decision::Allow, res("a.com"), &Scope::Default)
            .unwrap();
        p.remove_id(&a.id).unwrap();
        let b = p
            .add(Decision::Allow, res("a.com"), &Scope::Default)
            .unwrap();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn check_targets() {
        assert_eq!(
            parse_check_target("example.com").unwrap(),
            (dest("example.com"), 443)
        );
        assert_eq!(
            parse_check_target("example.com:22").unwrap(),
            (dest("example.com"), 22)
        );
        assert_eq!(
            parse_check_target("10.0.0.1:80").unwrap(),
            (dest("10.0.0.1"), 80)
        );
        assert_eq!(parse_check_target("[::1]:80").unwrap(), (dest("::1"), 80));
        assert_eq!(parse_check_target("[::1]").unwrap(), (dest("::1"), 443));
        for bad in ["example.com:0", "example.com:x", "[::1]x", "bad name"] {
            assert!(parse_check_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn persists_as_json() {
        let mut p = editable(Preset::Balanced);
        p.add(
            Decision::Deny,
            res("**.evil.com:22"),
            &Scope::Sandbox("s1".into()),
        )
        .unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        assert!(json.contains("\"default\":\"test\""), "{json}");
        assert!(json.contains("\"from\":\"balanced\""), "{json}");
        assert!(json.contains("\"version\":1"), "{json}");
        assert!(
            !json.contains("balanced:"),
            "built-in rules are never stored"
        );
    }

    #[test]
    fn built_ins_are_read_only_with_stable_ids() {
        let mut p = Policy::init(Preset::Balanced);
        let first = p.rules_of("balanced").next().unwrap().clone();
        assert_eq!(first.id, "balanced:1");
        assert_eq!(
            p.rules_of("balanced").count(),
            Preset::Balanced.rules().len()
        );
        for scope in [Scope::Default, Scope::Policy("balanced".into())] {
            let e = p.add(Decision::Allow, res("x.com"), &scope).unwrap_err();
            assert!(e.to_string().contains("copy it first"), "{e}");
        }
        assert!(p.remove_id("balanced:1").is_err());
        assert!(p.delete("balanced").is_err());
        assert!(
            p.create("balanced", "deny-all").is_err(),
            "a built-in's name"
        );
        // Not stored, so an empty file still has them.
        assert!(p.rules.is_empty());
    }

    #[test]
    fn a_copy_is_a_snapshot_and_edits_stay_in_it() {
        let mut p = Policy::init(Preset::DenyAll);
        p.create("mine", "balanced").unwrap();
        let n = Preset::Balanced.rules().len();
        assert_eq!(p.rules_of("mine").count(), n);
        p.add(
            Decision::Allow,
            res("example.org"),
            &Scope::Policy("mine".into()),
        )
        .unwrap();
        let gh = p.rules_of("mine").next().unwrap().id.clone();
        p.remove_id(&gh).unwrap();
        assert_eq!(p.rules_of("mine").count(), n);
        assert_eq!(
            p.rules_of("balanced").count(),
            n,
            "the built-in is untouched"
        );
        // A copy of a copy copies its edits.
        p.create("yours", "mine").unwrap();
        assert!(
            p.rules_of("yours")
                .any(|r| r.resource == res("example.org"))
        );
        assert_eq!(p.custom["yours"].from, "mine");
    }

    #[test]
    fn each_sandbox_uses_its_own_policy_and_the_default_covers_the_rest() {
        let mut p = Policy::init(Preset::DenyAll);
        p.assign("a", "allow-all").unwrap();
        let x = dest("example.com");
        assert!(p.check(&x, 443, Some("a")).allowed);
        assert!(
            !p.check(&x, 443, Some("b")).allowed,
            "b follows the default"
        );
        assert!(!p.check(&x, 443, None).allowed);
        // Swapping is live: the next check sees it.
        p.assign("a", "deny-all").unwrap();
        assert!(!p.check(&x, 443, Some("a")).allowed);
        p.set_default("allow-all").unwrap();
        assert!(p.check(&x, 443, Some("b")).allowed);
        assert!(p.assign("a", "nope").is_err());
        assert!(p.set_default("nope").is_err());
        // The verdict names the built-in rule.
        assert_eq!(p.check(&x, 443, Some("b")).rule.unwrap().id, "allow-all:1");
    }

    #[test]
    fn a_sandbox_rule_sits_on_its_policy_and_deny_still_wins() {
        let mut p = Policy::init(Preset::AllowAll);
        p.add(Decision::Deny, res("evil.com"), &Scope::Sandbox("a".into()))
            .unwrap();
        assert!(!p.check(&dest("evil.com"), 443, Some("a")).allowed);
        assert!(p.check(&dest("evil.com"), 443, Some("b")).allowed);
        p.assign("b", "deny-all").unwrap();
        p.add(Decision::Allow, res("ok.com"), &Scope::Sandbox("b".into()))
            .unwrap();
        assert!(p.check(&dest("ok.com"), 443, Some("b")).allowed);
        assert!(!p.check(&dest("other.com"), 443, Some("b")).allowed);
        // Forgetting a sandbox drops its rules and its policy.
        assert_eq!(p.remove_sandbox("b").len(), 1);
        assert!(!p.assigned.contains_key("b"));
    }

    #[test]
    fn nothing_chosen_means_no_network_even_for_sandbox_rules() {
        let mut p = Policy::default();
        assert!(
            p.add(Decision::Allow, res("x.com"), &Scope::Sandbox("a".into()))
                .is_err()
        );
        p.assign("a", "allow-all").unwrap();
        assert!(p.check(&dest("x.com"), 443, Some("a")).allowed);
        assert!(!p.check(&dest("x.com"), 443, Some("b")).allowed);
        p.reset();
        assert!(!p.check(&dest("x.com"), 443, Some("a")).allowed);
    }

    #[test]
    fn names_and_deletion() {
        for bad in ["", "-x", "Mine", "a b", "x".repeat(33).as_str(), "deny-all"] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        validate_name("dev-2").unwrap();
        let mut p = Policy::init(Preset::Balanced);
        p.create("dev", "balanced").unwrap();
        assert!(p.create("dev", "balanced").is_err(), "exists");
        assert!(p.create("x", "nope").is_err(), "no source");
        p.assign("s1", "dev").unwrap();
        assert!(
            p.delete("dev")
                .unwrap_err()
                .to_string()
                .contains("used by 1")
        );
        p.assign("s1", "balanced").unwrap();
        p.set_default("dev").unwrap();
        assert!(p.delete("dev").unwrap_err().to_string().contains("default"));
        p.set_default("balanced").unwrap();
        p.delete("dev").unwrap();
        assert!(p.rules.is_empty(), "its rules go with it");
        assert_eq!(p.names(), ["allow-all", "balanced", "deny-all"]);
    }

    /// A version-0 file: one preset, its rules copied in, maybe edited.
    fn v0(preset: Preset, edit: impl FnOnce(&mut serde_json::Value)) -> Policy {
        let mut rules: Vec<serde_json::Value> = preset
            .rules()
            .iter()
            .enumerate()
            .map(|(i, r)| {
                serde_json::json!({"id": format!("r{}", i + 1), "decision": "allow",
                    "resource": r.to_string(), "origin": "default"})
            })
            .collect();
        rules.push(serde_json::json!({"id": "r900", "decision": "deny",
            "resource": "**.evil.com", "sandbox": "s1", "origin": "added"}));
        let mut file = serde_json::json!({"preset": preset.to_string(), "rules": rules,
            "next_id": 900});
        edit(&mut file);
        serde_json::from_value(file).unwrap()
    }

    fn verdicts(p: &Policy) -> Vec<bool> {
        let mut out = Vec::new();
        for host in [
            "api.github.com",
            "example.com",
            "x.evil.com",
            "pypi.org",
            "added.test",
        ] {
            for sb in [None, Some("s1"), Some("s2")] {
                out.push(p.check(&dest(host), 443, sb).allowed);
            }
        }
        out
    }

    #[test]
    fn a_version_0_file_migrates_with_the_same_verdicts() {
        // Untouched: the built-in becomes the default.
        let mut p = v0(Preset::Balanced, |_| {});
        let before = verdicts(&p.clone_v0_view());
        assert!(p.migrate());
        assert_eq!(p.default.as_deref(), Some("balanced"));
        assert!(p.custom.is_empty());
        assert_eq!(p.rules.len(), 1, "only the sandbox rule is stored");
        assert_eq!(verdicts(&p), before);
        assert!(!p.migrate(), "once");

        // An added global rule: everything moves into `custom`.
        let mut p = v0(Preset::Balanced, |f| {
            f["rules"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"id": "r901",
                "decision": "allow", "resource": "added.test", "origin": "added"}));
        });
        let before = verdicts(&p.clone_v0_view());
        p.migrate();
        assert_eq!(p.default.as_deref(), Some("custom"));
        assert_eq!(p.custom["custom"].from, "balanced");
        assert_eq!(verdicts(&p), before);
        assert!(p.check(&dest("added.test"), 443, Some("s2")).allowed);

        // A default rule removed: also `custom`, without it.
        let mut p = v0(Preset::Balanced, |f| {
            f["rules"].as_array_mut().unwrap().remove(0);
        });
        let before = verdicts(&p.clone_v0_view());
        p.migrate();
        assert_eq!(p.default.as_deref(), Some("custom"));
        assert_eq!(verdicts(&p), before);

        // No preset: still no network, now at the current version.
        let mut p: Policy = serde_json::from_str(r#"{"rules":[]}"#).unwrap();
        assert!(p.migrate());
        assert_eq!(p.version, VERSION);
        assert!(!p.is_initialised());
    }

    /// Random input never panics a parser (a cheap fuzz that runs with the
    /// tests; the gateway's packet parsers get cargo-fuzz targets).
    #[test]
    fn parsers_never_panic() {
        let alphabet: Vec<char> = "ab.*:/[]0123456789-_fx:%Zé ".chars().collect();
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let p = editable(Preset::Balanced);
        for _ in 0..50_000 {
            let len = usize::try_from(next() % 24).unwrap_or(0);
            let s: String = (0..len)
                .map(|_| alphabet[usize::try_from(next()).unwrap_or(0) % alphabet.len()])
                .collect();
            if let Ok(r) = s.parse::<Resource>() {
                // Whatever parses round-trips through its canonical form.
                assert_eq!(r.to_string().parse::<Resource>().unwrap(), r, "{s:?}");
            }
            let _ = s.parse::<Cidr>();
            let _ = parse_check_target(&s);
            let _ = p.resolves(&s, None);
        }
    }
}
