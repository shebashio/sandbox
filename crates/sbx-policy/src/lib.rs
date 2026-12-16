//! Egress policy for SHE BASH Sandbox, modelled on Docker Sandboxes: deny by
//! default, a preset to start from, and allow/deny rules that apply to every
//! sandbox or to one.
//!
//! - **Deny beats allow**, from any scope: a global deny cannot be lifted by
//!   a sandbox's allow, nor the other way round.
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

use std::fmt;
use std::str::FromStr;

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
    /// The sandbox id this rule is limited to; `None` for every sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    pub origin: Origin,
}

impl Rule {
    fn applies_to(&self, sandbox: Option<&str>) -> bool {
        self.sandbox.is_none() || self.sandbox.as_deref() == sandbox
    }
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

/// The whole egress policy: a preset (or none yet) and its rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub preset: Option<Preset>,
    pub rules: Vec<Rule>,
    #[serde(default)]
    next_id: u64,
}

/// Names that always mean the machine itself.
fn is_localhost(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

impl Policy {
    /// A policy started from `preset`.
    pub fn init(preset: Preset) -> Self {
        let mut p = Self {
            preset: Some(preset),
            ..Self::default()
        };
        for resource in preset.rules() {
            p.push(Decision::Allow, resource, None, Origin::Default);
        }
        p
    }

    pub fn is_initialised(&self) -> bool {
        self.preset.is_some()
    }

    fn push(
        &mut self,
        decision: Decision,
        resource: Resource,
        sandbox: Option<String>,
        origin: Origin,
    ) -> Rule {
        self.next_id += 1;
        let rule = Rule {
            id: format!("r{}", self.next_id),
            decision,
            resource,
            sandbox,
            origin,
        };
        self.rules.push(rule.clone());
        rule
    }

    /// Adds a rule. The same rule again is a no-op that returns the existing
    /// one; the opposite decision for the same resource and scope is refused,
    /// so the policy never says both.
    pub fn add(
        &mut self,
        decision: Decision,
        resource: Resource,
        sandbox: Option<String>,
    ) -> Result<Rule, PolicyError> {
        if !self.is_initialised() {
            return Err(PolicyError::Invalid(
                "no egress policy yet; run `sbx policy init <preset>` first".into(),
            ));
        }
        let same = |r: &&Rule| r.resource == resource && r.sandbox == sandbox;
        if let Some(r) = self.rules.iter().find(same) {
            if r.decision == decision {
                return Ok(r.clone());
            }
            return Err(PolicyError::Conflict(format!(
                "{} {} already exists as rule {}; remove it first (sbx policy rm network --id {})",
                r.decision, r.resource, r.id, r.id
            )));
        }
        Ok(self.push(decision, resource, sandbox, Origin::Added))
    }

    /// Removes the rule with `id`.
    pub fn remove_id(&mut self, id: &str) -> Option<Rule> {
        let i = self.rules.iter().position(|r| r.id == id)?;
        Some(self.rules.remove(i))
    }

    /// Removes every rule for `resource` in the given scope.
    pub fn remove_resource(&mut self, resource: &Resource, sandbox: Option<&str>) -> Vec<Rule> {
        self.remove_where(|r| &r.resource == resource && r.sandbox.as_deref() == sandbox)
    }

    /// Removes a sandbox's own rules (when the sandbox is removed).
    pub fn remove_sandbox(&mut self, sandbox: &str) -> Vec<Rule> {
        self.remove_where(|r| r.sandbox.as_deref() == Some(sandbox))
    }

    fn remove_where(&mut self, f: impl Fn(&Rule) -> bool) -> Vec<Rule> {
        let (gone, keep) = std::mem::take(&mut self.rules)
            .into_iter()
            .partition(|r| f(r));
        self.rules = keep;
        gone
    }

    /// Rules in force for `sandbox` (`None`: global rules only).
    pub fn rules_for<'a>(&'a self, sandbox: Option<&'a str>) -> impl Iterator<Item = &'a Rule> {
        self.rules.iter().filter(move |r| r.applies_to(sandbox))
    }

    /// Whether `sandbox` may connect to `dest` on `port`.
    pub fn check(&self, dest: &Destination, port: u16, sandbox: Option<&str>) -> Verdict {
        if !self.is_initialised() {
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
        if !self.is_initialised() {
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
        if !self.is_initialised() {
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
        if !self.is_initialised() {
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
        Policy::init(Preset::DenyAll)
    }

    #[test]
    fn no_policy_means_no_network() {
        let p = Policy::default();
        assert!(!p.check(&dest("example.com"), 443, None).allowed);
        assert!(!p.resolves("example.com", None));
        assert!(
            Policy::default()
                .add(Decision::Allow, res("x.com"), None)
                .is_err()
        );
    }

    #[test]
    fn default_deny_then_allow() {
        let mut p = deny_all();
        let v = p.check(&dest("example.com"), 443, None);
        assert!(!v.allowed);
        assert_eq!(v.reason, "no matching allow rule (default deny)");
        let r = p.add(Decision::Allow, res("example.com"), None).unwrap();
        let v = p.check(&dest("example.com"), 443, None);
        assert!(v.allowed);
        assert_eq!(v.rule.unwrap().id, r.id);
    }

    #[test]
    fn deny_beats_allow_in_any_scope() {
        let mut p = Policy::init(Preset::AllowAll);
        p.add(Decision::Deny, res("**.evil.com"), None).unwrap();
        p.add(Decision::Allow, res("x.evil.com"), Some("sbx1".into()))
            .unwrap();
        assert!(!p.check(&dest("x.evil.com"), 443, Some("sbx1")).allowed);

        let mut p = deny_all();
        p.add(Decision::Allow, res("example.com"), None).unwrap();
        p.add(Decision::Deny, res("example.com:22"), Some("sbx1".into()))
            .unwrap();
        assert!(!p.check(&dest("example.com"), 22, Some("sbx1")).allowed);
        assert!(p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
        // Another sandbox is unaffected by sbx1's deny.
        assert!(p.check(&dest("example.com"), 22, Some("sbx2")).allowed);
    }

    #[test]
    fn sandbox_rules_stay_in_their_sandbox() {
        let mut p = deny_all();
        p.add(Decision::Allow, res("example.com"), Some("sbx1".into()))
            .unwrap();
        assert!(p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
        assert!(!p.check(&dest("example.com"), 443, Some("sbx2")).allowed);
        assert!(!p.check(&dest("example.com"), 443, None).allowed);
        assert_eq!(p.remove_sandbox("sbx1").len(), 1);
        assert!(!p.check(&dest("example.com"), 443, Some("sbx1")).allowed);
    }

    #[test]
    fn hard_denies_hold_under_allow_all() {
        let mut p = Policy::init(Preset::AllowAll);
        p.add(Decision::Allow, res("169.254.169.254"), None)
            .unwrap();
        p.add(Decision::Allow, res("10.0.0.0/8"), None).unwrap();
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
    fn duplicates_are_idempotent_and_contradictions_refused() {
        let mut p = deny_all();
        let a = p.add(Decision::Allow, res("Example.com"), None).unwrap();
        let b = p.add(Decision::Allow, res("example.com."), None).unwrap();
        assert_eq!(a.id, b.id);
        assert!(matches!(
            p.add(Decision::Deny, res("example.com"), None),
            Err(PolicyError::Conflict(_))
        ));
        // Same resource, other scope: not a contradiction.
        assert!(
            p.add(Decision::Deny, res("example.com"), Some("s".into()))
                .is_ok()
        );
    }

    #[test]
    fn removal_by_id_and_resource() {
        let mut p = deny_all();
        let r = p.add(Decision::Allow, res("a.com"), None).unwrap();
        p.add(Decision::Allow, res("b.com"), None).unwrap();
        p.add(Decision::Allow, res("b.com"), Some("s".into()))
            .unwrap();
        assert_eq!(p.remove_id(&r.id).unwrap().resource, res("a.com"));
        assert!(p.remove_id(&r.id).is_none());
        assert_eq!(p.remove_resource(&res("b.com"), None).len(), 1);
        assert_eq!(p.rules_for(Some("s")).count(), 1);
    }

    #[test]
    fn resolution_follows_allow_rules() {
        let mut p = deny_all();
        p.add(Decision::Allow, res("**.example.com:443"), None)
            .unwrap();
        assert!(p.resolves("api.example.com", None));
        assert!(p.resolves("API.Example.com.", None));
        assert!(!p.resolves("example.com", None));
        assert!(!p.resolves("other.com", None));
        p.add(Decision::Deny, res("bad.example.com"), None).unwrap();
        assert!(!p.resolves("bad.example.com", None));
        // A port-specific deny does not stop the name resolving.
        p.add(Decision::Deny, res("ok.example.com:80"), None)
            .unwrap();
        assert!(p.resolves("ok.example.com", None));
        assert!(!p.resolves("not a name", None));
    }

    #[test]
    fn resolved_addresses_are_checked_again() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let mut p = Policy::init(Preset::AllowAll);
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
        p.add(Decision::Deny, res("203.0.113.0/24:443"), None)
            .unwrap();
        let v = p.check_resolved(ip("203.0.113.9"), 443, None);
        assert!(!v.allowed);
        assert_eq!(v.rule.unwrap().resource, res("203.0.113.0/24:443"));
        assert!(p.check_resolved(ip("203.0.113.9"), 80, None).allowed);
        // A deny on a name says nothing about addresses.
        p.add(Decision::Deny, res("bad.example"), None).unwrap();
        assert!(p.check_resolved(ip("140.82.112.3"), 443, None).allowed);
        assert!(
            !Policy::default()
                .check_resolved(ip("140.82.112.3"), 443, None)
                .allowed
        );
    }

    #[test]
    fn the_host_needs_an_exact_localhost_rule() {
        let mut p = Policy::init(Preset::AllowAll);
        assert!(
            !p.check_host_loopback(8080, None).allowed,
            "** must not open the host"
        );
        p.add(Decision::Allow, res("localhost"), None).unwrap();
        assert!(!p.check_host_loopback(8080, None).allowed, "port-less rule");
        p.add(Decision::Allow, res("*.localhost:8080"), None)
            .unwrap();
        assert!(!p.check_host_loopback(8080, None).allowed, "wildcard");
        p.add(Decision::Allow, res("localhost:8080"), Some("sb1".into()))
            .unwrap();
        assert!(p.check_host_loopback(8080, Some("sb1")).allowed);
        assert!(!p.check_host_loopback(8080, Some("sb2")).allowed);
        assert!(!p.check_host_loopback(8081, Some("sb1")).allowed);
        p.add(Decision::Deny, res("localhost:8080"), None).unwrap();
        assert!(!p.check_host_loopback(8080, Some("sb1")).allowed);
    }

    #[test]
    fn name_verdicts_say_why() {
        let mut p = deny_all();
        assert_eq!(
            p.check_name("github.com", None).reason,
            "no matching allow rule (default deny)"
        );
        let r = p.add(Decision::Allow, res("github.com:443"), None).unwrap();
        let v = p.check_name("GitHub.com", None);
        assert!(v.allowed);
        assert_eq!(v.rule.unwrap().id, r.id);
        let d = p.add(Decision::Deny, res("github.com"), None).unwrap();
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
        let a = p.add(Decision::Allow, res("a.com"), None).unwrap();
        p.remove_id(&a.id);
        let b = p.add(Decision::Allow, res("a.com"), None).unwrap();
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
        let mut p = Policy::init(Preset::Balanced);
        p.add(Decision::Deny, res("**.evil.com:22"), Some("s1".into()))
            .unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        assert!(json.contains("\"preset\":\"balanced\""));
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
        let p = Policy::init(Preset::Balanced);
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
