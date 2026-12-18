//! Custom secrets (`sbx secret set-custom`), as in Docker Sandboxes: a
//! secret for any API, not only the built-in services. The caller names the
//! hosts it goes to, the sandbox variable that holds its placeholder and
//! the request headers it may be sent in.
//!
//! The value is kept in the [`SecretStore`] like a built-in service's,
//! under the name `custom:ENV`. The rest of the record (hosts, variable,
//! headers, placeholder) is not secret and lives in a file in `SBX_HOME`.

use std::path::PathBuf;
use std::sync::Mutex;

use http::header::HeaderName;
use sbx_gateway::HTTPS_PORT;
use sbx_policy::{Destination, HostPattern, Resource, Target};
use serde::{Deserialize, Serialize};

use crate::secrets::{SERVICES, Scope, SecretError, SecretStore, validate, write_private};

/// What a custom secret's name starts with, in `sbx secret ls` and `rm`.
pub const PREFIX: &str = "custom:";

/// Shortest value accepted, as in Docker Sandboxes: anything shorter is
/// too easy to find by accident in a request.
pub const MIN_LEN: usize = 8;

/// Headers a custom secret is sent in when none are named: Docker's
/// `secret.custom.defaultHeaders`.
pub const DEFAULT_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "private-token",
    "x-goog-api-key",
    "dd-api-key",
];

/// Placeholders start with this, then 32 random hex digits.
const PLACEHOLDER_PREFIX: &str = "sbx-cs-";

/// One stored custom secret, without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSecret {
    /// The sandbox id it is scoped to; none for global.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// The variable that holds the placeholder in the sandbox.
    pub env: String,
    /// Host patterns, normalised, without a port (always 443).
    pub hosts: Vec<Resource>,
    /// Lowercase header names; empty means [`DEFAULT_HEADERS`].
    #[serde(default)]
    pub headers: Vec<String>,
    /// What the sandbox sees instead of the value.
    pub placeholder: String,
}

impl CustomSecret {
    pub fn scope(&self) -> Scope {
        match &self.sandbox {
            None => Scope::Global,
            Some(id) => Scope::Sandbox(id.clone()),
        }
    }

    /// `custom:ENV`: its name in the store, the audit log and `sbx secret`.
    pub fn name(&self) -> String {
        name(&self.env)
    }

    /// The headers it is sent in.
    pub fn effective_headers(&self) -> Vec<&str> {
        if self.headers.is_empty() {
            DEFAULT_HEADERS.to_vec()
        } else {
            self.headers.iter().map(String::as_str).collect()
        }
    }

    /// Its host patterns that `allowed` refuses. An exact host is checked as
    /// it is; a wildcard by one host under it, so a policy that allows the
    /// wildcard (or a wider one) passes and one that allows only some names
    /// under it is reported.
    pub fn blocked_hosts(&self, allowed: impl Fn(&Destination) -> bool) -> Vec<String> {
        self.hosts
            .iter()
            .filter(|r| {
                let host = match &r.target {
                    Target::Host(HostPattern::Exact(h)) => h.clone(),
                    Target::Host(HostPattern::OneLevel(s) | HostPattern::AnyDepth(s)) => {
                        format!("{WILDCARD_PROBE}.{s}")
                    }
                    // parse_hosts admits names only.
                    Target::All | Target::Net(_) => return false,
                };
                !allowed(&Destination::Host(host))
            })
            .map(ToString::to_string)
            .collect()
    }

    /// Whether it is sent to `host` (on the HTTPS port).
    pub fn sends_to(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let dest = Destination::Host(host);
        self.hosts
            .iter()
            .any(|r| r.matches(&dest, Some(HTTPS_PORT)))
    }
}

/// The label a wildcard host is checked with against the network policy.
const WILDCARD_PROBE: &str = "sbx-policy-check";

pub fn name(env: &str) -> String {
    format!("{PREFIX}{env}")
}

/// Host patterns as `--host` gives them, checked: names only (`*.` and
/// `**.` wildcards allowed), never every host, a whole top-level domain or
/// an address, and on the HTTPS port only.
pub fn parse_hosts(raw: &[String]) -> Result<Vec<Resource>, SecretError> {
    if raw.is_empty() {
        return Err(SecretError::Invalid(
            "name at least one host the secret is sent to (--host)".into(),
        ));
    }
    let mut out: Vec<Resource> = Vec::new();
    for h in raw {
        let r: Resource = h
            .parse()
            .map_err(|e| SecretError::Invalid(format!("--host {h:?}: {e}")))?;
        match &r.target {
            Target::All => {
                return Err(SecretError::Invalid(format!(
                    "--host {h:?} would send the secret to every host; name the hosts it is for"
                )));
            }
            Target::Net(_) => {
                return Err(SecretError::Invalid(format!(
                    "--host {h:?}: name a host, not an address; secrets are sent by host name over HTTPS"
                )));
            }
            Target::Host(HostPattern::OneLevel(s) | HostPattern::AnyDepth(s))
                if !s.contains('.') =>
            {
                return Err(SecretError::Invalid(format!(
                    "--host {h:?} covers a whole top-level domain; name a domain under it"
                )));
            }
            Target::Host(_) => {}
        }
        match r.port {
            None => {}
            Some(HTTPS_PORT) => {}
            Some(p) => {
                return Err(SecretError::Invalid(format!(
                    "--host {h:?}: secrets are only sent over HTTPS (port {HTTPS_PORT}), not port {p}"
                )));
            }
        }
        let r = Resource {
            target: r.target,
            port: None,
        };
        if !out.contains(&r) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Checks the sandbox variable: a shell name, and not one sbx sets itself
/// (a built-in service's, or the CA variables).
pub fn parse_env(env: &str) -> Result<String, SecretError> {
    let ok = env.len() <= 128
        && env
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && env.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !ok {
        return Err(SecretError::Invalid(format!(
            "--env {env:?} is not a variable name (letters, digits and '_', not starting with a digit)"
        )));
    }
    if let Some(s) = SERVICES.iter().find(|s| s.env.contains(&env)) {
        return Err(SecretError::Invalid(format!(
            "{env} is the {0} service's variable; store that secret with `sbx secret set {0}`",
            s.name
        )));
    }
    if crate::daemon::CA_ENV.iter().any(|(k, _)| *k == env) {
        return Err(SecretError::Invalid(format!(
            "{env} is set by sbx in every sandbox (the CA bundle); choose another variable"
        )));
    }
    Ok(env.to_owned())
}

/// Checks `--header` names: valid, not one HTTP or the gateway controls
/// (`Host`, `Content-Length`, ...). Lowercased and without duplicates.
pub fn parse_headers(raw: &[String]) -> Result<Vec<String>, SecretError> {
    let mut out: Vec<String> = Vec::new();
    for h in raw {
        let name = HeaderName::from_bytes(h.trim().as_bytes())
            .map_err(|_| SecretError::Invalid(format!("--header {h:?} is not a header name")))?;
        if !sbx_gateway::injectable(&name) {
            return Err(SecretError::Invalid(format!(
                "--header {h:?}: the gateway controls that header; a secret cannot be sent in it"
            )));
        }
        let name = name.as_str().to_owned();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// Checks a value: it fits a header, and is at least [`MIN_LEN`] long.
pub fn validate_value(value: &str) -> Result<(), SecretError> {
    validate(value)?;
    if value.len() < MIN_LEN {
        return Err(SecretError::Invalid(format!(
            "a custom secret must be at least {MIN_LEN} characters"
        )));
    }
    Ok(())
}

fn new_placeholder() -> Result<String, SecretError> {
    let mut buf = [0u8; 16];
    sbx_gateway::tls::provider()
        .secure_random
        .fill(&mut buf)
        .map_err(|_| SecretError::Store("no randomness for a placeholder".into()))?;
    Ok(format!("{PLACEHOLDER_PREFIX}{}", hex::encode(buf)))
}

/// What to store: the checked parts of a `set-custom` request.
#[derive(Debug, Clone)]
pub struct Spec {
    pub scope: Scope,
    pub env: String,
    pub hosts: Vec<Resource>,
    pub headers: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileData {
    custom: Vec<CustomSecret>,
}

/// The stored custom secrets' records. sbxd is their only writer, so they
/// are read once and kept in memory.
#[derive(Debug)]
pub struct CustomSecrets {
    path: PathBuf,
    records: Mutex<Vec<CustomSecret>>,
}

impl CustomSecrets {
    pub fn load(path: PathBuf) -> Result<Self, SecretError> {
        let records = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice::<FileData>(&bytes)
                    .map_err(|e| SecretError::Store(format!("{}: {e}", path.display())))?
                    .custom
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(SecretError::Store(format!("{}: {e}", path.display()))),
        };
        Ok(Self {
            path,
            records: Mutex::new(records),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<CustomSecret>> {
        self.records.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn save(&self, records: &[CustomSecret]) -> Result<(), SecretError> {
        let bytes = serde_json::to_vec_pretty(&FileData {
            custom: records.to_vec(),
        })
        .map_err(|e| SecretError::Store(e.to_string()))?;
        write_private(&self.path, &bytes)
    }

    /// Every record.
    pub fn all(&self) -> Vec<CustomSecret> {
        self.lock().clone()
    }

    /// The records `sandbox` uses: for each variable its own, else the
    /// global one.
    pub fn effective(&self, sandbox: &str) -> Vec<CustomSecret> {
        let all = self.lock();
        let mut out: Vec<CustomSecret> = all
            .iter()
            .filter(|r| r.sandbox.as_deref() == Some(sandbox))
            .cloned()
            .collect();
        for g in all.iter().filter(|r| r.sandbox.is_none()) {
            if !out.iter().any(|r| r.env == g.env) {
                out.push(g.clone());
            }
        }
        out
    }

    /// Stores a value and its record. An existing one for the same variable
    /// in the same scope is replaced only with `force`, and keeps its
    /// placeholder. Returns the record and whether one was replaced.
    pub fn set(
        &self,
        store: &dyn SecretStore,
        spec: Spec,
        value: &str,
        force: bool,
    ) -> Result<(CustomSecret, bool), SecretError> {
        let mut records = self.lock();
        let sandbox = match &spec.scope {
            Scope::Global => None,
            Scope::Sandbox(id) => Some(id.clone()),
        };
        let existing = records
            .iter()
            .position(|r| r.sandbox == sandbox && r.env == spec.env);
        if existing.is_some() && !force {
            return Err(SecretError::Invalid(format!(
                "a custom secret for {} is already stored here; pass --force to replace it",
                spec.env
            )));
        }
        let placeholder = match existing {
            Some(i) => records[i].placeholder.clone(),
            None => new_placeholder()?,
        };
        let record = CustomSecret {
            sandbox,
            env: spec.env,
            hosts: spec.hosts,
            headers: spec.headers,
            placeholder,
        };
        let mut next = records.clone();
        match existing {
            Some(i) => next[i] = record.clone(),
            None => next.push(record.clone()),
        }
        store.set(&spec.scope, &record.name(), value)?;
        if let Err(e) = self.save(&next) {
            // Leave nothing half-stored: a new value without a record
            // would never be used or listed.
            if existing.is_none() {
                let _ = store.remove(&spec.scope, &record.name());
            }
            return Err(e);
        }
        *records = next;
        Ok((record, existing.is_some()))
    }

    /// Removes a record and its value. Whether there was one.
    pub fn remove(
        &self,
        store: &dyn SecretStore,
        scope: &Scope,
        env: &str,
    ) -> Result<bool, SecretError> {
        let mut records = self.lock();
        let Some(i) = records
            .iter()
            .position(|r| r.scope() == *scope && r.env == env)
        else {
            return Ok(false);
        };
        let mut next = records.clone();
        let gone = next.remove(i);
        self.save(&next)?;
        *records = next;
        store.remove(scope, &gone.name())?;
        Ok(true)
    }

    /// Removes every record scoped to one sandbox, and their values.
    pub fn remove_sandbox(&self, store: &dyn SecretStore, id: &str) -> Result<(), SecretError> {
        let mut records = self.lock();
        let (gone, kept): (Vec<_>, Vec<_>) = records
            .iter()
            .cloned()
            .partition(|r| r.sandbox.as_deref() == Some(id));
        if gone.is_empty() {
            return Ok(());
        }
        self.save(&kept)?;
        *records = kept;
        for r in gone {
            store.remove(&r.scope(), &r.name())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::secrets::FileStore;

    fn hosts(h: &[&str]) -> Result<Vec<Resource>, SecretError> {
        parse_hosts(&h.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    fn err<T: std::fmt::Debug>(r: Result<T, SecretError>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn hosts_are_names_never_everything() {
        let h = hosts(&["API.Example.com", "*.example.org", "**.example.net:443"]).unwrap();
        let shown: Vec<String> = h.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            ["api.example.com", "*.example.org", "**.example.net"]
        );
        assert_eq!(hosts(&["a.example.com", "A.example.com"]).unwrap().len(), 1);
        assert!(err(hosts(&[])).contains("--host"));
        assert!(err(hosts(&["**"])).contains("every host"));
        assert!(err(hosts(&["**:443"])).contains("every host"));
        assert!(err(hosts(&["*"])).contains("'*'"));
        assert!(err(hosts(&["**.com"])).contains("top-level domain"));
        assert!(err(hosts(&["*.com"])).contains("top-level domain"));
        assert!(err(hosts(&["10.0.0.0/8"])).contains("not an address"));
        assert!(err(hosts(&["1.2.3.4"])).contains("not an address"));
        assert!(err(hosts(&["api.example.com:80"])).contains("HTTPS"));
        assert!(err(hosts(&["api.*.com"])).contains("first label"));
    }

    #[test]
    fn wildcards_match_like_network_rules() {
        let r = CustomSecret {
            sandbox: None,
            env: "API_KEY".into(),
            hosts: hosts(&["api.example.com", "*.one.example", "**.deep.example"]).unwrap(),
            headers: vec![],
            placeholder: "sbx-cs-x".into(),
        };
        assert!(r.sends_to("api.example.com"));
        assert!(r.sends_to("API.EXAMPLE.COM."));
        assert!(!r.sends_to("example.com"));
        assert!(!r.sends_to("evil-api.example.com"));
        assert!(r.sends_to("a.one.example"));
        assert!(!r.sends_to("a.b.one.example"));
        assert!(!r.sends_to("one.example"));
        assert!(r.sends_to("a.b.deep.example"));
        assert!(!r.sends_to("deep.example"));
        assert_eq!(r.effective_headers(), DEFAULT_HEADERS);
    }

    #[test]
    fn env_names_are_checked() {
        assert_eq!(parse_env("MY_API_KEY").unwrap(), "MY_API_KEY");
        assert_eq!(parse_env("_x9").unwrap(), "_x9");
        assert!(err(parse_env("")).contains("not a variable name"));
        assert!(err(parse_env("9LIVES")).contains("not a variable name"));
        assert!(err(parse_env("A-B")).contains("not a variable name"));
        assert!(err(parse_env("A/B")).contains("not a variable name"));
        assert!(err(parse_env("GH_TOKEN")).contains("sbx secret set github"));
        assert!(err(parse_env("ANTHROPIC_API_KEY")).contains("anthropic"));
        assert!(err(parse_env("SSL_CERT_FILE")).contains("CA"));
    }

    #[test]
    fn headers_are_checked() {
        let h = |v: &[&str]| parse_headers(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            h(&["X-Api-Key", "authorization", "x-api-key"]).unwrap(),
            ["x-api-key", "authorization"]
        );
        assert!(h(&[]).unwrap().is_empty());
        assert!(err(h(&["Host"])).contains("controls"));
        assert!(err(h(&["content-length"])).contains("controls"));
        assert!(err(h(&["bad header"])).contains("not a header name"));
        for d in DEFAULT_HEADERS {
            assert!(sbx_gateway::injectable(&HeaderName::from_static(d)), "{d}");
        }
    }

    #[test]
    fn values_are_at_least_eight_characters() {
        assert!(validate_value("12345678").is_ok());
        assert!(err(validate_value("1234567")).contains("at least 8"));
        assert!(validate_value("has a space").is_err());
    }

    #[test]
    fn set_replace_scope_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("s.json"));
        let path = dir.path().join("custom.json");
        let custom = CustomSecrets::load(path.clone()).unwrap();
        let spec = |scope: Scope, host: &str| Spec {
            scope,
            env: "API_KEY".into(),
            hosts: hosts(&[host]).unwrap(),
            headers: vec![],
        };

        let (g, replaced) = custom
            .set(
                &store,
                spec(Scope::Global, "api.example.com"),
                "global-value",
                false,
            )
            .unwrap();
        assert!(!replaced);
        assert!(g.placeholder.starts_with("sbx-cs-") && g.placeholder.len() == 39);
        assert_eq!(g.name(), "custom:API_KEY");
        assert_eq!(
            store
                .get(&Scope::Global, "custom:API_KEY")
                .unwrap()
                .unwrap(),
            "global-value"
        );
        // The record file never holds the value, and is the user's only.
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(!file.contains("global-value"), "{file}");
        assert!(file.contains("api.example.com"), "{file}");
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Replacing needs force, and keeps the placeholder.
        assert!(
            err(custom.set(
                &store,
                spec(Scope::Global, "x.example.com"),
                "another-1",
                false
            ))
            .contains("--force")
        );
        let (g2, replaced) = custom
            .set(
                &store,
                spec(Scope::Global, "x.example.com"),
                "another-1",
                true,
            )
            .unwrap();
        assert!(replaced);
        assert_eq!(g2.placeholder, g.placeholder);
        assert_eq!(custom.all().len(), 1);

        // A sandbox's own wins over the global one, and goes with it.
        let sb = Scope::Sandbox("sb1".into());
        let (mine, _) = custom
            .set(
                &store,
                spec(sb.clone(), "mine.example.com"),
                "mine-value",
                false,
            )
            .unwrap();
        assert_ne!(mine.placeholder, g.placeholder);
        assert_eq!(custom.effective("sb1"), vec![mine.clone()]);
        assert_eq!(custom.effective("sb2"), vec![g2.clone()]);

        // Records survive a restart.
        let again = CustomSecrets::load(path.clone()).unwrap();
        assert_eq!(again.all(), custom.all());

        custom.remove_sandbox(&store, "sb1").unwrap();
        assert!(store.get(&sb, "custom:API_KEY").unwrap().is_none());
        assert_eq!(custom.effective("sb1"), vec![g2]);

        assert!(custom.remove(&store, &Scope::Global, "API_KEY").unwrap());
        assert!(!custom.remove(&store, &Scope::Global, "API_KEY").unwrap());
        assert!(store.list().unwrap().is_empty());
        assert!(custom.all().is_empty());
    }

    #[test]
    fn blocked_hosts_checks_exact_hosts_and_one_host_under_a_wildcard() {
        let secret = CustomSecret {
            sandbox: None,
            env: "TOKEN".into(),
            hosts: parse_hosts(&[
                "api.example.com".into(),
                "*.example.org".into(),
                "**.example.net".into(),
            ])
            .unwrap(),
            headers: Vec::new(),
            placeholder: "sbx-cs-0".into(),
        };
        let allow: Vec<Resource> = ["api.example.com", "**.example.net"]
            .map(|r| r.parse().unwrap())
            .to_vec();
        let blocked = secret.blocked_hosts(|d| allow.iter().any(|r| r.matches(d, Some(443))));
        assert_eq!(blocked, ["*.example.org"]);
        assert!(secret.blocked_hosts(|_| true).is_empty());
        assert_eq!(secret.blocked_hosts(|_| false).len(), 3);
    }
}
