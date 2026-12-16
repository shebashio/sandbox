//! Credentials that stay on the host (`sbx secret`). A secret is stored
//! for a service, globally or for one sandbox. A sandbox gets a placeholder
//! in the environment variable the service's tools read; the gateway sends
//! the real value in its place, in the service's auth headers, to the
//! service's hosts only (see `sbx_gateway::intercept`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use http::header::HeaderName;
use sbx_gateway::{Binding, Credentials};
use serde::{Deserialize, Serialize};

/// A service a secret can be stored for: which hosts get it, in which
/// headers, and what the sandbox sees instead.
#[derive(Debug, Clone, Copy)]
pub struct Service {
    pub name: &'static str,
    /// Environment variables set to the placeholder in the sandbox.
    pub env: &'static [&'static str],
    /// Hosts the secret is sent to (exact names, on port 443).
    pub hosts: &'static [&'static str],
    /// Lowercase headers it may be sent in.
    pub headers: &'static [&'static str],
    /// What the sandbox holds instead of the secret.
    pub placeholder: &'static str,
}

const BEARER: &[&str] = &["authorization"];

/// The built-in services, as in Docker Sandboxes.
pub const SERVICES: &[Service] = &[
    Service {
        name: "anthropic",
        env: &["ANTHROPIC_API_KEY"],
        hosts: &[
            "api.anthropic.com",
            "console.anthropic.com",
            "claude.ai",
            "mcp-proxy.anthropic.com",
        ],
        headers: &["x-api-key", "authorization"],
        placeholder: "sk-ant-api03-sbx-proxy-managed",
    },
    Service {
        name: "cursor",
        env: &["CURSOR_API_KEY"],
        hosts: &[
            "api2.cursor.sh",
            "api3.cursor.sh",
            "repo42.cursor.sh",
            "cursor.com",
        ],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-cursor",
    },
    Service {
        name: "droid",
        env: &["FACTORY_API_KEY"],
        hosts: &["api.factory.ai", "app.factory.ai", "relay.factory.ai"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-droid",
    },
    Service {
        name: "github",
        env: &["GH_TOKEN", "GITHUB_TOKEN"],
        hosts: &[
            "api.github.com",
            "github.com",
            "raw.githubusercontent.com",
            "gist.github.com",
            "copilot.github.com",
            "api.githubcopilot.com",
        ],
        headers: BEARER,
        // Shaped like a real token, so tools that check the format start.
        placeholder: "gho_sbxproxymanaged000000000000000000000",
    },
    Service {
        name: "google",
        env: &["GOOGLE_API_KEY", "GEMINI_API_KEY"],
        hosts: &[
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "aiplatform.googleapis.com",
            "vertexai.googleapis.com",
        ],
        headers: &["x-goog-api-key", "authorization"],
        placeholder: "sbx-proxy-managed-google",
    },
    Service {
        name: "groq",
        env: &["GROQ_API_KEY"],
        hosts: &["api.groq.com"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-groq",
    },
    Service {
        name: "mistral",
        env: &["MISTRAL_API_KEY"],
        hosts: &["api.mistral.ai"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-mistral",
    },
    Service {
        name: "nebius",
        env: &["NEBIUS_API_KEY"],
        hosts: &["api.studio.nebius.com", "api.tokenfactory.nebius.com"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-nebius",
    },
    Service {
        name: "openai",
        env: &["OPENAI_API_KEY"],
        hosts: &[
            "api.openai.com",
            "openai.com",
            "chatgpt.com",
            "www.chatgpt.com",
        ],
        headers: BEARER,
        placeholder: "sk-sbx-proxy-managed",
    },
    Service {
        name: "openrouter",
        env: &["OPENROUTER_API_KEY"],
        hosts: &["openrouter.ai"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-openrouter",
    },
    Service {
        name: "xai",
        env: &["XAI_API_KEY"],
        hosts: &["api.x.ai"],
        headers: BEARER,
        placeholder: "sbx-proxy-managed-xai",
    },
];

pub fn service(name: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.name == name)
}

/// Whose a secret is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Global,
    /// A sandbox id.
    Sandbox(String),
}

impl Scope {
    fn account(&self, service: &str) -> String {
        match self {
            Self::Global => format!("global/{service}"),
            Self::Sandbox(id) => format!("sandbox/{id}/{service}"),
        }
    }

    fn parse_account(account: &str) -> Option<(Self, String)> {
        let parts: Vec<&str> = account.split('/').collect();
        match parts.as_slice() {
            ["global", service] => Some((Self::Global, (*service).to_owned())),
            ["sandbox", id, service] => {
                Some((Self::Sandbox((*id).to_owned()), (*service).to_owned()))
            }
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("{0}")]
    Invalid(String),
    #[error("secret store: {0}")]
    Store(String),
}

/// Where secret values live. Values are read when needed and never cached.
pub trait SecretStore: Send + Sync + fmt::Debug + 'static {
    fn get(&self, scope: &Scope, service: &str) -> Result<Option<String>, SecretError>;
    fn set(&self, scope: &Scope, service: &str, value: &str) -> Result<(), SecretError>;
    /// Whether there was one to remove.
    fn remove(&self, scope: &Scope, service: &str) -> Result<bool, SecretError>;
    /// What is stored (never the values).
    fn list(&self) -> Result<Vec<(Scope, String)>, SecretError>;
}

/// Checks a value before it is stored: it goes into an HTTP header as it
/// is, so it must be visible ASCII.
pub fn validate(value: &str) -> Result<(), SecretError> {
    if value.is_empty() {
        return Err(SecretError::Invalid("the secret is empty".into()));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(SecretError::Invalid(
            "the secret has spaces, control characters or non-ASCII characters; \
             it is sent as an HTTP header value"
                .into(),
        ));
    }
    Ok(())
}

/// A JSON file readable only by the user: for Linux hosts and tests.
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileData {
    /// Account (as in the keychain) → value.
    secrets: BTreeMap<String, String>,
}

impl FileStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn read(&self) -> Result<FileData, SecretError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| SecretError::Store(format!("{}: {e}", self.path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileData::default()),
            Err(e) => Err(SecretError::Store(format!("{}: {e}", self.path.display()))),
        }
    }

    fn write(&self, data: &FileData) -> Result<(), SecretError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let err = |e: std::io::Error| SecretError::Store(format!("{}: {e}", self.path.display()));
        let tmp = self.path.with_extension("tmp");
        let bytes = serde_json::to_vec(data).map_err(|e| SecretError::Store(e.to_string()))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(err)?;
        f.write_all(&bytes).map_err(err)?;
        f.sync_all().map_err(err)?;
        std::fs::rename(&tmp, &self.path).map_err(err)
    }
}

impl SecretStore for FileStore {
    fn get(&self, scope: &Scope, service: &str) -> Result<Option<String>, SecretError> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.secrets.get(&scope.account(service)).cloned())
    }

    fn set(&self, scope: &Scope, service: &str, value: &str) -> Result<(), SecretError> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut data = self.read()?;
        data.secrets
            .insert(scope.account(service), value.to_owned());
        self.write(&data)
    }

    fn remove(&self, scope: &Scope, service: &str) -> Result<bool, SecretError> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut data = self.read()?;
        let had = data.secrets.remove(&scope.account(service)).is_some();
        if had {
            self.write(&data)?;
        }
        Ok(had)
    }

    fn list(&self) -> Result<Vec<(Scope, String)>, SecretError> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self
            .read()?
            .secrets
            .keys()
            .filter_map(|a| Scope::parse_account(a))
            .collect())
    }
}

/// The user's login keychain (macOS), one generic password per secret.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct KeychainStore {
    service: String,
}

#[cfg(target_os = "macos")]
impl KeychainStore {
    /// The keychain item service all of sbx's secrets are filed under.
    pub const SERVICE: &'static str = "dev.shebash.sbx";

    pub fn new() -> Self {
        Self {
            service: Self::SERVICE.to_owned(),
        }
    }
}

#[cfg(target_os = "macos")]
impl Default for KeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[cfg(target_os = "macos")]
impl SecretStore for KeychainStore {
    fn get(&self, scope: &Scope, service: &str) -> Result<Option<String>, SecretError> {
        match security_framework::passwords::get_generic_password(
            &self.service,
            &scope.account(service),
        ) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| SecretError::Store("a stored secret is not UTF-8".into())),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(SecretError::Store(e.to_string())),
        }
    }

    fn set(&self, scope: &Scope, service: &str, value: &str) -> Result<(), SecretError> {
        security_framework::passwords::set_generic_password(
            &self.service,
            &scope.account(service),
            value.as_bytes(),
        )
        .map_err(|e| SecretError::Store(e.to_string()))
    }

    fn remove(&self, scope: &Scope, service: &str) -> Result<bool, SecretError> {
        match security_framework::passwords::delete_generic_password(
            &self.service,
            &scope.account(service),
        ) {
            Ok(()) => Ok(true),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
            Err(e) => Err(SecretError::Store(e.to_string())),
        }
    }

    fn list(&self) -> Result<Vec<(Scope, String)>, SecretError> {
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
        let found = match ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(&self.service)
            .load_attributes(true)
            .limit(Limit::All)
            .search()
        {
            Ok(found) => found,
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(Vec::new()),
            Err(e) => return Err(SecretError::Store(e.to_string())),
        };
        let mut out: Vec<(Scope, String)> = found
            .iter()
            .filter_map(|r| r.simplify_dict())
            .filter_map(|d| d.get("acct").and_then(|a| Scope::parse_account(a)))
            .collect();
        out.sort();
        Ok(out)
    }
}

/// The store for this host: the keychain on macOS unless `file` is asked
/// for (`SBX_SECRET_STORE=file`), a file in `SBX_HOME` elsewhere.
pub fn default_store(file: PathBuf, prefer_file: bool) -> Arc<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    if !prefer_file {
        return Arc::new(KeychainStore::new());
    }
    let _ = prefer_file;
    Arc::new(FileStore::new(file))
}

/// The secret a sandbox uses for a service: its own, else the global one.
pub fn effective(
    store: &dyn SecretStore,
    sandbox: &str,
    service: &str,
) -> Result<Option<String>, SecretError> {
    if let Some(v) = store.get(&Scope::Sandbox(sandbox.to_owned()), service)? {
        return Ok(Some(v));
    }
    store.get(&Scope::Global, service)
}

/// The gateway's view of the store.
#[derive(Debug)]
pub struct StoreCredentials(pub Arc<dyn SecretStore>);

impl Credentials for StoreCredentials {
    fn bindings(&self, sandbox: &str, host: &str) -> Vec<Binding> {
        let host = host.to_ascii_lowercase();
        SERVICES
            .iter()
            .filter(|s| s.hosts.contains(&host.as_str()))
            .filter_map(|s| match effective(&*self.0, sandbox, s.name) {
                Ok(Some(secret)) => Some(Binding {
                    service: s.name.to_owned(),
                    placeholder: s.placeholder.to_owned(),
                    headers: s
                        .headers
                        .iter()
                        .filter_map(|h| HeaderName::from_bytes(h.as_bytes()).ok())
                        .collect(),
                    secret,
                }),
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(event = "secret.unreadable", sandbox, service = s.name, error = %e);
                    None
                }
            })
            .collect()
    }
}

/// Environment for a sandbox's processes: the placeholder for each service
/// it has a secret for.
pub fn placeholder_env(store: &dyn SecretStore, sandbox: &str) -> Vec<(String, String)> {
    let mut env = Vec::new();
    for s in SERVICES {
        if matches!(effective(store, sandbox, s.name), Ok(Some(_))) {
            for var in s.env {
                env.push(((*var).to_owned(), s.placeholder.to_owned()));
            }
        }
    }
    env
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn service_table_is_consistent() {
        let mut names = std::collections::HashSet::new();
        for s in SERVICES {
            assert!(names.insert(s.name), "duplicate {}", s.name);
            assert!(!s.env.is_empty() && !s.hosts.is_empty() && !s.headers.is_empty());
            for h in s.headers {
                assert_eq!(*h, h.to_ascii_lowercase());
                assert!(HeaderName::from_bytes(h.as_bytes()).is_ok());
            }
            // A placeholder must be unmistakable in a header, and not one
            // another service's contains.
            assert!(s.placeholder.len() >= 16, "{}", s.name);
            for o in SERVICES.iter().filter(|o| o.name != s.name) {
                assert!(
                    !o.placeholder.contains(s.placeholder),
                    "{} in {}",
                    s.name,
                    o.name
                );
            }
        }
        assert_eq!(service("github").unwrap().placeholder.len(), 40);
    }

    #[test]
    fn file_store_scopes_and_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secrets.json");
        let store = FileStore::new(path.clone());
        assert!(store.list().unwrap().is_empty());
        store.set(&Scope::Global, "github", "gho_global").unwrap();
        store
            .set(&Scope::Sandbox("sb1".into()), "github", "gho_mine")
            .unwrap();
        assert_eq!(
            effective(&store, "sb1", "github").unwrap().unwrap(),
            "gho_mine"
        );
        assert_eq!(
            effective(&store, "sb2", "github").unwrap().unwrap(),
            "gho_global"
        );
        assert_eq!(
            store.list().unwrap(),
            vec![
                (Scope::Global, "github".into()),
                (Scope::Sandbox("sb1".into()), "github".into())
            ]
        );
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            store
                .remove(&Scope::Sandbox("sb1".into()), "github")
                .unwrap()
        );
        assert!(
            !store
                .remove(&Scope::Sandbox("sb1".into()), "github")
                .unwrap()
        );
        assert_eq!(
            effective(&store, "sb1", "github").unwrap().unwrap(),
            "gho_global"
        );
    }

    #[test]
    fn bindings_and_env_follow_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn SecretStore> = Arc::new(FileStore::new(dir.path().join("s.json")));
        let creds = StoreCredentials(store.clone());
        assert!(creds.bindings("sb1", "api.anthropic.com").is_empty());
        assert!(placeholder_env(&*store, "sb1").is_empty());
        store
            .set(&Scope::Global, "anthropic", "sk-ant-real")
            .unwrap();
        let b = creds.bindings("sb1", "API.Anthropic.com");
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].secret, "sk-ant-real");
        assert!(!format!("{b:?}").contains("sk-ant-real"));
        assert!(creds.bindings("sb1", "evil.example.com").is_empty());
        assert_eq!(
            placeholder_env(&*store, "sb1"),
            vec![(
                "ANTHROPIC_API_KEY".to_owned(),
                "sk-ant-api03-sbx-proxy-managed".to_owned()
            )]
        );
    }

    #[test]
    fn values_must_fit_a_header() {
        assert!(validate("sk-ant-api03-abc").is_ok());
        assert!(validate("").is_err());
        assert!(validate("has space").is_err());
        assert!(validate("line\nbreak").is_err());
        assert!(validate("caf\u{e9}").is_err());
    }

    /// Writes, reads and deletes a real keychain item. Not run by default:
    /// a keychain may ask the user to allow access.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "touches the login keychain"]
    fn keychain_round_trip() {
        let store = KeychainStore {
            service: "dev.shebash.sbx.test".into(),
        };
        let scope = Scope::Sandbox("keychain-test".into());
        store.set(&scope, "github", "gho_test_value").unwrap();
        assert_eq!(
            store.get(&scope, "github").unwrap().unwrap(),
            "gho_test_value"
        );
        assert!(
            store
                .list()
                .unwrap()
                .contains(&(scope.clone(), "github".into()))
        );
        assert!(store.remove(&scope, "github").unwrap());
        assert!(store.get(&scope, "github").unwrap().is_none());
    }
}
