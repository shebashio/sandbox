//! SHE BASH Sandbox wire API.
//!
//! One protobuf package, `sbx.v1`, carries both the host API (`Sandboxes`,
//! `System`), spoken by the CLI to `sbxd`, and the guest channel (`Guest`),
//! spoken by `sbxd` to `sbx-init` over vsock.

mod fleet;

/// Request fields (JSON name, type, repeated) for unary RPC discovery.
#[cfg(feature = "json")]
pub mod catalog {
    #[derive(Debug, serde::Serialize)]
    pub struct Schema {
        pub input: &'static str,
        pub output: &'static str,
        pub fields: &'static [(&'static str, &'static str, bool)],
    }
    include!(concat!(env!("OUT_DIR"), "/catalog.rs"));

    #[test]
    fn streaming_create_stays_out_of_the_unary_api() {
        assert!(schema("Sandboxes", "Create").is_some());
        assert!(schema("Sandboxes", "CreateWithProgress").is_none());
    }
}

/// Generated protobuf and gRPC types for `sbx.v1`.
pub mod v1 {
    #![allow(missing_debug_implementations, clippy::all)]
    tonic::include_proto!("sbx.v1");
    #[cfg(feature = "json")]
    include!(concat!(env!("OUT_DIR"), "/sbx.v1.serde.rs"));
}

/// vsock port `sbx-init` listens on inside the guest.
pub const GUEST_PORT: u32 = 1024;

/// Where `sbx-init` lives in every guest root disk; booted with `init=`.
/// A directory of its own, so no image layout (merged `/usr`, symlinked
/// `/sbin`) can redirect it.
pub const GUEST_INIT: &str = "/.sbx/sbx-init";

/// Where workspaces may appear inside the guest. Shared by `sbxd`, which
/// checks targets before creating a sandbox, and `sbx-init`, which checks
/// them again before mounting.
pub mod workspace {
    /// The non-root user agent commands run as.
    pub const AGENT_USER: &str = "agent";
    /// Its home directory (on the state disk).
    pub const AGENT_HOME: &str = "/home/agent";
    /// Where a `--clone` sandbox sees the host repository, read-only.
    pub const CLONE_SOURCE: &str = "/run/sandbox/source";
    /// The host remote that fetches from sandbox `name`, and its URL, which
    /// git hands to the `git-remote-sbx` helper.
    pub fn remote_name(name: &str) -> String {
        format!("sandbox-{name}")
    }
    pub fn remote_url(name: &str) -> String {
        format!("sbx::{name}")
    }
    /// Longest target accepted, in bytes.
    pub const MAX_TARGET: usize = 1024;

    /// Guest paths a workspace may not cover, hide or sit inside.
    const RESERVED: &[&str] = &[
        "/.sbx",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home/agent",
        "/lib",
        "/lib64",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/usr",
        "/var/lib/docker",
        "/var/run",
    ];

    /// Checks a guest mount target: absolute, normalised (no `.`, `..`,
    /// empty components or trailing `/`), no `:` or NUL, not a reserved path,
    /// inside one, or above one (so never `/`, `/home` or `/var`).
    pub fn check_target(target: &str) -> Result<(), String> {
        if !target.starts_with('/') || target.len() < 2 {
            return Err(format!(
                "workspace target {target:?} must be an absolute path other than /"
            ));
        }
        if target.len() > MAX_TARGET {
            return Err(format!(
                "workspace target is longer than {MAX_TARGET} bytes"
            ));
        }
        if target.contains([':', '\0']) {
            return Err(format!(
                "workspace target {target:?} may not contain ':' or NUL"
            ));
        }
        if target[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(format!(
                "workspace target {target:?} must be normalised (no '.', '..', '//' or trailing '/')"
            ));
        }
        for r in RESERVED {
            let inside = target == *r || target.starts_with(&format!("{r}/"));
            let above = r.starts_with(&format!("{target}/"));
            if inside || above {
                return Err(format!(
                    "workspace target {target:?} would cover the guest's {r}; pick another path"
                ));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::check_target;

        #[test]
        fn targets() {
            for ok in [
                "/Users/austin/src/app",
                "/home/austin/app",
                "/workspace/libs",
                "/var/www/site",
                "/tmp/x",
                "/opt/a b/c",
            ] {
                assert!(check_target(ok).is_ok(), "{ok}");
            }
            for bad in [
                "",
                "/",
                "relative",
                "/home",
                "/var",
                "/var/lib",
                "/var/lib/docker",
                "/home/agent",
                "/home/agent/x",
                "/etc/x",
                "/usr",
                "/proc/1",
                "/.sbx/state",
                "/run/sandbox",
                "/a/../etc",
                "/a/./b",
                "/a//b",
                "/a/",
                "/a:b",
                "/a\0b",
            ] {
                assert!(check_target(bad).is_err(), "{bad:?}");
            }
            assert!(check_target(&format!("/{}", "a".repeat(1024))).is_err());
        }
    }
}

/// Where the local daemon lives. Shared by `sbx` and `sbxd` so they always
/// agree on the socket path.
pub mod local {
    use std::path::{Path, PathBuf};

    /// `$SBX_HOME`, else the platform data dir + `sbx`
    /// (`~/Library/Application Support/sbx` on macOS, `$XDG_DATA_HOME/sbx`
    /// or `~/.local/share/sbx` on Linux).
    pub fn default_home() -> Option<PathBuf> {
        if let Some(h) = std::env::var_os("SBX_HOME") {
            return Some(PathBuf::from(h));
        }
        data_dir().map(|d| d.join("sbx"))
    }

    fn data_dir() -> Option<PathBuf> {
        let home = std::env::home_dir()?;
        if cfg!(target_os = "macos") {
            return Some(home.join("Library").join("Application Support"));
        }
        match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
            Some(x) if x.is_absolute() => Some(x),
            _ => Some(home.join(".local").join("share")),
        }
    }

    /// The daemon's API socket inside a home directory.
    pub fn socket_path(home: &Path) -> PathBuf {
        home.join("sbxd.sock")
    }

    #[cfg(feature = "client")]
    pub use client::{Client, ConnectError, connect, connect_as};

    #[cfg(feature = "client")]
    mod client {
        use std::path::Path;

        use hyper_util::rt::TokioIo;
        use tokio::net::UnixStream;
        use tonic::transport::{Channel, Endpoint};

        use crate::v1::{
            policies_client::PoliciesClient, sandboxes_client::SandboxesClient,
            secrets_client::SecretsClient, system_client::SystemClient,
        };

        /// Clients for one daemon, sharing one connection.
        #[derive(Debug, Clone)]
        pub struct Client {
            pub sandboxes: SandboxesClient<Channel>,
            pub policies: PoliciesClient<Channel>,
            pub secrets: SecretsClient<Channel>,
            pub system: SystemClient<Channel>,
        }

        /// Why a daemon could not be reached.
        #[derive(Debug)]
        pub enum ConnectError {
            /// Nothing listens there: sbxd is not running.
            NoSocket(std::path::PathBuf),
            Transport(std::path::PathBuf, tonic::transport::Error),
        }

        impl std::fmt::Display for ConnectError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    Self::NoSocket(p) => write!(
                        f,
                        "sbxd is not running (no socket at {}). Start it with `sbxd`.",
                        p.display()
                    ),
                    Self::Transport(p, e) => {
                        write!(f, "connecting to sbxd at {}: {e}", p.display())
                    }
                }
            }
        }

        impl std::error::Error for ConnectError {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                match self {
                    Self::NoSocket(_) => None,
                    Self::Transport(_, e) => Some(e),
                }
            }
        }

        /// Connects to the daemon listening on `socket`.
        pub async fn connect(socket: &Path) -> Result<Client, ConnectError> {
            connect_checked(socket, None).await
        }

        /// Connects to the daemon on `socket` only if it runs as `uid`,
        /// checked on every connection (reconnects too): a hosted tenant's
        /// requests reach that tenant's own sbxd or nothing.
        pub async fn connect_as(socket: &Path, uid: u32) -> Result<Client, ConnectError> {
            connect_checked(socket, Some(uid)).await
        }

        async fn connect_checked(socket: &Path, uid: Option<u32>) -> Result<Client, ConnectError> {
            if !socket.exists() {
                return Err(ConnectError::NoSocket(socket.to_owned()));
            }
            let path = socket.to_owned();
            let channel = Endpoint::from_static("http://sbxd.local.invalid")
                .connect_with_connector(tower::service_fn(move |_| {
                    let path = path.clone();
                    async move {
                        let stream = UnixStream::connect(path).await?;
                        if let Some(want) = uid {
                            let got = stream.peer_cred()?.uid();
                            if got != want {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::PermissionDenied,
                                    format!("the socket is served by uid {got}, not {want}"),
                                ));
                            }
                        }
                        Ok(TokioIo::new(stream))
                    }
                }))
                .await
                .map_err(|e| ConnectError::Transport(socket.to_owned(), e))?;
            Ok(Client {
                sandboxes: SandboxesClient::new(channel.clone()),
                policies: PoliciesClient::new(channel.clone()),
                secrets: SecretsClient::new(channel.clone()),
                system: SystemClient::new(channel),
            })
        }
    }
}

/// Writing a command line the way a shell would read it back.
pub mod shell {
    use std::borrow::Cow;

    /// `arg`, quoted for a POSIX shell when it needs to be.
    pub fn quote(arg: &str) -> Cow<'_, str> {
        let plain = !arg.is_empty()
            && arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@%+,".contains(&b));
        if plain {
            Cow::Borrowed(arg)
        } else {
            Cow::Owned(format!("'{}'", arg.replace('\'', r"'\''")))
        }
    }

    /// `argv` as one shell command line.
    pub fn join(argv: &[String]) -> String {
        argv.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ")
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn quotes_only_what_a_shell_would_split_or_expand() {
            let argv: Vec<String> = ["git", "commit", "-m", "it's done", "", "a=b", "$HOME"]
                .map(String::from)
                .into();
            assert_eq!(
                join(&argv),
                r#"git commit -m 'it'\''s done' '' a=b '$HOME'"#
            );
        }
    }
}
