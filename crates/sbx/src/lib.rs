//! Client side of SHE BASH Sandbox: connecting to a daemon and streaming exec
//! sessions. The `sbx` binary is a thin layer of commands over this.

#![forbid(unsafe_code)]

pub mod activity;
pub mod audit;
pub mod checkpoint;
pub mod exec;
pub mod git;
pub mod idle;
pub mod inspect;
pub mod launchd;
pub mod logs;
pub mod mounts;
pub mod policy;
pub mod ports;
pub mod remote_helper;
pub mod secrets;
pub mod service;
pub mod systemd;
pub mod tui;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use hyper_util::rt::TokioIo;
use sbx_proto::v1::{
    Sandbox, StartRequest, State, policies_client::PoliciesClient,
    sandboxes_client::SandboxesClient, secrets_client::SecretsClient, system_client::SystemClient,
};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint};

/// Clients for one daemon.
#[derive(Debug, Clone)]
pub struct Client {
    pub sandboxes: SandboxesClient<Channel>,
    pub policies: PoliciesClient<Channel>,
    pub secrets: SecretsClient<Channel>,
    pub system: SystemClient<Channel>,
}

/// Resolves the socket for `home`, or the default home.
pub fn socket_for(home: Option<&Path>) -> Result<PathBuf> {
    let home = match home {
        Some(h) => h.to_owned(),
        None => sbx_proto::local::default_home()
            .context("cannot find the user data directory; set SBX_HOME")?,
    };
    Ok(sbx_proto::local::socket_path(&home))
}

/// Connects to the daemon listening on `socket`.
pub async fn connect(socket: &Path) -> Result<Client> {
    if !socket.exists() {
        return Err(anyhow!(
            "sbxd is not running (no socket at {}). Start it with `sbxd`.",
            socket.display()
        ));
    }
    let path = socket.to_owned();
    let channel = Endpoint::from_static("http://sbxd.local.invalid")
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .with_context(|| format!("connecting to sbxd at {}", socket.display()))?;
    Ok(Client {
        sandboxes: SandboxesClient::new(channel.clone()),
        policies: PoliciesClient::new(channel.clone()),
        secrets: SecretsClient::new(channel.clone()),
        system: SystemClient::new(channel),
    })
}

/// Starts `s` unless it is already running; says so on stderr, which stays
/// clear of anything a command (or git) reads from stdout.
pub async fn ensure_running(c: &mut Client, s: Sandbox) -> Result<Sandbox> {
    if s.state == i32::from(State::Running) {
        return Ok(s);
    }
    eprintln!("Starting {}…", s.name);
    Ok(c.sandboxes
        .start(StartRequest { sandbox: s.id })
        .await
        .map_err(status_error)?
        .into_inner())
}

/// Turns a gRPC status into an error message a person can act on.
pub fn status_error(s: tonic::Status) -> anyhow::Error {
    anyhow!("{}", s.message())
}

/// A sandbox state as `sbx ls` and `sbx inspect` print it.
pub fn state_name(s: i32) -> &'static str {
    match State::try_from(s).unwrap_or(State::Unspecified) {
        State::Unspecified => "unknown",
        State::Created => "created",
        State::Starting => "starting",
        State::Running => "running",
        State::Stopping => "stopping",
        State::Stopped => "stopped",
        State::Error => "error",
    }
}

/// Seconds since the Unix epoch; 0 if the clock is before it.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
