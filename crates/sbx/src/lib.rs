//! Client side of SHE BASH Sandbox: connecting to a daemon and streaming exec
//! sessions. The `sbx` binary is a thin layer of commands over this.

#![forbid(unsafe_code)]

pub mod activity;
pub mod audit;
pub mod blueprints;
mod bootstrap;
pub mod bulk;
pub mod checkpoint;
pub mod exec;
pub mod explorer;
mod fleet;
pub mod git;
pub mod history;
pub mod hooks;
pub mod idle;
pub mod inspect;
pub mod inventory;
pub mod kube;
pub mod launchd;
pub mod list;
pub mod logs;
pub mod mounts;
pub mod onboard;
pub mod policy;
pub mod ports;
pub mod registry;
pub mod remote_helper;
pub mod secrets;
pub mod service;
pub mod systemd;
pub mod tui;
pub mod tunnel;
pub mod web;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use sbx_proto::v1::{Sandbox, StartRequest, State};

pub use sbx_proto::local::Client;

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
    Ok(sbx_proto::local::connect(socket).await?)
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
