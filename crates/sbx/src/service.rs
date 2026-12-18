//! `sbx daemon`: runs sbxd as a per-user service, so it starts at login and
//! comes back if it crashes. On macOS that is a launchd agent
//! ([`crate::launchd`]), on Linux a systemd user unit ([`crate::systemd`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use clap::Subcommand;
use sbx_proto::v1::{InfoRequest, InfoResponse};

/// How long a newly started sbxd may take to answer on its socket.
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(250);
/// One ping's budget: a socket that accepts but does not answer yet (sbxd
/// binds it before it has registered its sandboxes) is retried.
const PING_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Subcommand)]
pub enum DaemonCmd {
    /// Install sbxd as a service for this user (a launchd agent on macOS, a
    /// systemd user unit on Linux) and start it.
    Install {
        /// The sbxd to run (default: the one next to this sbx).
        #[arg(long)]
        sbxd: Option<PathBuf>,
        /// Print the service definition instead of installing it.
        #[arg(long)]
        print: bool,
    },
    /// Stop the service and remove it.
    Uninstall,
    /// Whether the service is installed and running.
    Status,
}

#[cfg(not(target_os = "linux"))]
use crate::launchd as platform;
#[cfg(target_os = "linux")]
use crate::systemd as platform;

pub async fn run(home: Option<&Path>, cmd: DaemonCmd) -> Result<i32> {
    match cmd {
        DaemonCmd::Install { sbxd, print } => {
            let sbxd = match sbxd {
                Some(p) => p,
                None => default_sbxd()?,
            };
            let sbxd = sbxd
                .canonicalize()
                .with_context(|| format!("no sbxd at {}", sbxd.display()))?;
            let home = home.map(std::path::absolute).transpose()?;
            platform::install_cmd(sbxd, home, print).await
        }
        DaemonCmd::Uninstall => platform::uninstall(),
        DaemonCmd::Status => platform::status(),
    }
}

/// The sbxd beside this sbx, through any symlink to it.
fn default_sbxd() -> Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.with_file_name("sbxd"))
}

/// Waits until sbxd answers on `socket`, so the next command finds it up,
/// and returns what it says about itself. sbxd binds its socket before it
/// has registered its sandboxes, so a socket that exists is not yet a
/// daemon that answers; and one left by a daemon that was killed refuses.
pub async fn wait_ready(socket: &Path, timeout: Duration) -> Result<InfoResponse> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let why = match tokio::time::timeout(PING_TIMEOUT, ping(socket)).await {
            Ok(Ok(info)) => return Ok(info),
            Ok(Err(e)) => e,
            Err(_) => anyhow!("no answer within {}s", PING_TIMEOUT.as_secs()),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(why.context(format!(
                "sbxd did not answer on {} within {}s",
                socket.display(),
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn ping(socket: &Path) -> Result<InfoResponse> {
    let mut c = crate::connect(socket).await?;
    Ok(c.system.info(InfoRequest {}).await?.into_inner())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[tokio::test]
    async fn wait_ready_gives_up_on_a_socket_nobody_serves() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sbxd.sock");
        let err = wait_ready(&socket, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("did not answer"), "{err:#}");
    }
}
