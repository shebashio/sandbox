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
            let sbxd = lasting_path(sbxd);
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

/// The path for the service to name `sbxd` by, `sbxd` being resolved.
///
/// Homebrew installs each version under `<prefix>/Cellar/<formula>/<version>`
/// and deletes that directory once a newer version is installed and cleaned
/// up. What lasts is `<prefix>/opt/<formula>`, a link to whichever version is
/// current. A service naming the Cellar path stops starting after the first
/// upgrade, so an sbxd inside a Cellar is named through `opt` instead, as
/// long as that link leads to this very file.
fn lasting_path(sbxd: PathBuf) -> PathBuf {
    homebrew_opt(&sbxd)
        .filter(|opt| opt.canonicalize().is_ok_and(|p| p == sbxd))
        .unwrap_or(sbxd)
}

/// `<prefix>/opt/<formula>/bin/<name>` for a `path` of the form
/// `<prefix>/Cellar/<formula>/<version>/bin/<name>`.
fn homebrew_opt(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let bin = path.parent()?;
    let formula_dir = bin.parent()?.parent()?;
    let cellar = formula_dir.parent()?;
    if bin.file_name()? != "bin" || cellar.file_name()? != "Cellar" {
        return None;
    }
    Some(
        cellar
            .parent()?
            .join("opt")
            .join(formula_dir.file_name()?)
            .join("bin")
            .join(name),
    )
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

    #[test]
    fn homebrew_opt_maps_a_cellar_binary_to_its_opt_link() {
        for prefix in ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"] {
            assert_eq!(
                homebrew_opt(Path::new(&format!("{prefix}/Cellar/sbx/0.3.0/bin/sbxd"))),
                Some(PathBuf::from(format!("{prefix}/opt/sbx/bin/sbxd")))
            );
        }
        for other in [
            "/Users/me/.local/bin/sbxd",
            "/opt/homebrew/Cellar/sbx/0.3.0/libexec/sbxd",
            "/opt/homebrew/Caskroom/sbx/0.3.0/bin/sbxd",
            "/Cellar/sbx/bin/sbxd",
            "sbxd",
        ] {
            assert_eq!(homebrew_opt(Path::new(other)), None, "{other}");
        }
    }

    /// A Homebrew prefix in a temporary directory: `Cellar/sbx/<version>/bin/sbxd`
    /// for each version, and `opt/sbx` linked to `current`, if any.
    fn brew_prefix(versions: &[&str], current: Option<&str>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        // Resolved, as `sbxd` is by the time it reaches `lasting_path` (on
        // macOS the temporary directory is under a link, /var -> /private/var).
        let prefix = dir.path().canonicalize().unwrap();
        for v in versions {
            let bin = prefix.join("Cellar/sbx").join(v).join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("sbxd"), "").unwrap();
        }
        if let Some(v) = current {
            std::fs::create_dir_all(prefix.join("opt")).unwrap();
            std::os::unix::fs::symlink(format!("../Cellar/sbx/{v}"), prefix.join("opt/sbx"))
                .unwrap();
        }
        (dir, prefix)
    }

    #[test]
    fn a_cellar_sbxd_is_named_through_opt() {
        let (_dir, prefix) = brew_prefix(&["0.3.0"], Some("0.3.0"));
        let sbxd = prefix.join("Cellar/sbx/0.3.0/bin/sbxd");
        assert_eq!(lasting_path(sbxd), prefix.join("opt/sbx/bin/sbxd"));
    }

    #[test]
    fn a_cellar_sbxd_keeps_its_path_without_an_opt_link() {
        let (_dir, prefix) = brew_prefix(&["0.3.0"], None);
        let sbxd = prefix.join("Cellar/sbx/0.3.0/bin/sbxd");
        assert_eq!(lasting_path(sbxd.clone()), sbxd);
    }

    #[test]
    fn a_cellar_sbxd_keeps_its_path_when_opt_is_another_version() {
        // `sbx daemon install --sbxd` naming an older version on purpose.
        let (_dir, prefix) = brew_prefix(&["0.2.0", "0.3.0"], Some("0.3.0"));
        let sbxd = prefix.join("Cellar/sbx/0.2.0/bin/sbxd");
        assert_eq!(lasting_path(sbxd.clone()), sbxd);
    }

    #[test]
    fn an_sbxd_outside_a_cellar_keeps_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let sbxd = dir.path().canonicalize().unwrap().join("sbxd");
        std::fs::write(&sbxd, "").unwrap();
        assert_eq!(lasting_path(sbxd.clone()), sbxd);
    }
}
