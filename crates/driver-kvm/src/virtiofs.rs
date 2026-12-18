//! One `virtiofsd` per shared folder.
//!
//! virtiofsd confines itself best in its namespace sandbox (it pivots into
//! the shared folder, in its own user and mount namespaces). That needs
//! unprivileged user namespaces, which some hosts restrict (Ubuntu 24.04
//! does, through AppArmor, unless a profile allows them for the program).
//! Where they are not available it runs with `--sandbox=none` under a
//! Landlock ruleset instead ([`crate::confine`]): it can then read and
//! write only the shared folder (only read it, for a read-only share) and
//! create its socket.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use sbx_driver::Share;
use tokio::process::{Child, Command};

/// How virtiofsd is confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sandbox {
    /// virtiofsd's own `--sandbox=namespace`.
    Namespace,
    /// `--sandbox=none` inside a Landlock ruleset.
    Landlock,
}

impl Sandbox {
    pub fn describe(self) -> &'static str {
        match self {
            Sandbox::Namespace => "user/mount namespace sandbox",
            Sandbox::Landlock => "Landlock (unprivileged user namespaces are not available)",
        }
    }
}

/// What this virtiofsd build supports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Features {
    /// `--readonly` (virtiofsd 1.11 and later).
    pub readonly: bool,
    /// Hands its state to the next virtiofsd through the VMM
    /// (`--migration-mode`), so a saved VM's open files
    /// and cached lookups still work once it is restored.
    pub migration: bool,
    /// `--inode-file-handles`, whose default became `prefer` in newer
    /// builds.
    pub inode_file_handles: bool,
}

/// Reads [`Features`] from `virtiofsd --help`. Run once, when the driver
/// starts.
pub fn features(virtiofsd: &Path) -> Features {
    let help = std::process::Command::new(virtiofsd)
        .arg("--help")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    features_from_help(&help)
}

fn features_from_help(help: &str) -> Features {
    Features {
        readonly: help.contains("--readonly"),
        migration: help.contains("--migration-mode"),
        inode_file_handles: help.contains("--inode-file-handles"),
    }
}

/// virtiofsd's own arguments.
pub fn args(share: &Share, socket: &Path, sandbox: Sandbox, features: Features) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![
        format!("--socket-path={}", socket.display()).into(),
        {
            let mut s = OsString::from("--shared-dir=");
            s.push(&share.host_path);
            s
        },
        "--cache=auto".into(),
        "--announce-submounts".into(),
        "--log-level=warn".into(),
        match sandbox {
            Sandbox::Namespace => "--sandbox=namespace",
            Sandbox::Landlock => "--sandbox=none",
        }
        .into(),
    ];
    if share.read_only && features.readonly {
        a.push("--readonly".into());
    }
    if features.inode_file_handles {
        // O_PATH descriptors, not file handles: opening by handle needs
        // CAP_DAC_READ_SEARCH, which an unprivileged virtiofsd lacks, and
        // looking handles up opens the filesystem's mount point, which
        // Landlock keeps it out of (it would refuse to start).
        a.push("--inode-file-handles=never".into());
    }
    if features.migration {
        // Paths, not file handles: opening by handle needs
        // CAP_DAC_READ_SEARCH. The host may change the workspace while the
        // VM is saved, so a file that is gone fails for the guest alone
        // rather than failing the whole restore. (Not
        // `--migration-verify-handles`: it opens the filesystem's mount
        // point, which Landlock keeps virtiofsd out of.)
        a.extend([
            "--migration-mode=find-paths".into(),
            "--migration-on-error=guest-error".into(),
        ]);
    }
    a
}

/// The sandbox to use for `share`: a read-only share that virtiofsd cannot
/// enforce itself goes under Landlock, which can.
pub fn sandbox_for(share: &Share, preferred: Sandbox, features: Features) -> Sandbox {
    if share.read_only && !features.readonly {
        Sandbox::Landlock
    } else {
        preferred
    }
}

/// Starts virtiofsd for `share` on `socket`, its output appended to `log`,
/// and waits until it listens.
pub async fn spawn(
    virtiofsd: &Path,
    sbxd: &Path,
    share: &Share,
    socket: &Path,
    sandbox: Sandbox,
    features: Features,
    log: &Path,
) -> io::Result<Child> {
    let args = args(share, socket, sandbox, features);
    let mut cmd: Command = match sandbox {
        Sandbox::Namespace => {
            let mut c = std::process::Command::new(virtiofsd);
            c.args(&args);
            c.into()
        }
        Sandbox::Landlock => {
            let dir: PathBuf = socket.parent().unwrap_or(Path::new("/")).to_owned();
            let (ro, rw) = if share.read_only {
                (vec![share.host_path.clone()], vec![dir])
            } else {
                (vec![], vec![share.host_path.clone(), dir])
            };
            crate::confine::command(sbxd, &ro, &rw, virtiofsd, &args).into()
        }
    };
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?;
    cmd.stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .process_group(0)
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    wait_for_socket(&mut child, socket, Duration::from_secs(5))
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("virtiofsd for {}: {e}", share.host_path.display()),
            )
        })?;
    Ok(child)
}

/// Waits until `socket` exists, failing early if `child` exits.
pub async fn wait_for_socket(
    child: &mut Child,
    socket: &Path,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "exited before it listened ({status})"
            )));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "did not listen in time",
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn share(read_only: bool) -> Share {
        Share {
            tag: "ws0".into(),
            host_path: "/home/a/proj".into(),
            read_only,
        }
    }

    #[test]
    fn arguments_follow_the_sandbox() {
        let a = args(
            &share(false),
            Path::new("/r/fs0.sock"),
            Sandbox::Namespace,
            Features::default(),
        );
        let a: Vec<String> = a.into_iter().map(|s| s.into_string().unwrap()).collect();
        assert!(a.contains(&"--socket-path=/r/fs0.sock".into()));
        assert!(a.contains(&"--shared-dir=/home/a/proj".into()));
        assert!(a.contains(&"--sandbox=namespace".into()));
        assert!(!a.contains(&"--readonly".into()));
        let a = args(
            &share(true),
            Path::new("/r/fs0.sock"),
            Sandbox::Landlock,
            Features {
                readonly: true,
                ..Features::default()
            },
        );
        assert!(a.contains(&"--sandbox=none".into()));
        assert!(a.contains(&"--readonly".into()));
    }

    #[test]
    fn features_come_from_the_help_text() {
        assert_eq!(
            features_from_help("  --shared-dir <DIR>\n"),
            Features::default()
        );
        let f = features_from_help(
            "  --readonly\n  --migration-mode <MIGRATION_MODE>\n  --inode-file-handles=<MODE>\n",
        );
        assert!(f.readonly && f.migration && f.inode_file_handles);
    }

    #[test]
    fn migration_is_asked_for_only_where_supported() {
        let strs = |f| -> Vec<String> {
            args(
                &share(false),
                Path::new("/r/fs0.sock"),
                Sandbox::Namespace,
                f,
            )
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect()
        };
        assert!(
            !strs(Features::default())
                .iter()
                .any(|a| a.starts_with("--migration"))
        );
        let a = strs(Features {
            migration: true,
            ..Features::default()
        });
        assert!(a.contains(&"--migration-mode=find-paths".into()));
        assert!(a.contains(&"--migration-on-error=guest-error".into()));
        assert!(!a.contains(&"--inode-file-handles=never".into()));
        let a = strs(Features {
            inode_file_handles: true,
            ..Features::default()
        });
        assert!(a.contains(&"--inode-file-handles=never".into()));
    }

    #[test]
    fn a_read_only_share_without_readonly_support_goes_under_landlock() {
        let none = Features::default();
        let ro = Features {
            readonly: true,
            ..Features::default()
        };
        assert_eq!(
            sandbox_for(&share(true), Sandbox::Namespace, none),
            Sandbox::Landlock
        );
        assert_eq!(
            sandbox_for(&share(true), Sandbox::Namespace, ro),
            Sandbox::Namespace
        );
        assert_eq!(
            sandbox_for(&share(false), Sandbox::Namespace, none),
            Sandbox::Namespace
        );
    }
}
