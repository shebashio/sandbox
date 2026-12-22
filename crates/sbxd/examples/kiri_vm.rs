//! Apple Silicon P0 only. Set SBX_HOME to a private temporary directory
//! containing "p0" and SBX_SECRET_STORE=file in both the daemon and CLI shells.
//! cargo run -p sbxd --example kiri_vm -- --guest-dir PATH -- /absolute/bridge ARGS...
//! Each networked boot gives the bridge a connected datagram socket on fd 0.
//! Use disposable workspaces. Local port publication, policy and secret
//! injection do not apply to the real VM link. The bridge must stay foreground.

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("kiri_vm requires Apple Silicon macOS")
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mac::run().await
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod mac {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixDatagram;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::{env, fs};

    use anyhow::{Context, Result, ensure};
    use clap::Parser;
    use driver_vz::VzDriver;
    use nix::unistd::Uid;
    use sbx_driver::{BoxConn, Caps, Driver, DriverError, HostCheck, StopMode, VmSpec, VmStatus};
    use sbxd::{daemon::Daemon, paths::Paths, templates::OciTemplates};
    use tokio::signal::unix::{SignalKind, signal};
    use tracing_subscriber::prelude::*;

    #[derive(Parser)]
    #[command(about = "Isolated Kiri P0 VM daemon (test only)")]
    struct Args {
        #[arg(long)]
        guest_dir: PathBuf,
        /// Absolute bridge executable followed by its arguments.
        #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
        bridge: Vec<OsString>,
    }

    // Never accept an arbitrary TMPDIR as proof of isolation.
    fn temp_relative(path: &Path) -> Result<&Path> {
        if let Ok(rel) = path.strip_prefix("/private/tmp") {
            return Ok(rel);
        }
        let tmp = env::temp_dir().canonicalize()?;
        ensure!(
            tmp.starts_with("/private/var/folders") && tmp.ends_with("T"),
            "use a directory under /private/tmp or the macOS user temp directory"
        );
        path.strip_prefix(tmp).context("outside temporary storage")
    }

    fn test_home(path: &Path) -> Result<PathBuf> {
        ensure!(
            path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
            "SBX_HOME must be absolute without .."
        );
        let parent = path.parent().context("invalid SBX_HOME")?.canonicalize()?;
        let home = parent.join(path.file_name().context("invalid SBX_HOME")?);
        let rel = temp_relative(&home)?;
        ensure!(
            rel.to_string_lossy().contains("p0"),
            "temporary SBX_HOME must contain p0"
        );
        if !home.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(&home)?;
        }
        let meta = home.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == Uid::effective().as_raw()
                && meta.permissions().mode() & 0o077 == 0,
            "SBX_HOME must be a private, owned directory (0700), never a symlink"
        );
        for entry in fs::read_dir(&home)? {
            ensure!(!entry?.file_type()?.is_symlink(), "symlink in test home");
        }
        Ok(home)
    }

    // Cargo's ordinary example binary lacks the VZ entitlement. Sign only a
    // private copy and supervise it so termination also cleans up the copy.
    async fn launch_signed(home: &Path) -> Result<()> {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;

        let dir = tempfile::tempdir_in(home)?;
        let exe = dir.path().join("kiri_vm");
        let plist = dir.path().join("vz.entitlements");
        fs::copy(env::current_exe()?, &exe)?;
        fs::write(&plist, include_bytes!("../sbxd.entitlements"))?;
        let signed = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(plist)
            .arg(&exe)
            .status()?;
        ensure!(signed.success(), "could not sign the temporary VZ example");
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut child = tokio::process::Command::new(exe)
            .args(env::args_os().skip(1))
            .env("KIRI_VM_SIGNED_CHILD", "1")
            .kill_on_drop(true)
            .spawn()?;
        let status = tokio::select! {
            status = child.wait() => Some(status?),
            _ = term.recv() => None,
            _ = interrupt.recv() => None,
        };
        let status = match status {
            Some(status) => status,
            None => {
                if let Some(pid) = child.id() {
                    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
                }
                child.wait().await?
            }
        };
        ensure!(status.success(), "kiri_vm exited with {status}");
        Ok(())
    }

    #[derive(Debug)]
    struct Link {
        child: tokio::process::Child,
        // Never read, write or forward this endpoint.
        _blackhole: UnixDatagram,
    }

    impl Link {
        fn open(bridge: &[OsString], frames: OwnedFd) -> Result<(Self, OwnedFd), DriverError> {
            let (gateway, peer) = UnixDatagram::pair()?;
            let mut cmd = Command::new(&bridge[0]);
            cmd.args(&bridge[1..])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .stdin(Stdio::from(frames));
            let child = tokio::process::Command::from(cmd)
                .kill_on_drop(true)
                .spawn()?;
            Ok((
                Self {
                    child,
                    _blackhole: peer,
                },
                gateway.into(),
            ))
        }
    }

    struct Kiri {
        vz: VzDriver,
        home: PathBuf,
        bridge: Vec<OsString>,
        links: Mutex<HashMap<String, Link>>,
    }

    // Bridge arguments can contain sensitive transport settings.
    impl std::fmt::Debug for Kiri {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Kiri").finish_non_exhaustive()
        }
    }

    impl Kiri {
        async fn disconnect(&self, id: &str) {
            let link = self
                .links
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
            if let Some(mut link) = link {
                let _ = link.child.kill().await;
            }
        }
    }

    #[async_trait::async_trait]
    impl Driver for Kiri {
        fn name(&self) -> &'static str {
            "kiri-vz-p0"
        }
        fn capabilities(&self) -> Caps {
            self.vz.capabilities()
        }
        async fn host_checks(&self) -> Vec<HostCheck> {
            self.vz.host_checks().await
        }
        async fn create(&self, spec: &VmSpec) -> sbx_driver::Result<()> {
            for share in &spec.shares {
                let path = share.host_path.canonicalize()?;
                if !temp_relative(&path).is_ok_and(|rel| !rel.as_os_str().is_empty())
                    || self.home.starts_with(&path)
                    || path.starts_with(&self.home)
                {
                    return Err(DriverError::Invalid(
                        "use a disposable temporary workspace separate from SBX_HOME".into(),
                    ));
                }
            }
            self.vz.create(spec).await
        }
        async fn start(&self, id: &str) -> sbx_driver::Result<()> {
            self.vz.start(id).await
        }
        async fn stop(&self, id: &str, mode: StopMode) -> sbx_driver::Result<()> {
            self.vz.stop(id, mode).await?;
            self.disconnect(id).await;
            Ok(())
        }
        async fn status(&self, id: &str) -> sbx_driver::Result<VmStatus> {
            let status = self.vz.status(id).await?;
            if matches!(status, VmStatus::Stopped | VmStatus::Error(_)) {
                self.disconnect(id).await;
            }
            Ok(status)
        }
        async fn delete(&self, id: &str) -> sbx_driver::Result<()> {
            self.vz.delete(id).await?;
            self.disconnect(id).await;
            Ok(())
        }
        async fn connect(&self, id: &str, port: u32) -> sbx_driver::Result<BoxConn> {
            self.vz.connect(id, port).await
        }
        async fn save(&self, id: &str, path: &Path) -> sbx_driver::Result<()> {
            self.vz.save(id, path).await?;
            self.disconnect(id).await;
            Ok(())
        }
        async fn restore(&self, id: &str, path: &Path) -> sbx_driver::Result<()> {
            self.vz.restore(id, path).await
        }
        async fn take_network(&self, id: &str) -> sbx_driver::Result<OwnedFd> {
            let frames = self.vz.take_network(id).await?;
            self.disconnect(id).await;
            let (link, gateway) = Link::open(&self.bridge, frames)?;
            self.links
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id.into(), link);
            Ok(gateway)
        }
    }

    pub async fn run() -> Result<()> {
        let args = Args::parse();
        ensure!(
            env::var("SBX_SECRET_STORE").as_deref() == Ok("file"),
            "set SBX_SECRET_STORE=file"
        );
        let bridge = Path::new(&args.bridge[0]);
        ensure!(
            bridge.is_absolute() && bridge.is_file() && bridge.metadata()?.mode() & 0o111 != 0,
            "provide an absolute executable bridge path after --"
        );
        let guest = args.guest_dir.canonicalize().context("guest directory")?;
        for file in [
            sbxd::paths::KERNEL_FILE,
            sbxd::paths::BUILDER_DISK_FILE,
            sbxd::paths::INIT_FILE,
        ] {
            ensure!(guest.join(file).is_file(), "missing guest asset {file}");
        }
        let home = test_home(Path::new(
            &env::var_os("SBX_HOME").context("set a temporary SBX_HOME")?,
        ))?;
        if env::var_os("KIRI_VM_SIGNED_CHILD").is_none() {
            return launch_signed(&home).await;
        }
        let paths = Paths::new(home, Some(guest));
        paths.ensure()?;
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let listener = sbxd::bind_socket(&paths.socket).await?;
        let audit = Arc::new(sbx_audit::AuditLog::open(&paths.audit)?);
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(tracing_subscriber::filter::LevelFilter::INFO),
            )
            .with(sbx_audit::layer(audit.clone()))
            .init();
        let driver = Arc::new(Kiri {
            vz: VzDriver::new()?,
            home: paths.home.clone(),
            bridge: args.bridge,
            links: Mutex::default(),
        });
        let templates = Arc::new(OciTemplates::new(
            paths.clone(),
            driver.clone(),
            sbx_image::Policy::builtin(),
            false,
        ));
        let daemon = Arc::new(Daemon::new(paths.clone(), driver, templates)?);
        daemon.restore().await?;
        tracing::info!(
            event = "daemon.start",
            driver = "kiri-vz-p0",
            "test only: external bridge owns VM traffic"
        );
        let result = sbxd::serve(daemon.clone(), listener, async move {
            tokio::select! { _ = term.recv() => (), _ = interrupt.recv() => () }
        })
        .await;
        daemon.stop_all().await;
        let _ = fs::remove_file(&paths.socket);
        audit.shutdown();
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bridge_args_are_literal_and_require_separator() -> Result<()> {
            let args = Args::try_parse_from([
                "kiri_vm",
                "--guest-dir",
                "/guest",
                "--",
                "/bin/bridge",
                "bridge",
                "--name",
                "a b",
            ])?;
            assert_eq!(args.bridge, ["/bin/bridge", "bridge", "--name", "a b"]);
            assert!(
                Args::try_parse_from(["kiri_vm", "--guest-dir", "/guest", "/bin/bridge"]).is_err()
            );
            Ok(())
        }

        #[test]
        fn home_must_be_private_and_temporary() -> Result<()> {
            let dir = tempfile::tempdir_in("/private/tmp")?;
            let home = dir.path().join("kiri-p0");
            assert_eq!(test_home(&home)?, home);
            assert!(test_home(Path::new("/p0")).is_err());
            assert!(test_home(Path::new("/private/tmp/sbx")).is_err());
            assert!(test_home(&home.join("../p0")).is_err());
            let alias = dir.path().join("p0-link");
            std::os::unix::fs::symlink(&home, &alias)?;
            assert!(test_home(&alias).is_err());
            fs::set_permissions(&home, fs::Permissions::from_mode(0o755))?;
            assert!(test_home(&home).is_err());
            Ok(())
        }

        #[tokio::test]
        async fn only_the_bridge_can_exchange_guest_frames() -> Result<()> {
            let (vm, frames) = UnixDatagram::pair()?;
            let echo = [
                "/bin/sh".into(),
                "-c".into(),
                "frame=$(/bin/dd bs=32 count=1 2>/dev/null) && printf '%s' \"$frame\" >&0".into(),
            ];
            let (mut link, gateway) = Link::open(&echo, frames.into())?;
            let local = UnixDatagram::from(gateway);
            local.send(b"local\n")?;
            vm.send(b"guest\n")?;
            vm.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
            let mut buf = [0u8; 32];
            let n = vm.recv(&mut buf)?;
            assert_eq!(&buf[..n], b"guest");
            assert!(link.child.wait().await?.success());
            local.set_nonblocking(true)?;
            assert!(
                matches!(local.recv(&mut buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
            );
            Ok(())
        }
    }
}
