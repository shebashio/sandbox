//! One foreground OpenSSH process per Unix socket forward.
//! SSH configuration is trusted input, just as for ssh itself (e.g. Match exec).
use std::{
    fs::Permissions,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use tempfile::TempDir;
use tokio::{
    process::{Child, Command},
    time,
};

#[derive(Debug)]
pub struct Tunnel {
    // kill_on_drop signals the child without waiting, including on cancellation.
    child: Child,
    socket: PathBuf,
    _dir: TempDir,
}

impl Tunnel {
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    #[cfg(test)]
    pub(crate) async fn disconnect(&mut self) -> Result<()> {
        self.child.kill().await?;
        Ok(())
    }

    async fn ready(&mut self) -> Result<()> {
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!("SSH exited before the socket was ready ({status})");
            }
            // A probe connection would also open a connection to the remote daemon.
            match tokio::fs::symlink_metadata(&self.socket).await {
                Ok(meta) => {
                    ensure!(meta.file_type().is_socket(), "unexpected SSH listener type");
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            time::sleep(Duration::from_millis(25)).await;
        }
    }
}

pub fn validate(config: Option<&Path>, destination: &str, remote_socket: &str) -> Result<()> {
    if let Some(path) = config {
        ensure!(
            path.is_absolute()
                && !path
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .any(u8::is_ascii_control),
            "SSH config must be an absolute path without control characters"
        );
    }
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let (user, host) = destination
        .split_once('@')
        .map_or((None, destination), |(u, h)| (Some(u), h));
    ensure!(
        valid(host) && user.is_none_or(valid),
        "expected SSH alias or user@alias"
    );
    // -L receives one argv element, so internal spaces (macOS Application
    // Support) are literal. Keep OpenSSH escapes and field separators out.
    ensure!(
        remote_socket.starts_with('/')
            && remote_socket.len() < 104
            && remote_socket
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")
                    && part.trim() == part
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))),
        "expected an absolute Unix socket path shorter than 104 bytes"
    );
    Ok(())
}

/// The SSH alias is only a lookup key. Pin the effective endpoint so a
/// renamed config entry cannot silently move a registration on reconnect.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    hostname: String,
    user: String,
    port: u16,
    host_key_alias: Option<String>,
}

pub(crate) fn endpoint(config: Option<&Path>, destination: &str) -> Result<Endpoint> {
    let mut ssh = std::process::Command::new("ssh");
    if let Some(path) = config {
        ssh.arg("-F").arg(path);
    }
    let output = ssh
        .args([
            "-G",
            "-T",
            "-o",
            "CanonicalizeHostname=no",
            "--",
            destination,
        ])
        .stdin(Stdio::null())
        .output()
        .context("inspect SSH endpoint")?;
    ensure!(output.status.success(), "cannot resolve SSH configuration");
    let settings = String::from_utf8(output.stdout)?;
    let field = |key: &str| {
        settings
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::to_owned)
    };
    let endpoint = Endpoint {
        hostname: field("hostname ").context("missing SSH host")?,
        user: field("user ").context("missing SSH user")?,
        port: field("port ").context("missing SSH port")?.parse()?,
        host_key_alias: field("hostkeyalias "),
    };
    ensure!(
        !endpoint.hostname.contains('%'),
        "unsupported SSH hostname expansion"
    );
    Ok(endpoint)
}

fn command(
    config: Option<&Path>,
    destination: &str,
    remote: &str,
    local: &Path,
    pin: &Endpoint,
) -> Command {
    let mut ssh = Command::new("ssh");
    if let Some(path) = config {
        ssh.arg("-F").arg(path);
    }
    ssh.args(["-N", "-T", "-S", "none"]);
    ssh.arg("-o")
        .arg(format!("HostName={}", pin.hostname))
        .arg("-p")
        .arg(pin.port.to_string())
        .arg("-l")
        .arg(&pin.user);
    if let Some(alias) = &pin.host_key_alias {
        ssh.arg("-o").arg(format!("HostKeyAlias={alias}"));
    }
    for option in [
        "CanonicalizeHostname=no",
        "StrictHostKeyChecking=yes",
        "BatchMode=yes",
        "ForwardAgent=no",
        "ControlMaster=no",
        "ControlPersist=no",
        "ForkAfterAuthentication=no",
        "PermitLocalCommand=no",
        "RemoteCommand=none",
        "ProxyCommand=none",
        "KnownHostsCommand=none",
        "ExitOnForwardFailure=yes",
        "ConnectTimeout=10",
        // Detect a lost route even when the SSH connection has no traffic.
        "ServerAliveInterval=10",
        "ServerAliveCountMax=3",
        "ConnectionAttempts=1",
    ] {
        ssh.args(["-o", option]);
    }
    ssh.arg("-L")
        .arg(format!("{}:{remote}", local.display()))
        .args(["--", destination])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    ssh
}

pub(crate) fn private_dir() -> Result<TempDir> {
    // macOS TMPDIR can exceed sockaddr_un.sun_path before adding a filename.
    tempfile::Builder::new()
        .prefix("sbx-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .context("create private SSH socket directory")
}

pub async fn open(target: &crate::registry::Target) -> Result<Tunnel> {
    let dir = private_dir()?;
    let generated = target
        .pin
        .as_ref()
        .map(|pin| pin.config(dir.path()))
        .transpose()?;
    let config = generated.as_deref().or(target.config.as_deref());
    let destination = &target.destination;
    let remote_socket = &target.socket;
    validate(config, destination, remote_socket)?;
    let file = config.map(Path::to_owned);
    let alias = destination.clone();
    let current = tokio::task::spawn_blocking(move || endpoint(file.as_deref(), &alias)).await??;
    ensure!(
        current == target.endpoint,
        "SSH endpoint changed. Verify its identity and approve a new profile."
    );
    let socket = dir.path().join("s");
    let child = command(config, destination, remote_socket, &socket, &current)
        .spawn()
        .context("start OpenSSH")?;
    let mut tunnel = Tunnel {
        child,
        socket,
        _dir: dir,
    };
    time::timeout(Duration::from_secs(15), tunnel.ready())
        .await
        .context("SSH socket startup timed out")??;
    Ok(tunnel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn inputs() -> Result<()> {
        let remote = "/run/user/501/sbxd.sock";
        validate(
            Some(Path::new("/Users/a/.lima/vm/ssh.config")),
            "lima-sbx-ubuntu",
            remote,
        )?;
        validate(None, "a_b@host.example", remote)?;
        for bad in [
            "",
            "-oProxyCommand=x",
            "a@-x",
            "@x",
            "x@",
            "a@b@c",
            "a b",
            "a;id",
            "x\n",
        ] {
            assert!(validate(None, bad, remote).is_err());
        }
        for bad in [
            "s",
            "/",
            "/a:b",
            "/Library/ Application Support/s",
            "/Library/Application Support /s",
            "/Library/Application Support/s:other",
            "/Library/Application Support/../s",
            "/Library/Application Support/%h",
            "/a/../s",
            "/a\nb",
            "/%h",
            "/a\\b",
            &format!("/{}", "x".repeat(103)),
        ] {
            assert!(validate(None, "vm", bad).is_err());
        }
        assert!(validate(Some(Path::new("config")), "vm", remote).is_err());
        Ok(())
    }

    #[test]
    fn forwards_macos_default_socket_as_one_argument() -> Result<()> {
        let remote = "/Users/dev/Library/Application Support/sbx/sbxd.sock";
        let config = Some(Path::new("/dev/null"));
        validate(config, "mac", remote)?;
        let ssh = command(
            config,
            "mac",
            remote,
            Path::new("/tmp/local"),
            &endpoint(config, "mac")?,
        );
        let output = std::process::Command::new("ssh")
            .arg("-G")
            .args(ssh.as_std().get_args())
            .output()?;
        ensure!(output.status.success(), "ssh -G failed");
        let expected = format!("localforward /tmp/local {remote}");
        assert!(
            String::from_utf8(output.stdout)?
                .lines()
                .any(|line| line == expected)
        );
        Ok(())
    }

    #[test]
    fn overrides_multiplexing_and_unsafe_defaults() -> Result<()> {
        let dir = private_dir()?;
        let config = dir.path().join("ssh.config");
        std::fs::write(
            &config,
            "Host lima-vm\n HostName 127.0.0.1\n HostKeyAlias lima-vm\n ControlMaster auto\n ControlPath /tmp/master\n ControlPersist yes\n ForwardAgent yes\n StrictHostKeyChecking no\n",
        )?;
        let ssh = command(
            Some(&config),
            "lima-vm",
            "/run/s.sock",
            Path::new("/tmp/local"),
            &endpoint(Some(&config), "lima-vm")?,
        );
        let output = std::process::Command::new("ssh")
            .arg("-G")
            .args(ssh.as_std().get_args())
            .output()?;
        ensure!(output.status.success(), "ssh -G failed");
        let settings = String::from_utf8(output.stdout)?;
        for expected in [
            "hostkeyalias lima-vm",
            "serveraliveinterval 10",
            "serveralivecountmax 3",
            "controlmaster false",
            "controlpersist no",
            "forwardagent no",
            "stricthostkeychecking true",
            "batchmode yes",
            "sessiontype none",
            "exitonforwardfailure yes",
            "connecttimeout 10",
            "localforward /tmp/local /run/s.sock",
        ] {
            assert!(settings.lines().any(|line| line == expected), "{expected}");
        }
        assert!(!settings.contains("controlpath /tmp/master"));
        Ok(())
    }

    #[tokio::test]
    async fn listener_lifetime() -> Result<()> {
        fn traits<T: std::fmt::Debug + Send + Sync>() {}
        traits::<Tunnel>();
        let dir = private_dir()?;
        assert_eq!(dir.path().metadata()?.permissions().mode() & 0o777, 0o700);
        let socket = dir.path().join("s");
        assert!(socket.as_os_str().len() < 104);
        let _listener = UnixListener::bind(&socket)?;
        let child = Command::new("sleep").arg("30").kill_on_drop(true).spawn()?;
        let mut tunnel = Tunnel {
            child,
            socket: socket.clone(),
            _dir: dir,
        };
        tunnel.ready().await?;
        assert!(tunnel.alive());
        assert_eq!(tunnel.socket(), socket);
        drop(tunnel);
        assert!(!socket.exists());
        Ok(())
    }

    #[tokio::test]
    async fn early_exit() -> Result<()> {
        let dir = private_dir()?;
        let child = Command::new("false").spawn()?;
        let mut tunnel = Tunnel {
            child,
            socket: dir.path().join("s"),
            _dir: dir,
        };
        assert!(
            time::timeout(Duration::from_secs(2), tunnel.ready())
                .await?
                .is_err()
        );
        assert!(!tunnel.alive());
        Ok(())
    }
}
