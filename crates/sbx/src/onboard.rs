//! SSH onboarding for local controllers. An unverified host only receives
//! a key exchange. Logins use the exact host key reviewed by the operator.
pub mod alias;

use std::{
    fs, net::IpAddr, os::unix::fs::MetadataExt, path::Path, path::PathBuf, process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

use crate::{
    registry::{self, Host, Registry, Target},
    tunnel,
};

const ALIAS: &str = "sbx-pinned";
const CHECK: &[u8] = include_bytes!("onboard/inspect.sh");
const ALGORITHMS: [&str; 3] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Serialize)]
pub struct Key {
    pub fingerprint: String,
    pub algorithm: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub name: String,
    pub address: String,
    pub user: String,
    pub port: u16,
    pub identity: Option<String>,
    pub fingerprint: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub virtualization: bool,
    pub daemon: String,
    pub can_install: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Connected {
    pub host: Host,
    pub version: String,
    pub driver: String,
}

/// Private registry metadata. Only the public host key and the basename of
/// an optional controller identity are stored, never any private key data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    address: String,
    user: String,
    port: u16,
    identity: Option<String>,
    key: String,
}

fn token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn endpoint(address: &str, port: u16) -> Result<()> {
    ensure!(port != 0, "SSH port must be between 1 and 65535");
    ensure!(
        address.parse::<IpAddr>().is_ok()
            || (address.len() <= 253
                && address.split('.').all(|part| {
                    (1..=63).contains(&part.len())
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })),
        "Enter a hostname or IP address without a user, URL or port"
    );
    Ok(())
}

/// Expose only names of paired keys owned by this user. Never read private key contents.
pub fn identities() -> Vec<String> {
    let Some(home) = std::env::home_dir() else {
        return vec![];
    };
    let dir = home.join(".ssh");
    let Ok(files) = fs::read_dir(&dir) else {
        return vec![];
    };
    let mut names = vec![];
    for file in files.flatten() {
        let name = file.file_name();
        let Some(base) = name
            .to_str()
            .and_then(|s| s.strip_suffix(".pub"))
            .filter(|s| token(s))
        else {
            continue;
        };
        if file.file_type().is_ok_and(|t| t.is_file())
            && dir.join(base).symlink_metadata().is_ok_and(|m| {
                m.is_file() && m.uid() == nix::unistd::geteuid().as_raw() && m.mode() & 0o077 == 0
            })
        {
            names.push(base.to_owned());
        }
    }
    names.sort_unstable();
    names
}

fn validate_login(user: &str, identity: Option<&str>) -> Result<()> {
    ensure!(token(user), "Invalid SSH user");
    if let Some(id) = identity {
        ensure!(
            token(id) && identities().iter().any(|k| k == id),
            "Choose a controller SSH key or use the SSH agent"
        );
    }
    Ok(())
}

fn public_key(algorithm: &str, data: &str) -> bool {
    ALGORITHMS.contains(&algorithm)
        && (1..=8192).contains(&data.len())
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

impl Pin {
    // Use a fresh, private config for each attempt. Never load arbitrary
    // aliases, proxy commands, forwarding rules or paths from the browser.
    pub(crate) fn config(&self, dir: &Path) -> Result<PathBuf> {
        endpoint(&self.address, self.port)?;
        validate_login(&self.user, self.identity.as_deref())?;
        ensure!(
            self.key
                .split_once(' ')
                .is_some_and(|(a, b)| public_key(a, b)),
            "Invalid SSH host key"
        );
        let known = dir.join("known_hosts");
        fs::write(&known, format!("{ALIAS} {}\n", self.key))?;
        let identity = self.identity.as_ref().map_or_else(
            || "IdentityFile none".to_owned(),
            |id| format!("IdentityFile ~/.ssh/{id}\nIdentitiesOnly yes"),
        );
        let config = dir.join("config");
        fs::write(
            &config,
            format!(
                "Host {ALIAS}\nHostName {}\nUser {}\nPort {}\nHostKeyAlias {ALIAS}\n\
             UserKnownHostsFile {}\nGlobalKnownHostsFile /dev/null\nStrictHostKeyChecking yes\n\
             UpdateHostKeys no\nBatchMode yes\nForwardAgent no\nForwardX11 no\n\
             ConnectTimeout 10\nConnectionAttempts 1\nPreferredAuthentications publickey\n{identity}\n",
                self.address,
                self.user,
                self.port,
                known.display()
            ),
        )?;
        Ok(config)
    }
}

// Bound both the size of an untrusted peer's reply and the time spent waiting.
// Never propagate SSH stderr (which may contain account or filesystem data).
async fn read_reply(cmd: &mut Command, input: &[u8], error: &'static str) -> Result<String> {
    timeout(Duration::from_secs(20), async {
        let mut child = cmd
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("OpenSSH client tools are required on this controller")?;
        let mut stdin = child.stdin.take().context("missing command input")?;
        stdin.write_all(input).await.context(error)?;
        drop(stdin);
        let mut reply = String::new();
        child
            .stdout
            .take()
            .context("missing command output")?
            .take(32769)
            .read_to_string(&mut reply)
            .await
            .context(error)?;
        ensure!(
            reply.len() <= 32768 && child.wait().await?.success(),
            "{error}"
        );
        Ok(reply)
    })
    .await
    .context("SSH request timed out. Check the address and port.")?
}

async fn fetch_key(address: &str, port: u16) -> Result<(Key, String)> {
    endpoint(address, port)?;
    let reply = read_reply(
        Command::new("ssh-keyscan").args([
            "-T",
            "5",
            "-t",
            "ed25519,ecdsa,rsa",
            "-p",
            &port.to_string(),
            address,
        ]),
        &[],
        "No SSH host key received. Check the address and port. For an SSH alias, import the address from SSH config first.",
    )
    .await?;
    for algorithm in ALGORITHMS {
        for line in reply.lines() {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let (Some(kind), Some(data)) = (fields.next(), fields.next()) else {
                continue;
            };
            if kind != algorithm || !public_key(kind, data) {
                continue;
            }
            let key = format!("{kind} {data}");
            let output = read_reply(
                Command::new("ssh-keygen").args(["-l", "-E", "sha256", "-f", "-"]),
                format!("{key}\n").as_bytes(),
                "Cannot verify the SSH host key",
            )
            .await?;
            let fingerprint = output
                .split_ascii_whitespace()
                .nth(1)
                .filter(|s| s.starts_with("SHA256:") && s.len() == 50)
                .context("Missing SHA256 host fingerprint")?;
            return Ok((
                Key {
                    fingerprint: fingerprint.to_owned(),
                    algorithm: kind.to_owned(),
                },
                key,
            ));
        }
    }
    bail!("No supported SSH host key found")
}

pub async fn scan(input: Scan) -> Result<Key> {
    Ok(fetch_key(&input.address, input.port).await?.0)
}

fn kernel_at_least(release: &str, minimum: (u32, u32)) -> bool {
    let mut parts = release.split(['.', '-']);
    let major = parts.next().and_then(|s| s.parse::<u32>().ok());
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
    major.zip(minor).is_some_and(|v| v >= minimum)
}

fn parse_report(reply: &str) -> Result<(Inspection, String)> {
    let fields = reply.lines().collect::<Vec<_>>();
    let &[os, arch, kernel, virt, daemon, service, socket] = fields.as_slice() else {
        bail!("Unexpected SSH login output. Ensure noninteractive shells are quiet.")
    };
    ensure!(
        matches!(os, "Linux" | "Darwin")
            && token(arch)
            && (1..=128).contains(&kernel.len())
            && kernel
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
            && matches!(virt, "yes" | "no")
            && matches!(service, "yes" | "no")
            && matches!(daemon, "running" | "stopped" | "missing")
            && socket.ends_with("/sbxd.sock"),
        "Invalid remote system report"
    );
    tunnel::validate(None, ALIAS, socket)?;
    let virtualization = virt == "yes";
    let issue = if daemon == "running" {
        None
    } else if os == "Darwin" {
        if !virtualization || arch != "arm64" || !kernel_at_least(kernel, (23, 0)) {
            Some("Automatic setup requires an Apple Silicon Mac running macOS 14 or later.")
        } else if service != "yes" {
            Some("Sign in to the desktop on the Mac with the same non-root account before setup.")
        } else {
            None
        }
    } else if !matches!(arch, "x86_64" | "aarch64") {
        Some(
            "Automatic setup requires Linux x86_64 or ARM64. Install and start sbxd on this host first.",
        )
    } else if !virtualization {
        Some(
            "The SSH user needs read and write access to /dev/kvm. Check virtualization and kvm group membership.",
        )
    } else if !kernel_at_least(kernel, (6, 8)) {
        Some(
            "Automatic setup requires Linux 6.8 or later. For backported KVM support, install sbxd manually and run sbx doctor.",
        )
    } else if service != "yes" {
        Some("Use an unprivileged SSH account with a running systemd user manager.")
    } else {
        None
    };
    Ok((
        Inspection {
            os: if os == "Darwin" { "macOS" } else { os }.into(),
            arch: arch.into(),
            kernel: kernel.into(),
            virtualization,
            daemon: daemon.into(),
            can_install: daemon != "running" && issue.is_none(),
            issue: issue.map(str::to_owned),
        },
        socket.into(),
    ))
}

fn login(config: &Path) -> Command {
    let mut ssh = Command::new("ssh");
    ssh.arg("-F")
        .arg(config)
        .args([
            "-T",
            "-S",
            "none",
            "-o",
            "ClearAllForwardings=yes",
            "--",
            ALIAS,
        ])
        .kill_on_drop(true);
    ssh
}

async fn verified(input: &Connection) -> Result<Pin> {
    registry::check_name(&input.name)?;
    validate_login(&input.user, input.identity.as_deref())?;
    let (key, public) = fetch_key(&input.address, input.port).await?;
    ensure!(
        key.fingerprint == input.fingerprint,
        "SSH host key mismatch. Verify the fingerprint independently before retrying."
    );
    Ok(Pin {
        address: input.address.clone(),
        port: input.port,
        user: input.user.clone(),
        identity: input.identity.clone(),
        key: public,
    })
}

async fn check(config: &Path) -> Result<(Inspection, String)> {
    let reply = read_reply(
        login(config).arg("sh -s"),
        CHECK,
        "SSH inspection failed. Check the host key, user and SSH agent or selected key.",
    )
    .await?;
    parse_report(&reply)
}

pub async fn inspect(input: &Connection) -> Result<Inspection> {
    let pin = verified(input).await?;
    let dir = tunnel::private_dir()?;
    Ok(check(&pin.config(dir.path())?).await?.0)
}

async fn probe(target: &Target, starting: bool) -> Result<sbx_proto::v1::InfoResponse> {
    let mut tunnel = tunnel::open(target)
        .await
        .context("SSH tunnel failed. Check forwarding and host identity.")?;
    // A systemd Type=simple service can be active before its socket is ready.
    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(mut client) = crate::connect(tunnel.socket()).await
                && let Ok(info) = client.system.info(sbx_proto::v1::InfoRequest {}).await
            {
                let info = info.into_inner();
                ensure!(
                    token(&info.driver)
                        && !info.version.is_empty()
                        && info.version.len() < 128
                        && info
                            .version
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)),
                    "Invalid sbxd handshake"
                );
                return Ok(info);
            }
            ensure!(
                starting && tunnel.alive(),
                "SSH connected but sbxd did not respond. Check the user service and Unix socket."
            );
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    })
    .await
    .context("Timed out waiting for sbxd. Check the user service.")?
}

pub async fn connect(registry: &Registry, input: &Connection, install: bool) -> Result<Connected> {
    let _lock = registry.setup_lock()?;
    ensure!(
        !registry.list()?.iter().any(|h| h.name == input.name),
        "Host already registered. Choose another name."
    );
    let pin = verified(input).await?;
    let dir = tunnel::private_dir()?;
    let config = pin.config(dir.path())?;
    let (report, socket) = check(&config).await?;
    let starting = report.daemon != "running";
    if starting {
        if let Some(issue) = report.issue {
            bail!("{issue}")
        }
        ensure!(
            install,
            "Confirm installation or startup of sbxd before connecting."
        );
        let missing = report.daemon == "missing";
        if report.os == "macOS" {
            crate::bootstrap::install_darwin(login(&config), missing).await?;
        } else {
            crate::bootstrap::install(login(&config), &report.arch, missing).await?;
        }
    }
    let profile = format!(
        "ssh-{}",
        sbx_web::auth::random_hex(10)
            .map_err(|_| anyhow::anyhow!("cannot create SSH profile ID"))?
    );
    let target = Target {
        host: Host::new(&input.name, &profile)?,
        endpoint: tunnel::endpoint(Some(&config), ALIAS)?,
        destination: ALIAS.into(),
        socket,
        config: None,
        pin: Some(pin),
    };
    let info = probe(&target, starting).await?;
    let host = registry.save_connected(target)?;
    Ok(Connected {
        host,
        version: info.version,
        driver: info.driver,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_cannot_add_ssh_options() {
        for host in [
            "-f",
            "a@b",
            "a\nProxyCommand run",
            "a b",
            "a,b",
            "*.com",
            "a%h",
            "a/8",
            "[::1]:22",
        ] {
            assert!(endpoint(host, 22).is_err(), "{host}");
        }
        assert!(endpoint("::1", 22).is_ok());
        assert!(endpoint("test.example", 0).is_err());
        for user in [
            "..",
            "-l",
            "a\nLocalCommand foo",
            "a b",
            "a#b",
            "admin%h",
            "root@host",
        ] {
            assert!(validate_login(user, None).is_err());
        }
        assert!(validate_login("dev", Some("../id")).is_err());
        assert!(!public_key("ssh-ed25519", "abc\n* ssh-rsa abc"));
    }

    #[test]
    fn inspection_limits_install_and_socket_scope() -> Result<()> {
        let good =
            "Linux\naarch64\n6.12.0-rc1\nyes\nmissing\nyes\n/home/a/.local/share/sbx/sbxd.sock\n";
        let (info, _) = parse_report(good)?;
        assert!(info.can_install);
        for input in [
            good.replacen("yes", "no", 1),
            good.replace("missing\nyes", "missing\nno"),
            good.replace("aarch64", "riscv64"),
        ] {
            let info = parse_report(&input)?.0;
            assert!(!info.can_install && info.issue.is_some());
        }
        assert!(
            !parse_report(&good.replace("missing", "running"))?
                .0
                .can_install
        );
        for input in [
            good.replace("sbxd.sock", "docker.sock"),
            good.replace("home", ".."),
            good.replace("home", "x:y"),
            format!("banner\n{good}"),
        ] {
            assert!(parse_report(&input).is_err());
        }
        Ok(())
    }

    #[test]
    fn mac_setup_requires_apple_silicon_and_a_gui_session() -> Result<()> {
        let report = "Darwin\narm64\n24.1.0\nyes\nmissing\nyes\n/Users/dev/Library/Application Support/sbx/sbxd.sock";
        assert!(parse_report(report)?.0.can_install);
        for unsupported in [
            report.replace("arm64", "x86_64"),
            report.replace("24.1.0", "22.6.0"),
            report.replace("missing\nyes", "missing\nno"),
        ] {
            assert!(!parse_report(&unsupported)?.0.can_install);
        }
        Ok(())
    }

    #[test]
    fn direct_pin_is_private_and_forgotten_atomically() -> Result<()> {
        let dir = tunnel::private_dir()?;
        let registry = Registry::new(Some(dir.path()))?;
        let pin = Pin {
            address: "example.invalid".into(),
            port: 2022,
            user: "tester".into(),
            identity: None,
            key: "ssh-ed25519 ZmFrZQ==".into(),
        };
        let config = pin.config(dir.path())?;
        let host = registry.save_connected(Target {
            host: Host::new("demo", "ssh-unique")?,
            endpoint: tunnel::endpoint(Some(&config), ALIAS)?,
            destination: ALIAS.into(),
            socket: "/home/demo/.local/share/sbx/sbxd.sock".into(),
            config: None,
            pin: Some(pin),
        })?;
        let public = serde_json::to_string(&registry.inventory()?)?;
        assert!(!public.contains("example.invalid") && !public.contains("ed25519"));
        assert!(registry.profiles()?.is_empty());
        assert!(registry.register("other", &host.profile).is_err());
        assert!(registry.resolve("demo")?.pin.is_some());
        assert!(registry.remove_if_generation("demo", "stale").is_err());
        registry.remove("demo")?;
        assert!(registry.resolve("demo").is_err());
        assert!(registry.revoke(&host.profile).is_err());
        Ok(())
    }
}
