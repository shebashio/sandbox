//! CLI-only management of SSH approvals and registered hosts.
use std::io::{self, IsTerminal, Write};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use sbx::{onboard, registry::Registry, tunnel};
use sbx_proto::v1::{InfoRequest, InfoResponse, Mount};
use serde_json::{Value, json};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Verify an SSH host key, check sbxd and register the host.
    ///
    /// Run interactively or supply NAME, --address, --user and --fingerprint.
    /// Get the fingerprint from the host administrator or a trusted console.
    Connect(ConnectArgs),
    /// List sandboxes on this machine and all registered hosts.
    Sandboxes {
        /// Print the combined inventory as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Trust an SSH alias and remote daemon socket. Use only trusted SSH config files.
    Approve {
        profile: String,
        destination: String,
        #[arg(long, value_name = "PATH")]
        socket: String,
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Revoke an unused profile.
    Revoke { profile: String },
    /// Register a host using an approved profile.
    Add { name: String, profile: String },
    /// List registered hosts and their profiles.
    List {
        /// Print registered hosts and approved profile names as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Unregister a host without changing the remote daemon.
    Remove { name: String },
    /// Verify SSH and query the daemon version and driver.
    Probe {
        name: String,
        /// Print daemon health, version and driver as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, clap::Args)]
pub struct ConnectArgs {
    /// Local name for this host.
    name: Option<String>,
    /// SSH hostname or IP address.
    #[arg(long)]
    address: Option<String>,
    /// Import a literal HostName, User and Port from a single ~/.ssh/config entry.
    #[arg(long, conflicts_with = "address")]
    ssh_alias: Option<String>,
    /// Remote SSH login name.
    #[arg(long)]
    user: Option<String>,
    /// SSH port (default 22).
    #[arg(long)]
    port: Option<NonZeroU16>,
    /// Approved key basename in ~/.ssh with a .pub file (default SSH agent).
    #[arg(long, value_name = "BASENAME")]
    identity: Option<String>,
    /// Independently verified SHA256 host key fingerprint. Suppresses prompts.
    #[arg(long, value_name = "SHA256:...")]
    fingerprint: Option<String>,
    /// Allow installing a missing sbxd or starting a stopped one.
    #[arg(long)]
    install: bool,
    /// Print the registration, version and driver as JSON without prompting.
    #[arg(long)]
    json: bool,
}

fn prompt(question: &str) -> Result<String> {
    eprint!("{question} ");
    io::stderr().flush()?;
    let mut line = String::new();
    ensure!(
        io::stdin().read_line(&mut line)? != 0,
        "connection cancelled"
    );
    Ok(line.trim().to_owned())
}

fn check_fingerprint(expected: &str) -> Result<()> {
    // OpenSSH prints a SHA-256 digest as 43 unpadded base64 characters.
    ensure!(
        expected.strip_prefix("SHA256:").is_some_and(|digest| {
            digest.len() == 43
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        }),
        "expected a full SHA256 SSH host key fingerprint"
    );
    Ok(())
}

fn select_identity(
    supplied: Option<String>,
    choices: &[String],
    mut ask: impl FnMut(&str) -> Result<String>,
) -> Result<Option<String>> {
    let name = match supplied {
        Some(name) => name,
        None if choices.is_empty() => return Ok(None),
        None => {
            eprintln!("Available SSH keys: {}", choices.join(", "));
            let answer = ask("Key basename [SSH agent]:")?;
            if answer.is_empty() {
                return Ok(None);
            }
            answer
        }
    };
    ensure!(
        choices.contains(&name),
        "select an available SSH key basename with a .pub file in ~/.ssh"
    );
    Ok(Some(name))
}

impl ConnectArgs {
    async fn verified_connection(
        self,
        interactive: bool,
        mut ask: impl FnMut(&str) -> Result<String>,
        identities: impl FnOnce() -> Vec<String>,
        scan: impl AsyncFnOnce(onboard::Scan) -> Result<onboard::Key>,
    ) -> Result<onboard::Connection> {
        let mut required = |value: Option<String>, label: &str, arg: &str| -> Result<String> {
            let value = match value {
                Some(value) => value,
                None if interactive => ask(label)?,
                None => bail!("{arg} is required without prompts"),
            };
            ensure!(!value.trim().is_empty(), "{arg} cannot be empty");
            Ok(value)
        };
        let name = required(self.name, "Name for this host:", "NAME")?;
        let saved = self
            .ssh_alias
            .as_deref()
            .map(onboard::alias::lookup)
            .transpose()?;
        let saved_port = saved.as_ref().map(|s| s.port);
        let address = required(
            self.address
                .or_else(|| saved.as_ref().map(|s| s.address.clone())),
            "SSH address:",
            "--address",
        )?;
        let user = required(
            self.user.or_else(|| saved.and_then(|s| s.user)),
            "SSH user:",
            "--user",
        )?;
        let port = match self.port.map(NonZeroU16::get).or(saved_port) {
            Some(port) => port,
            None if interactive => match ask("SSH port [22]:")?.as_str() {
                "" => 22,
                value => value
                    .parse::<NonZeroU16>()
                    .context("invalid SSH port")?
                    .get(),
            },
            None => 22,
        };
        match &self.fingerprint {
            Some(expected) => check_fingerprint(expected)?,
            None if !interactive => {
                bail!("provide --fingerprint from a trusted source or run interactively")
            }
            None => {}
        }
        let identity = if interactive || self.identity.is_some() {
            select_identity(self.identity, &identities(), &mut ask)?
        } else {
            None
        };
        let key = scan(onboard::Scan {
            address: address.clone(),
            port,
        })
        .await?;
        let fingerprint = match self.fingerprint {
            Some(value) => value,
            None => {
                eprintln!(
                    "{address}:{port} {} host key: {}",
                    key.algorithm, key.fingerprint
                );
                let expected =
                    ask("Enter the full SHA256 fingerprint from an independent trusted source:")?;
                check_fingerprint(&expected)?;
                expected
            }
        };
        ensure!(
            fingerprint == key.fingerprint,
            "SSH host key fingerprint mismatch"
        );
        Ok(onboard::Connection {
            name,
            address,
            user,
            port,
            identity,
            fingerprint,
        })
    }
}

fn install_permission(
    info: &onboard::Inspection,
    install: bool,
    ask: Option<fn(&str) -> Result<String>>,
) -> Result<bool> {
    match info.daemon.as_str() {
        "running" => return Ok(false),
        "missing" | "stopped" => {}
        _ => bail!("unknown remote sbxd status"),
    }
    ensure!(
        info.can_install,
        "{}",
        info.issue
            .as_deref()
            .unwrap_or("cannot install or start sbxd on this host")
    );
    if !install {
        let ask =
            ask.with_context(|| format!("sbxd is {}. Pass --install to proceed", info.daemon))?;
        // connect checks the daemon again, so consent must cover both states.
        let answer = ask("Start sbxd on this host and install it if missing? [y/N]")?;
        ensure!(
            matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"),
            "connection cancelled"
        );
    }
    Ok(true)
}

async fn connect_host(registry: &Registry, args: ConnectArgs) -> Result<()> {
    let json = args.json;
    let install = args.install;
    let interactive = !json
        && args.fingerprint.is_none()
        && io::stdin().is_terminal()
        && io::stderr().is_terminal();
    let input = args
        .verified_connection(interactive, prompt, onboard::identities, onboard::scan)
        .await?;
    let info = onboard::inspect(&input).await?;
    if !json {
        eprintln!(
            "{} {} (kernel {}), virtualization: {}, sbxd: {}",
            info.os, info.arch, info.kernel, info.virtualization, info.daemon
        );
    }
    let install = install_permission(&info, install, interactive.then_some(prompt))?;
    let connected = onboard::connect(registry, &input, install).await?;
    if json {
        println!("{}", serde_json::to_string(&connected)?);
    } else {
        println!(
            "Connected {}: sbxd {} ({} driver)",
            connected.host.name, connected.version, connected.driver
        );
    }
    Ok(())
}

pub async fn open(
    registry: &Registry,
    name: &str,
    generation: Option<&str>,
) -> Result<tunnel::Tunnel> {
    let target = registry.resolve(name)?;
    ensure!(
        generation.is_none_or(|id| id == target.host.generation),
        "stale host registration, refresh the host list"
    );
    let tunnel = tunnel::open(&target).await?;
    // The alias may have been removed and reused during SSH authentication.
    check_generation(registry, &target.host)?;
    Ok(tunnel)
}

fn check_generation(registry: &Registry, host: &sbx::registry::Host) -> Result<()> {
    ensure!(
        registry.resolve(&host.name)?.host.generation == host.generation,
        "fleet host registration changed during SSH startup"
    );
    Ok(())
}

fn inventory(registry: &Registry) -> Result<Value> {
    Ok(serde_json::to_value(registry.inventory()?)?)
}

fn probe_json(info: &InfoResponse) -> Value {
    json!({"ok": true, "version": info.version, "driver": info.driver})
}

pub async fn run(home: Option<&Path>, command: Command) -> Result<i32> {
    let registry = Registry::new(home)?;
    match command {
        Command::Connect(args) => connect_host(&registry, args).await?,
        Command::Sandboxes { json } => {
            let socket = sbx::socket_for(home)?;
            let data = sbx::inventory::collect(&registry, &socket).await?;
            if json {
                println!("{data}");
            } else {
                sbx::inventory::print_table(&data);
            }
        }
        Command::Approve {
            profile,
            destination,
            socket,
            config,
        } => registry.approve(&profile, &destination, &socket, config.as_deref())?,
        Command::Revoke { profile } => registry.revoke(&profile)?,
        Command::Add { name, profile } => {
            registry.register(&name, &profile)?;
        }
        Command::Remove { name } => registry.remove(&name)?,
        Command::List { json: true } => println!("{}", inventory(&registry)?),
        Command::List { json: false } => {
            println!("NAME\tPROFILE");
            for host in registry.list()? {
                println!("{}\t{}", host.name, host.profile);
            }
        }
        Command::Probe { name, json } => {
            let tunnel = open(&registry, &name, None).await?;
            let info = tokio::time::timeout(Duration::from_secs(10), async {
                sbx::connect(tunnel.socket())
                    .await?
                    .system
                    .info(InfoRequest {})
                    .await
                    .map_err(sbx::status_error)
            })
            .await
            .context("remote daemon probe timed out")??
            .into_inner();
            if json {
                println!("{}", probe_json(&info));
            } else {
                println!("{name}: sbxd {} ({} driver)", info.version, info.driver);
            }
        }
    }
    Ok(0)
}

// Only the remote daemon can resolve symlinks and check directory existence.
pub fn workspace(paths: &[String]) -> Result<(PathBuf, Vec<Mount>)> {
    let (first, rest) = paths
        .split_first()
        .context("--host requires an absolute remote workspace path")?;
    let primary = sbx::mounts::parse(first)?;
    ensure!(
        primary.target.is_none() && !primary.read_only,
        "the primary workspace cannot specify TARGET or :ro"
    );
    ensure!(
        Path::new(&primary.path).is_absolute(),
        "remote workspace must be absolute"
    );
    let mut mounts = Vec::with_capacity(rest.len());
    for arg in rest {
        let spec = sbx::mounts::parse(arg)?;
        ensure!(
            Path::new(&spec.path).is_absolute(),
            "remote mount path must be absolute"
        );
        ensure!(
            spec.target
                .as_deref()
                .is_none_or(|s| Path::new(s).is_absolute()),
            "mount target must be absolute"
        );
        mounts.push(Mount {
            host_path: spec.path,
            target: spec.target.unwrap_or_default(),
            read_only: spec.read_only,
        });
    }
    Ok((primary.path.into(), mounts))
}

#[cfg(test)]
mod tests {
    fn private_home() -> std::io::Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    use super::*;
    use clap::Parser;

    async fn invoke(home: &Path, args: &[&str]) -> Result<i32> {
        let mut cli =
            crate::Cli::try_parse_from(std::iter::once("sbx").chain(args.iter().copied()))?;
        cli.home = Some(home.to_owned());
        crate::run(cli).await
    }

    const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn connect_args(args: &[&str]) -> Result<ConnectArgs> {
        let cli = crate::Cli::try_parse_from(
            ["sbx", "host", "connect"]
                .into_iter()
                .chain(args.iter().copied()),
        )?;
        let Some(crate::Cmd::Host(Command::Connect(args))) = cli.cmd else {
            bail!("expected host connect");
        };
        Ok(args)
    }

    #[test]
    fn saved_ssh_alias_and_direct_address_are_exclusive() -> Result<()> {
        assert!(connect_args(&["lab", "--ssh-alias", "box", "--address", "example.org"]).is_err());
        assert_eq!(
            connect_args(&["lab", "--ssh-alias", "box"])?
                .ssh_alias
                .as_deref(),
            Some("box")
        );
        Ok(())
    }

    fn test_key() -> onboard::Key {
        onboard::Key {
            algorithm: "ED25519".into(),
            fingerprint: PIN.into(),
        }
    }

    async fn unexpected_scan(_: onboard::Scan) -> Result<onboard::Key> {
        panic!("unexpected scan")
    }

    #[tokio::test]
    async fn wizard_requires_an_independent_fingerprint_and_defaults_to_agent() -> Result<()> {
        for fingerprint in ["", "yes", "SHA256:short", PIN] {
            let mut answers = ["lab", "vm.example", "dev", "", "", fingerprint].into_iter();
            let result = connect_args(&[])?
                .verified_connection(
                    true,
                    |_| Ok(answers.next().context("unexpected prompt")?.into()),
                    || vec!["id_ed25519".into()],
                    async |scan| {
                        assert_eq!((scan.address.as_str(), scan.port), ("vm.example", 22));
                        Ok(test_key())
                    },
                )
                .await;
            assert!(answers.next().is_none());
            if fingerprint == PIN {
                let input = result?;
                assert_eq!(input.name, "lab");
                assert_eq!(input.user, "dev");
                assert_eq!(input.identity, None);
                assert_eq!(input.fingerprint, PIN);
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn scripted_connect_checks_identity_and_pin_before_inspect() -> Result<()> {
        let args = |identity: &str, pin: &str| {
            connect_args(&[
                "lab",
                "--address",
                "vm.example",
                "--user",
                "dev",
                "--port",
                "2200",
                "--identity",
                identity,
                "--fingerprint",
                pin,
                "--install",
                "--json",
            ])
        };
        let choices = || vec!["id_ed25519".into()];
        let no_prompt = |_: &str| -> Result<String> { panic!("unexpected prompt") };
        for name in ["/tmp/id_ed25519", "../id_ed25519", "other"] {
            assert!(
                args(name, PIN)?
                    .verified_connection(false, no_prompt, choices, unexpected_scan)
                    .await
                    .is_err()
            );
        }
        let scan = async |scan: onboard::Scan| {
            assert_eq!(scan.port, 2200);
            Ok(test_key())
        };
        let mismatch = PIN.replace(":A", ":a");
        let result = args("id_ed25519", &mismatch)?
            .verified_connection(false, no_prompt, choices, scan)
            .await;
        assert!(
            result
                .err()
                .context("accepted mismatched key")?
                .to_string()
                .contains("mismatch")
        );
        let args = args("id_ed25519", PIN)?;
        assert!(args.json && args.install);
        let input = args
            .verified_connection(false, no_prompt, choices, scan)
            .await?;
        assert_eq!(input.identity.as_deref(), Some("id_ed25519"));
        assert_eq!(input.port, 2200);
        Ok(())
    }

    #[tokio::test]
    async fn scripted_connect_rejects_missing_pin_before_scan() -> Result<()> {
        let args = connect_args(&["lab", "--address", "vm.example", "--user", "dev", "--json"])?;
        let result = args
            .verified_connection(
                false,
                |_| panic!("unexpected prompt"),
                || panic!("unexpected key lookup"),
                unexpected_scan,
            )
            .await;
        assert!(
            result
                .err()
                .context("missing pin accepted")?
                .to_string()
                .contains("--fingerprint")
        );
        assert!(connect_args(&["lab", "--port", "0"]).is_err());
        assert!(connect_args(&["lab", "--port", "65536"]).is_err());
        Ok(())
    }

    #[test]
    fn installation_requires_permission_and_host_support() -> Result<()> {
        let mut info = onboard::Inspection {
            os: "macOS".into(),
            arch: "arm64".into(),
            kernel: "25".into(),
            virtualization: true,
            daemon: "running".into(),
            can_install: false,
            issue: None,
        };
        assert!(!install_permission(&info, true, None)?);
        info.os = "Linux".into();
        info.arch = "aarch64".into();
        for state in ["stopped", "missing"] {
            info.daemon = state.into();
            info.can_install = false;
            assert!(install_permission(&info, true, None).is_err());
            info.can_install = true;
            assert!(install_permission(&info, false, None).is_err());
            assert!(install_permission(&info, false, Some(|_| Ok(String::new()))).is_err());
            assert!(install_permission(
                &info,
                false,
                Some(|_| Ok("yes".into()))
            )?);
            assert!(install_permission(&info, true, None)?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn sandboxes_handles_an_offline_local_daemon() -> Result<()> {
        let dir = private_home()?;
        for args in [&["host", "sandboxes"][..], &["host", "sandboxes", "--json"]] {
            assert_eq!(invoke(dir.path(), args).await?, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn registration_lifecycle() -> Result<()> {
        let dir = private_home()?;
        let home = dir.path();
        invoke(
            home,
            &[
                "host",
                "approve",
                "dev",
                "user@vm",
                "--socket",
                "/run/s.sock",
                "--config",
                "/etc/ssh/ssh_config",
            ],
        )
        .await?;
        invoke(home, &["host", "add", "work", "dev"]).await?;
        invoke(home, &["host", "list"]).await?;
        invoke(home, &["host", "list", "--json"]).await?;
        let registry = Registry::new(Some(home))?;
        let target = registry.resolve("work")?;
        assert_eq!(target.destination, "user@vm");
        assert_eq!(target.socket, "/run/s.sock");
        assert_eq!(
            target.config.as_deref(),
            Some(Path::new("/etc/ssh/ssh_config"))
        );
        assert!(invoke(home, &["host", "revoke", "dev"]).await.is_err());
        invoke(home, &["host", "remove", "work"]).await?;
        invoke(home, &["host", "revoke", "dev"]).await?;
        assert!(registry.profiles()?.is_empty());
        assert!(registry.list()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn unknown_hosts_never_fall_back() -> Result<()> {
        let dir = private_home()?;
        for args in [
            &["host", "probe", "missing"][..],
            &["host", "probe", "missing", "--json"],
            &["--host", "missing", "ls"],
            &["--host", "missing", "start", "vm"],
            &["--host", "missing", "run", "base", "/remote/project"],
        ] {
            let error = invoke(dir.path(), args)
                .await
                .err()
                .context("unexpected command success")?;
            assert!(error.to_string().contains("unknown fleet host"), "{error}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn pinned_commands_fail_before_ssh_after_alias_reuse() -> Result<()> {
        let dir = private_home()?;
        let registry = Registry::new(Some(dir.path()))?;
        registry.approve("dev", "private-alias", "/private/sbxd.sock", None)?;
        let old = registry.register("lab", "dev")?;
        registry.remove("lab")?;
        registry.register("lab", "dev")?;
        for command in [
            &["start", "vm"][..],
            &["api", "Sandboxes/List", "--data", "{}"],
            &["policy", "show"],
        ] {
            let mut args = vec!["--host", "lab", "--host-generation", &old.generation];
            args.extend_from_slice(command);
            let err = invoke(dir.path(), &args)
                .await
                .err()
                .context("stale command succeeded")?;
            assert!(err.to_string().contains("stale host registration"), "{err}");
        }
        assert!(
            crate::Cli::try_parse_from(["sbx", "--host-generation", &old.generation, "ls"])
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn invalid_remote_requests_fail_before_setup() -> Result<()> {
        let dir = private_home()?;
        let home = dir.path().join("unused");
        for args in [
            &["tui"][..],
            &["host", "list"],
            &["host", "connect", "lab"],
            &["host", "sandboxes", "--json"],
            &["run", "base"],
            &["run", "base", "."],
            &["run", "base", "/repo", "--clone"],
            &["run", "base", "/repo:ro"],
            &["run", "base", "/repo", "relative:/guest"],
            &["run", "base", "/repo", "/src:relative"],
        ] {
            let mut command = vec!["--host", "work"];
            command.extend_from_slice(args);
            let error = invoke(&home, &command)
                .await
                .err()
                .context("unexpected command success")?;
            assert!(error.downcast_ref::<clap::Error>().is_none(), "{error}");
            assert!(!home.exists());
        }
        Ok(())
    }

    #[test]
    fn json_only_exposes_public_fields() -> Result<()> {
        let dir = private_home()?;
        let registry = Registry::new(Some(dir.path()))?;
        assert_eq!(inventory(&registry)?, json!({"hosts": [], "profiles": []}));
        registry.approve(
            "dev",
            "user@vm",
            "/run/s.sock",
            Some(Path::new("/dev/null")),
        )?;
        let host = registry.register("work", "dev")?;
        assert_eq!(
            inventory(&registry)?,
            json!({
                "hosts": [{"name": "work", "profile": "dev", "generation": host.generation}],
                "profiles": ["dev"]
            })
        );
        let info = InfoResponse {
            version: "1.2".into(),
            driver: "kvm".into(),
            ..Default::default()
        };
        assert_eq!(
            probe_json(&info),
            json!({"ok": true, "version": "1.2", "driver": "kvm"})
        );
        Ok(())
    }

    #[test]
    fn rejects_removed_and_reused_aliases() -> Result<()> {
        let dir = private_home()?;
        let registry = Registry::new(Some(dir.path()))?;
        registry.approve("dev", "vm", "/run/s.sock", None)?;
        let original = registry.register("work", "dev")?;
        check_generation(&registry, &original)?;
        registry.remove("work")?;
        assert!(check_generation(&registry, &original).is_err());
        let replacement = registry.register("work", "dev")?;
        assert!(check_generation(&registry, &original).is_err());
        check_generation(&registry, &replacement)
    }

    #[test]
    fn preserves_remote_workspace_and_mounts() -> Result<()> {
        let (path, mounts) =
            workspace(&["/remote/project".into(), "/remote/data:/data:ro".into()])?;
        assert_eq!(path, Path::new("/remote/project"));
        assert_eq!(mounts[0].host_path, "/remote/data");
        assert_eq!(mounts[0].target, "/data");
        assert!(mounts[0].read_only);
        Ok(())
    }
}
