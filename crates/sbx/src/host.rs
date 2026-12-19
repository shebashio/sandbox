//! CLI-only management of SSH approvals and registered hosts.
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use sbx::{registry::Registry, tunnel};
use sbx_proto::v1::{InfoRequest, InfoResponse, Mount};
use serde_json::{Value, json};

#[derive(Debug, clap::Subcommand)]
pub enum Command {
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
