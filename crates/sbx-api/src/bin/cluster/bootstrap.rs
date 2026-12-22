//! Generate a closed SSH profile from deployment inputs. The projected Secret
//! is read-only. Never accept arbitrary ssh_config text or copy the private key.
use std::{
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

use anyhow::{Result, ensure};
use serde_json::json;

const PRIVATE: &str = "/run/sbx";
const PROFILES: &str = "/run/sbx/profiles.json";

fn check_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir()
            // A Kubernetes fsGroup tmpfs passes SGID to child directories.
            // No group permissions are granted by the inheritance bit.
            && matches!(meta.mode() & 0o7777, 0o700 | 0o2700)
            && meta.uid() == nix::unistd::geteuid().as_raw(),
        "untrusted runtime directory"
    );
    Ok(())
}

fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.new"));
    // The tmpfs may outlive the process after a container restart.
    if tmp.try_exists()? {
        fs::remove_file(&tmp)?;
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    out.write_all(bytes)?;
    out.sync_all()?;
    fs::rename(tmp, dir.join(name))?;
    Ok(())
}

pub(super) fn valid_cluster(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn configure(dir: &Path, name: &str, ip: Ipv4Addr) -> Result<()> {
    check_dir(dir)?;
    ensure!(valid_cluster(name), "invalid target");
    ensure!(
        ip.is_private(),
        "the operator requires a private IPv4 address"
    );
    let ssh = format!(
        "Host sbx-operator
    HostName {ip}
    User sbxp1
    HostKeyAlias sbx-operator
    HostKeyAlgorithms ssh-ed25519
    StrictHostKeyChecking yes
    GlobalKnownHostsFile /dev/null
    UserKnownHostsFile /run/sbx-input/known_hosts
    UpdateHostKeys no
    PreferredAuthentications publickey
    IdentityAgent none
    IdentityFile /run/sbx-input/broker-key
    RequestTTY no
    ForwardAgent no
    ConnectTimeout 6
"
    );
    write_private(dir, "ssh_config", ssh.as_bytes())?;
    let cfg = json!({"profiles":[{"tenant":"t1","role":"operator","name":name,
        "alias":"sbx-operator","sshConfig":dir.join("ssh_config")}]});
    write_private(dir, "profiles.json", &serde_json::to_vec(&cfg)?)
}

pub(super) fn prepare() -> Result<()> {
    ensure!(
        !nix::unistd::geteuid().is_root(),
        "cluster service cannot run as root"
    );
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "init-runtime" {
        let path = Path::new("/scratch/private");
        if !path.try_exists()? {
            DirBuilder::new().mode(0o700).create(path)?;
        }
        check_dir(path)?;
        std::process::exit(0)
    }
    ensure!(args.is_empty(), "unexpected cluster service arguments");
    ensure!(
        env::var("SBX_KUBE_PROFILES")? == PROFILES,
        "unexpected profile path"
    );
    configure(
        Path::new(PRIVATE),
        &env::var("SBX_CLUSTER_NAME")?,
        env::var("SBX_BROKER_IP")?.parse()?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_and_reproducible() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let ip = Ipv4Addr::new(10, 1, 1, 1);
        for name in ["", "a\nProxyCommand", "../x", "-other"] {
            assert!(configure(path, name, ip).is_err());
        }
        assert!(configure(path, "lab", Ipv4Addr::LOCALHOST).is_err());
        for _ in 0..2 {
            configure(path, "lab", ip)?;
        }
        for file in ["ssh_config", "profiles.json"] {
            assert_eq!(fs::metadata(path.join(file))?.mode() & 0o777, 0o600);
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o2700))?;
        check_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        assert!(configure(path, "lab", ip).is_err());
        Ok(())
    }
}
