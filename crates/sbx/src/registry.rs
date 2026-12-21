//! Local fleet approvals and registrations. Only Host crosses the public JSON boundary.
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{libc, unistd::Uid};
use serde::{Deserialize, Serialize};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 1024;

/// Public view from a single locked read. SSH endpoints stay private.
#[derive(Debug, Serialize)]
pub struct Inventory {
    pub hosts: Vec<Host>,
    pub profiles: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Registry {
    dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub name: String,
    pub profile: String,
    pub generation: String,
}

impl Host {
    pub(crate) fn new(name: &str, profile: &str) -> Result<Self> {
        Ok(Self {
            name: name.into(),
            profile: profile.into(),
            generation: sbx_web::auth::random_hex(16)
                .map_err(|_| anyhow::anyhow!("cannot generate host ID"))?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub host: Host,
    pub endpoint: crate::tunnel::Endpoint,
    pub destination: String,
    pub socket: String,
    pub config: Option<PathBuf>,
    pub(crate) pin: Option<crate::onboard::Pin>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    endpoint: Option<crate::tunnel::Endpoint>,
    name: String,
    destination: String,
    socket: String,
    config: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin: Option<crate::onboard::Pin>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    profiles: Vec<Profile>,
    hosts: Vec<Host>,
}

pub(crate) fn check_name(name: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&name.len())
            && name != "local"
            && name.as_bytes()[0].is_ascii_lowercase()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "invalid or reserved fleet name"
    );
    Ok(())
}

impl State {
    fn profile(&self, name: &str) -> Result<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.name == name)
            .context("unknown fleet profile")
    }

    fn check(&mut self) -> Result<()> {
        ensure!(
            self.profiles.len() <= MAX_ENTRIES && self.hosts.len() <= MAX_ENTRIES,
            "fleet entry limit exceeded"
        );
        self.profiles.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        self.hosts.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        ensure!(
            self.profiles
                .windows(2)
                .all(|pair| pair[0].name != pair[1].name),
            "profile already approved"
        );
        ensure!(
            self.hosts
                .windows(2)
                .all(|pair| pair[0].name != pair[1].name),
            "host already registered"
        );
        for p in &self.profiles {
            check_name(&p.name)?;
        }
        let mut generations = std::collections::HashSet::new();
        for h in &self.hosts {
            ensure!(
                generations.insert(&h.generation),
                "duplicate host generation"
            );
            check_name(&h.name)?;
            self.profile(&h.profile)?;
            ensure!(
                h.generation.len() == 32
                    && h.generation
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
                "invalid host generation"
            );
        }
        Ok(())
    }
}

fn directory(path: &Path, private: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    ensure!(
        meta.uid() == Uid::effective().as_raw() && meta.mode() & forbidden == 0,
        "unsafe fleet directory ownership or permissions"
    );
    Ok(file)
}

fn private_file(path: &Path, lock: bool) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(lock)
        .create(lock)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != Uid::effective().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other(
            "unsafe fleet file type, ownership or permissions",
        ));
    }
    Ok(file)
}

impl Registry {
    pub fn new(home: Option<&Path>) -> Result<Self> {
        let home = home
            .map(Path::to_owned)
            .or_else(sbx_proto::local::default_home)
            .context("cannot determine sbx home")?;
        ensure!(!home.as_os_str().is_empty(), "empty sbx home");
        let home = std::env::current_dir()?.join(home);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&home)?;
        let parent = directory(&home, false)?;
        let dir = home.join("fleet");
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => parent.sync_all()?,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        directory(&dir, true)?;
        Ok(Self { dir })
    }

    // The lock inode must survive replacement of registry.json. Never cache a
    // snapshot across calls, even for clones in the same process.
    fn load(&self) -> Result<(File, File, State)> {
        directory(self.dir.parent().context("missing sbx home")?, false)?;
        let dir = directory(&self.dir, true)?;
        let lock = private_file(&self.dir.join("registry.lock"), true)?;
        lock.lock()?;
        let mut state: State = match private_file(&self.dir.join("registry.json"), false) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= MAX_BYTES, "fleet registry too large");
                serde_json::from_slice(&bytes).context("invalid fleet registry")?
            }
            Err(e) if e.kind() == ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e.into()),
        };
        state.check()?;
        Ok((lock, dir, state))
    }

    fn update<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let (_lock, dir, mut state) = self.load()?;
        let result = change(&mut state)?;
        state.check()?;
        let bytes = serde_json::to_vec(&state)?;
        ensure!(bytes.len() <= MAX_BYTES, "fleet registry too large");
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.dir.join("registry.json"))?;
        dir.sync_all()?;
        Ok(result)
    }

    pub fn approve(
        &self,
        profile: &str,
        destination: &str,
        socket: &str,
        config: Option<&Path>,
    ) -> Result<()> {
        check_name(profile)?;
        crate::tunnel::validate(config, destination, socket)?;
        let endpoint = crate::tunnel::endpoint(config, destination)?;
        self.update(|state| {
            state.profiles.push(Profile {
                endpoint: Some(endpoint),
                name: profile.into(),
                destination: destination.into(),
                socket: socket.into(),
                config: config.map(Path::to_owned),
                pin: None,
            });
            Ok(())
        })
    }

    pub fn revoke(&self, profile: &str) -> Result<()> {
        check_name(profile)?;
        self.update(|state| {
            state.profile(profile)?;
            ensure!(
                !state.hosts.iter().any(|h| h.profile == profile),
                "fleet profile still in use"
            );
            state.profiles.retain(|p| p.name != profile);
            Ok(())
        })
    }

    pub fn inventory(&self) -> Result<Inventory> {
        let state = self.load()?.2;
        Ok(Inventory {
            hosts: state.hosts,
            profiles: state
                .profiles
                .into_iter()
                .filter(|p| p.pin.is_none())
                .map(|p| p.name)
                .collect(),
        })
    }

    pub fn profiles(&self) -> Result<Vec<String>> {
        Ok(self.inventory()?.profiles)
    }

    pub fn register(&self, name: &str, profile: &str) -> Result<Host> {
        check_name(name)?;
        check_name(profile)?;
        self.update(|state| {
            ensure!(
                state.profile(profile)?.pin.is_none(),
                "this SSH key is pinned to one registration"
            );
            let host = Host::new(name, profile)?;
            state.hosts.push(host.clone());
            Ok(host)
        })
    }

    // Serialize onboarding without blocking ordinary registry readers while
    // a remote service starts or an installer is downloading.
    pub(crate) fn setup_lock(&self) -> Result<File> {
        let lock = private_file(&self.dir.join("setup.lock"), true)?;
        lock.try_lock()
            .context("Another host setup is in progress")?;
        Ok(lock)
    }

    /// Save the connection only after SSH authentication and a successful
    /// daemon handshake. The profile and registration share a single commit.
    pub(crate) fn save_connected(&self, target: Target) -> Result<Host> {
        self.update(|state| {
            ensure!(
                !state.hosts.iter().any(|h| h.name == target.host.name),
                "host already registered"
            );
            state.profiles.push(Profile {
                name: target.host.profile.clone(),
                endpoint: Some(target.endpoint),
                destination: target.destination,
                config: None,
                socket: target.socket,
                pin: target.pin,
            });
            state.hosts.push(target.host.clone());
            Ok(target.host)
        })
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        self.remove_host(name, None)
    }

    /// Delete only the registration observed by the caller, even if the alias was reused.
    pub fn remove_if_generation(&self, name: &str, generation: &str) -> Result<()> {
        self.remove_host(name, Some(generation))
    }

    fn remove_host(&self, name: &str, expected: Option<&str>) -> Result<()> {
        check_name(name)?;
        self.update(|state| {
            let index = state
                .hosts
                .iter()
                .position(|h| h.name == name)
                .context("unknown fleet host")?;
            if let Some(generation) = expected {
                ensure!(
                    state.hosts[index].generation == generation,
                    "stale fleet host generation"
                );
            }
            let removed = state.hosts.remove(index);
            state
                .profiles
                .retain(|p| p.pin.is_none() || p.name != removed.profile);
            Ok(())
        })
    }

    pub fn list(&self) -> Result<Vec<Host>> {
        Ok(self.load()?.2.hosts)
    }

    pub fn resolve(&self, name: &str) -> Result<Target> {
        check_name(name)?;
        let state = self.load()?.2;
        let host = state
            .hosts
            .iter()
            .find(|h| h.name == name)
            .context("unknown fleet host")?;
        let p = state.profile(&host.profile)?;
        // Config files can change independently of the registry.
        crate::tunnel::validate(p.config.as_deref(), &p.destination, &p.socket)?;
        Ok(Target {
            host: host.clone(),
            endpoint: p
                .endpoint
                .clone()
                .context("legacy profile requires removal and reapproval")?,
            destination: p.destination.clone(),
            socket: p.socket.clone(),
            config: p.config.clone(),
            pin: p.pin.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::private_dir as private_home;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const SOCKET: &str = "/run/user/1000/sbx.sock";

    #[tokio::test]
    async fn retargeted_alias_is_rejected_before_connecting() -> Result<()> {
        let home = private_home()?;
        let config = home.path().join("ssh.config");
        fs::write(&config, "Host lab\n HostName first.example.org\n")?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve("dev", "lab", SOCKET, Some(&config))?;
        registry.register("one", "dev")?;
        registry.register("two", "dev")?;
        let mut state = registry.load()?.2;
        state.hosts[1].generation = state.hosts[0].generation.clone();
        assert!(state.check().is_err());
        fs::write(&config, "Host lab\n HostName second.example.org\n")?;
        let err = crate::tunnel::open(&registry.resolve("one")?)
            .await
            .err()
            .context("alias changed")?;
        assert!(err.to_string().contains("endpoint changed"));
        Ok(())
    }

    #[test]
    fn lifecycle_and_public_boundary() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        assert!(registry.register("one", "prod").is_err());
        registry.approve("prod", "alice@example.org", SOCKET, None)?;
        let original = registry.register("one", "prod")?;
        assert!(registry.register("one", "prod").is_err());
        assert!(
            registry
                .approve("prod", "other.example.org", SOCKET, None)
                .is_err()
        );
        assert!(registry.revoke("prod").is_err());

        let reopened = Registry::new(Some(home.path()))?;
        assert_eq!(reopened.profiles()?, ["prod"]);
        let target = reopened.resolve("one")?;
        assert_eq!(target.destination, "alice@example.org");
        assert_eq!(target.socket, SOCKET);
        assert!(target.config.is_none());
        assert_eq!(
            serde_json::to_value(target.host)?,
            serde_json::json!({
                "name":"one", "profile":"prod", "generation":original.generation
            })
        );
        reopened.remove("one")?;
        assert!(registry.resolve("one").is_err());
        assert_ne!(
            registry.register("one", "prod")?.generation,
            original.generation
        );
        registry.remove("one")?;
        reopened.revoke("prod")?;
        assert!(registry.profiles()?.is_empty());
        Ok(())
    }

    #[test]
    fn conditional_delete_rejects_reused_alias() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve("prod", "example.org", SOCKET, None)?;
        let old = registry.register("one", "prod")?;
        let other = Registry::new(Some(home.path()))?;
        other.remove("one")?;
        let current = other.register("one", "prod")?;

        assert!(
            registry
                .remove_if_generation("one", &old.generation)
                .is_err()
        );
        assert_eq!(other.resolve("one")?.host.generation, current.generation);
        Ok(())
    }

    #[test]
    fn conditional_delete_succeeds_only_once() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve("prod", "example.org", SOCKET, None)?;
        let host = registry.register("one", "prod")?;
        registry.remove_if_generation("one", &host.generation)?;
        assert!(registry.list()?.is_empty());
        assert!(
            registry
                .remove_if_generation("one", &host.generation)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn concurrent_registrations_survive() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve("prod", "example.org", SOCKET, None)?;
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let writer = registry.clone();
                std::thread::spawn(move || writer.register(&format!("node-{i}"), "prod"))
            })
            .collect();
        for worker in workers {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("writer panicked"))??;
        }
        let hosts = registry.list()?;
        assert_eq!(hosts.len(), 8);
        assert!(hosts.windows(2).all(|w| w[0].name < w[1].name));
        for file in ["registry.lock", "registry.json"] {
            assert_eq!(fs::metadata(registry.dir.join(file))?.mode() & 0o777, 0o600);
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_names_and_endpoints() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        for name in [
            "",
            "local",
            "A",
            "a_b",
            "0a",
            "../x",
            "a\n",
            "é",
            &"a".repeat(33),
        ] {
            assert!(check_name(name).is_err());
        }
        check_name(&"a".repeat(32))?;
        check_name("a-1")?;
        assert!(registry.approve("prod", "", "", None).is_err());
        assert!(registry.profiles()?.is_empty());
        Ok(())
    }

    #[test]
    fn refuses_unsafe_paths_and_corrupt_state() -> Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        for file in ["registry.lock", "registry.json"] {
            let path = registry.dir.join(file);
            symlink(home.path().join("missing"), &path)?;
            assert!(registry.list().is_err());
            fs::remove_file(path)?;
        }
        let path = registry.dir.join("registry.json");
        fs::write(&path, br#"{"profiles":[],"hosts":[]}"#)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(registry.list().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(registry.list()?.is_empty());
        fs::write(&path, b"{")?;
        assert!(
            registry
                .approve("prod", "example.org", SOCKET, None)
                .is_err()
        );
        assert_eq!(fs::read(&path)?, b"{");
        File::options()
            .write(true)
            .open(path)?
            .set_len(MAX_BYTES as u64 + 1)?;
        assert!(registry.list().is_err());
        fs::rename(&registry.dir, home.path().join("old"))?;
        symlink(home.path().join("old"), &registry.dir)?;
        assert!(registry.list().is_err());
        assert!(Registry::new(Some(home.path())).is_err());
        Ok(())
    }
}
