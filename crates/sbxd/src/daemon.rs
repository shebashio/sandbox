//! Sandbox lifecycle: identity, disks, driver calls, guest health, shutdown.
//! The gRPC layer (`api.rs`) is a thin translation over this.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sbx_driver::{Disk, Driver, DriverError, StopMode, VmSpec, VmStatus};
use sbx_gateway::{Gateway, HostNetwork, Upstream};
use sbx_proto::v1::guest_client::GuestClient;
use sha2::{Digest, Sha256};
use tonic::transport::Channel;
use tracing::{info, warn};

use crate::connlog::ConnLog;
use crate::paths::Paths;
use crate::policy::PolicyStore;
use crate::store::{Record, Store, StoreError};
use crate::templates::Templates;
use crate::{guest, workspaces};

pub const DEFAULT_CPUS: u32 = 2;
pub const DEFAULT_MEMORY_MIB: u64 = 2048;
const MAX_CPUS: u32 = 64;
const MIN_MEMORY_MIB: u64 = 256;
const MAX_MEMORY_MIB: u64 = 64 * 1024;

/// Per-sandbox disk files, inside the sandbox's directory.
const ROOT_DISK: &str = "root.img";
const STATE_DISK: &str = "state.img";

const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error("{0}")]
    Precondition(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
}

fn io_err(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let context = context.into();
    move |source| Error::Io { context, source }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A sandbox record together with its live VM status.
#[derive(Debug, Clone)]
pub struct View {
    pub record: Record,
    pub status: VmStatus,
}

/// Request to create a sandbox, already decoded from the API.
#[derive(Debug, Clone, Default)]
pub struct CreateSpec {
    pub name: String,
    pub workspace: String,
    pub template: String,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Extra workspaces as asked for (validated in [`Daemon::create`]).
    pub mounts: Vec<sbx_proto::v1::Mount>,
    /// Clone the workspace instead of mounting it.
    pub git_clone: bool,
}

#[derive(Debug)]
pub struct Daemon {
    pub paths: Paths,
    pub driver: Arc<dyn Driver>,
    pub templates: Arc<dyn Templates>,
    /// Egress policy for every sandbox.
    pub policy: Arc<PolicyStore>,
    /// What the gateways decided, for `sbx policy log`.
    pub connlog: Arc<ConnLog>,
    store: Store,
    /// The egress gateway of each running sandbox, its only network.
    gateways: Mutex<HashMap<String, Gateway>>,
    upstream: Arc<dyn Upstream>,
    /// Serialises lifecycle operations per sandbox id.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Stable sandbox id: the same workspace and template always map to the same
/// sandbox, so `sbx run` in a folder resumes rather than duplicates.
pub fn sandbox_id(workspace: &Path, template: &str) -> String {
    let mut h = Sha256::new();
    h.update(workspace.as_os_str().as_encoded_bytes());
    h.update(b"\n");
    h.update(template.as_bytes());
    hex::encode(&h.finalize()[..6])
}

/// Names are used as guest hostnames, so they are DNS-label safe.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-')
        .chars()
        .take(40)
        .collect::<String>()
        .trim_matches('-')
        .to_owned()
}

/// Short label for a template in default sandbox names: the name itself, or
/// the last path part of an image reference without tag or digest.
fn template_label(template: &str) -> String {
    let last = template.rsplit('/').next().unwrap_or(template);
    let last = last.split(['@', ':']).next().unwrap_or(last);
    // Short enough that dir (40) + label + a 4-char suffix stays a DNS label.
    let label: String = slug(last).chars().take(12).collect();
    let label = label.trim_end_matches('-').to_owned();
    if label.is_empty() {
        "image".to_owned()
    } else {
        label
    }
}

/// Canonicalises and checks the primary workspace (see
/// [`workspaces::validate_dir`]): a sandbox gets named project folders,
/// never the whole machine.
pub fn validate_workspace(raw: &str) -> Result<PathBuf> {
    workspaces::validate_dir(raw, "workspace")
}

/// Kernel command line for a guest. `rw` mounts the root read-write; the
/// builder VM boots read-only so several builds can share its disk.
pub fn cmdline(id: &str, hostname: &str, rw: bool) -> String {
    format!(
        "console=hvc0 root=/dev/vda {} rootfstype=ext4 init={} panic=-1 sbx.id={id} sbx.hostname={hostname}",
        if rw { "rw" } else { "ro" },
        sbx_proto::GUEST_INIT,
    )
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl Daemon {
    pub fn new(
        paths: Paths,
        driver: Arc<dyn Driver>,
        templates: Arc<dyn Templates>,
    ) -> Result<Self> {
        let store = Store::load(&paths.state_file)?;
        let policy = Arc::new(PolicyStore::load(&paths.policy_file)?);
        Ok(Self {
            paths,
            driver,
            templates,
            policy,
            connlog: Arc::new(ConnLog::default()),
            store,
            gateways: Mutex::new(HashMap::new()),
            upstream: Arc::new(HostNetwork),
            locks: Mutex::new(HashMap::new()),
        })
    }

    fn gateways(&self) -> std::sync::MutexGuard<'_, HashMap<String, Gateway>> {
        self.gateways.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Connects a just-started VM's network device to a new gateway,
    /// replacing (and so stopping) any left from an earlier boot.
    async fn attach_gateway(&self, id: &str) -> Result<()> {
        let frames = self.driver.take_network(id).await?;
        let gateway = Gateway::spawn(
            frames,
            sbx_gateway::Config {
                sandbox: id.to_owned(),
                policy: self.policy.clone(),
                upstream: self.upstream.clone(),
                events: self.connlog.clone(),
            },
        )
        .map_err(io_err("starting the network gateway"))?;
        self.gateways().insert(id.to_owned(), gateway);
        Ok(())
    }

    /// Stops a sandbox's gateway, and with it every connection it relays.
    fn detach_gateway(&self, id: &str) {
        self.gateways().remove(id);
    }

    /// Registers every stored sandbox with the driver. VMs do not outlive
    /// the daemon process, so they all start out stopped.
    pub async fn restore(&self) -> Result<()> {
        for rec in self.store.list() {
            match self.driver.create(&self.vm_spec(&rec)).await {
                Ok(()) | Err(DriverError::AlreadyExists(_)) => {}
                Err(e) => {
                    warn!(sandbox = %rec.id, error = %e, "cannot register sandbox with driver")
                }
            }
        }
        Ok(())
    }

    fn lock_for(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        locks.entry(id.to_owned()).or_default().clone()
    }

    fn vm_spec(&self, rec: &Record) -> VmSpec {
        let dir = self.paths.sandbox_dir(&rec.id);
        let mut cmdline = cmdline(&rec.id, &rec.name, true);
        cmdline.push(' ');
        cmdline.push_str(&sbx_gateway::guest_cmdline());
        let mut disks = vec![Disk::read_write(dir.join(ROOT_DISK))];
        // Sandboxes made before state disks existed have none.
        let state = dir.join(STATE_DISK);
        if state.is_file() {
            disks.push(Disk::read_write(state));
            cmdline.push_str(" sbx.state=/dev/vdb");
        }
        VmSpec {
            id: rec.id.clone(),
            cpus: rec.cpus,
            memory_mib: rec.memory_mib,
            kernel: self.paths.kernel(),
            cmdline,
            disks,
            shares: workspaces::shares(rec),
            console_log: dir.join("console.log"),
            network: true,
        }
    }

    async fn view(&self, record: Record) -> View {
        let status = match self.driver.status(&record.id).await {
            Ok(s) => s,
            Err(e) => VmStatus::Error(e.to_string()),
        };
        View { record, status }
    }

    /// The record `query` names (id, name or unique id prefix).
    pub fn record(&self, query: &str) -> Result<Record> {
        Ok(self.store.resolve(query)?)
    }

    /// A sandbox's name, if it still exists.
    pub fn name_of(&self, id: &str) -> Option<String> {
        self.store.get(id).map(|r| r.name)
    }

    pub async fn list(&self) -> Vec<View> {
        let mut out = Vec::new();
        for r in self.store.list() {
            out.push(self.view(r).await);
        }
        out
    }

    pub async fn get(&self, query: &str) -> Result<View> {
        let rec = self.store.resolve(query)?;
        Ok(self.view(rec).await)
    }

    /// Creates a sandbox, or returns the existing one for the same
    /// workspace and template.
    pub async fn create(&self, req: CreateSpec) -> Result<View> {
        let template = if req.template.is_empty() {
            "base".to_owned()
        } else {
            req.template
        };
        self.templates.validate(&template)?;
        let workspace = validate_workspace(&req.workspace)?;
        let mounts = workspaces::resolve(&workspace, &req.mounts)?;
        if req.git_clone {
            workspaces::check_clone_source(&workspace)?;
        }
        let id = sandbox_id(&workspace, &template);

        let lock = self.lock_for(&id);
        let _guard = lock.lock().await;
        if let Some(existing) = self.store.get(&id) {
            // Re-attaching without naming extras keeps the sandbox's own;
            // naming a different set would silently not apply, so refuse.
            if !req.mounts.is_empty() && mounts != existing.mounts {
                return Err(Error::Precondition(format!(
                    "sandbox {} was created with other extra workspaces; remove it (sbx rm {}) to change them",
                    existing.name, existing.name
                )));
            }
            // Same rule for --clone: leaving it out resumes a clone sandbox,
            // asking for it on a mounted one is refused.
            if req.git_clone && !existing.git_clone {
                return Err(Error::Precondition(format!(
                    "sandbox {} mounts this workspace; remove it (sbx rm {}) to recreate it with --clone",
                    existing.name, existing.name
                )));
            }
            return Ok(self.view(existing).await);
        }

        let cpus = if req.cpus == 0 {
            DEFAULT_CPUS
        } else {
            req.cpus
        };
        if !(1..=MAX_CPUS).contains(&cpus) {
            return Err(Error::Invalid(format!("cpus must be 1..={MAX_CPUS}")));
        }
        let memory_mib = if req.memory_mib == 0 {
            DEFAULT_MEMORY_MIB
        } else {
            req.memory_mib
        };
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&memory_mib) {
            return Err(Error::Invalid(format!(
                "memory must be {MIN_MEMORY_MIB}..={MAX_MEMORY_MIB} MiB"
            )));
        }

        let name = if req.name.is_empty() {
            let dir = workspace
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let base = format!("{}-{}", slug(&dir), template_label(&template));
            let base = base.trim_start_matches('-').to_owned();
            if self.store.name_taken(&base, &id) {
                format!("{base}-{}", &id[..4])
            } else {
                base
            }
        } else {
            req.name
        };
        if !valid_name(&name) {
            return Err(Error::Invalid(format!(
                "name {name:?} must be 1-63 letters, digits or '-', not starting or ending with '-'"
            )));
        }
        if self.store.name_taken(&name, &id) {
            return Err(Error::Invalid(format!(
                "a sandbox named {name:?} already exists"
            )));
        }

        if !self.paths.kernel().is_file() {
            return Err(Error::Precondition(format!(
                "guest kernel not installed in {}; run `make guest-install`",
                self.paths.guest.display()
            )));
        }
        let base = self.templates.disk(&template).await?;
        let state = self.templates.state_disk().await?;

        let record = Record {
            id: id.clone(),
            name,
            workspace,
            template,
            image: base.image,
            cpus,
            memory_mib,
            created_at_unix: now_unix(),
            mounts,
            git_clone: req.git_clone,
        };
        let dir = self.paths.sandbox_dir(&id);
        let result = async {
            std::fs::create_dir_all(&dir).map_err(io_err(format!("creating {}", dir.display())))?;
            // On APFS, std::fs::copy clones the file: instant and copy-on-write.
            std::fs::copy(&base.path, dir.join(ROOT_DISK))
                .map_err(io_err("cloning the template disk"))?;
            std::fs::copy(&state, dir.join(STATE_DISK))
                .map_err(io_err("cloning the empty state disk"))?;
            self.driver.create(&self.vm_spec(&record)).await?;
            self.store.insert(record.clone())?;
            Ok::<_, Error>(())
        }
        .await;
        if let Err(e) = result {
            let _ = self.driver.delete(&id).await;
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        info!(event = "sandbox.create", sandbox = %record.id, name = %record.name, template = %record.template, image = %record.image);
        Ok(self.view(record).await)
    }

    pub async fn start(&self, query: &str) -> Result<View> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        match self.driver.status(&rec.id).await? {
            VmStatus::Running => return Ok(self.view(rec).await),
            VmStatus::Starting | VmStatus::Stopping => {
                return Err(Error::Precondition(format!(
                    "sandbox {} is busy; try again",
                    rec.name
                )));
            }
            VmStatus::Stopped | VmStatus::Error(_) => {}
        }
        let console = self.vm_spec(&rec).console_log;
        // Fresh console log per boot, private to the user.
        std::fs::write(&console, b"").map_err(io_err("resetting the console log"))?;
        self.driver.start(&rec.id).await?;
        info!(event = "sandbox.start", sandbox = %rec.id);
        let ready = async {
            self.attach_gateway(&rec.id).await?;
            guest::wait_ready(&self.driver, &rec.id, BOOT_TIMEOUT).await?;
            guest::prepare_workspaces(
                &self.driver,
                &rec.id,
                workspaces::guest_request(
                    &rec,
                    nix::unistd::getuid().as_raw(),
                    nix::unistd::getgid().as_raw(),
                ),
            )
            .await
        };
        if let Err(e) = ready.await {
            let _ = self.driver.stop(&rec.id, StopMode::Force).await;
            self.detach_gateway(&rec.id);
            return Err(Error::Unavailable(format!(
                "{e}; guest console log: {}",
                console.display()
            )));
        }
        Ok(self.view(rec).await)
    }

    pub async fn stop(&self, query: &str, force: bool) -> Result<View> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        self.stop_locked(&rec.id, force).await?;
        Ok(self.view(rec).await)
    }

    async fn stop_locked(&self, id: &str, force: bool) -> Result<()> {
        let mode = if force {
            if self.driver.status(id).await? == VmStatus::Stopped {
                return Ok(());
            }
            self.driver.stop(id, StopMode::Force).await?;
            "force"
        } else {
            guest::power_off(&self.driver, id, SHUTDOWN_TIMEOUT).await?
        };
        self.detach_gateway(id);
        if mode != "already" {
            info!(event = "sandbox.stop", sandbox = %id, mode);
        }
        Ok(())
    }

    pub async fn remove(&self, query: &str, force: bool) -> Result<()> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        match self.driver.status(&rec.id).await {
            Ok(VmStatus::Stopped) | Ok(VmStatus::Error(_)) | Err(DriverError::NotFound(_)) => {}
            Ok(_) if force => self.stop_locked(&rec.id, true).await?,
            Ok(s) => {
                return Err(Error::Precondition(format!(
                    "sandbox {} is {s:?}; stop it first or pass --force",
                    rec.name
                )));
            }
            Err(e) => return Err(e.into()),
        }
        match self.driver.delete(&rec.id).await {
            Ok(()) | Err(DriverError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }
        self.detach_gateway(&rec.id);
        let dir = self.paths.sandbox_dir(&rec.id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(io_err(format!("removing {}", dir.display())))?;
        }
        self.store.remove(&rec.id)?;
        // Its own policy rules go with it.
        self.policy.remove_sandbox(&rec.id)?;
        self.connlog.remove_sandbox(&rec.id);
        info!(event = "sandbox.remove", sandbox = %rec.id);
        Ok(())
    }

    /// Stops every running VM; called on daemon shutdown.
    pub async fn stop_all(&self) {
        for rec in self.store.list() {
            if let Ok(VmStatus::Running) = self.driver.status(&rec.id).await
                && let Err(e) = self.stop_locked(&rec.id, false).await
            {
                warn!(sandbox = %rec.id, error = %e, "stop on shutdown failed");
            }
        }
    }

    /// A gRPC client for the guest channel of a running sandbox.
    pub async fn guest(&self, id: &str) -> Result<GuestClient<Channel>> {
        guest::client(&self.driver, id).await
    }

    /// Resolves a reference and checks the sandbox is running, for exec.
    pub async fn running(&self, query: &str) -> Result<Record> {
        let rec = self.store.resolve(query)?;
        match self.driver.status(&rec.id).await? {
            VmStatus::Running => Ok(rec),
            s => Err(Error::Precondition(format!(
                "sandbox {} is {}; run `sbx start {}` first",
                rec.name,
                format!("{s:?}").to_lowercase(),
                rec.name
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn id_is_stable_and_template_specific() {
        let a = sandbox_id(Path::new("/w/proj"), "base");
        assert_eq!(a, sandbox_id(Path::new("/w/proj"), "base"));
        assert_ne!(a, sandbox_id(Path::new("/w/proj"), "claude"));
        assert_ne!(a, sandbox_id(Path::new("/w/other"), "base"));
        assert_eq!(a.len(), 12);
    }

    #[test]
    fn template_labels() {
        assert_eq!(template_label("base"), "base");
        assert_eq!(template_label("ghcr.io/acme/Agent-X:1.2"), "agent-x");
        assert_eq!(template_label("reg.example/team/img@sha256:abc"), "img");
    }

    #[test]
    fn names_are_dns_labels() {
        assert!(valid_name("proj-base"));
        assert!(!valid_name(""));
        assert!(!valid_name("-x"));
        assert!(!valid_name("x-"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("a.b"));
        assert!(!valid_name(&"a".repeat(64)));
        assert_eq!(slug("My Project_v2!"), "my-project-v2");
    }

    #[test]
    fn workspace_rules() {
        assert!(validate_workspace("").is_err());
        assert!(validate_workspace("relative/path").is_err());
        assert!(validate_workspace("/").is_err());
        assert!(validate_workspace("/definitely/not/here").is_err());
        if let Some(h) = std::env::home_dir() {
            assert!(validate_workspace(h.to_str().unwrap()).is_err());
        }
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("file");
        std::fs::write(&f, b"").unwrap();
        assert!(validate_workspace(f.to_str().unwrap()).is_err());
        assert!(validate_workspace(t.path().to_str().unwrap()).is_ok());
    }
}
