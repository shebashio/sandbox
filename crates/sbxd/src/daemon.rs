//! Sandbox lifecycle: identity, disks, driver calls, guest health, shutdown.
//! The gRPC layer (`api.rs`) is a thin translation over this.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper_util::rt::TokioIo;
use sbx_driver::{Driver, DriverError, StopMode, VmSpec, VmStatus};
use sbx_proto::v1::{HealthRequest, ShutdownRequest, SyncClockRequest, guest_client::GuestClient};
use sha2::{Digest, Sha256};
use tonic::transport::{Channel, Endpoint};
use tracing::{info, warn};

use crate::paths::Paths;
use crate::store::{Record, Store, StoreError};

/// Templates the daemon can boot today. M2 replaces this with the OCI store.
pub const TEMPLATES: &[&str] = &["base"];

pub const DEFAULT_CPUS: u32 = 2;
pub const DEFAULT_MEMORY_MIB: u64 = 2048;
const MAX_CPUS: u32 = 64;
const MIN_MEMORY_MIB: u64 = 256;
const MAX_MEMORY_MIB: u64 = 64 * 1024;

const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(200);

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
}

#[derive(Debug)]
pub struct Daemon {
    pub paths: Paths,
    pub driver: Arc<dyn Driver>,
    store: Store,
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

/// Canonicalises and checks a workspace path. Refuses `/` and the home
/// directory itself: a sandbox gets one project, never the whole machine.
pub fn validate_workspace(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(Error::Invalid("workspace path is required".into()));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(Error::Invalid(format!(
            "workspace {raw:?} must be an absolute path"
        )));
    }
    let canon = p
        .canonicalize()
        .map_err(|e| Error::Invalid(format!("workspace {raw:?}: {e}")))?;
    if !canon.is_dir() {
        return Err(Error::Invalid(format!(
            "workspace {} is not a directory",
            canon.display()
        )));
    }
    if canon.parent().is_none() {
        return Err(Error::Invalid(
            "the filesystem root cannot be a workspace".into(),
        ));
    }
    if let Some(home) = std::env::home_dir().and_then(|h| h.canonicalize().ok())
        && canon == home
    {
        return Err(Error::Invalid(
            "your home directory cannot be a workspace; pick a project folder".into(),
        ));
    }
    Ok(canon)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl Daemon {
    pub fn new(paths: Paths, driver: Arc<dyn Driver>) -> Result<Self> {
        let store = Store::load(&paths.state_file)?;
        Ok(Self {
            paths,
            driver,
            store,
            locks: Mutex::new(HashMap::new()),
        })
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
        VmSpec {
            id: rec.id.clone(),
            cpus: rec.cpus,
            memory_mib: rec.memory_mib,
            kernel: self.paths.kernel(),
            cmdline: format!(
                "console=hvc0 root=/dev/vda rw rootfstype=ext4 init=/sbin/sbx-init panic=-1 \
                 sbx.id={} sbx.hostname={}",
                rec.id, rec.name
            ),
            root_disk: dir.join("root.img"),
            console_log: dir.join("console.log"),
        }
    }

    async fn view(&self, record: Record) -> View {
        let status = match self.driver.status(&record.id).await {
            Ok(s) => s,
            Err(e) => VmStatus::Error(e.to_string()),
        };
        View { record, status }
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
        if !TEMPLATES.contains(&template.as_str()) {
            return Err(Error::Invalid(format!(
                "unknown template {template:?} (available: {})",
                TEMPLATES.join(", ")
            )));
        }
        let workspace = validate_workspace(&req.workspace)?;
        let id = sandbox_id(&workspace, &template);

        let lock = self.lock_for(&id);
        let _guard = lock.lock().await;
        if let Some(existing) = self.store.get(&id) {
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
            let base = format!("{}-{template}", slug(&dir));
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

        let base_disk = self.paths.base_root_disk();
        if !base_disk.is_file() || !self.paths.kernel().is_file() {
            return Err(Error::Precondition(format!(
                "guest image not installed in {}; run `make guest-install`",
                self.paths.guest.display()
            )));
        }

        let record = Record {
            id: id.clone(),
            name,
            workspace,
            template,
            cpus,
            memory_mib,
            created_at_unix: now_unix(),
        };
        let dir = self.paths.sandbox_dir(&id);
        let result = async {
            std::fs::create_dir_all(&dir).map_err(io_err(format!("creating {}", dir.display())))?;
            // On APFS, std::fs::copy clones the file: instant and copy-on-write.
            let disk = dir.join("root.img");
            std::fs::copy(&base_disk, &disk).map_err(io_err("cloning the base root disk"))?;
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
        info!(event = "sandbox.create", sandbox = %record.id, name = %record.name, template = %record.template);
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
        if let Err(e) = self.wait_healthy(&rec.id).await {
            let _ = self.driver.stop(&rec.id, StopMode::Force).await;
            return Err(Error::Unavailable(format!(
                "{e}; guest console log: {}",
                console.display()
            )));
        }
        Ok(self.view(rec).await)
    }

    async fn wait_healthy(&self, id: &str) -> Result<()> {
        let deadline = tokio::time::Instant::now() + BOOT_TIMEOUT;
        let mut last = String::from("no answer");
        while tokio::time::Instant::now() < deadline {
            match self.driver.status(id).await? {
                VmStatus::Stopped => {
                    return Err(Error::Unavailable("VM stopped during boot".into()));
                }
                VmStatus::Error(e) => {
                    return Err(Error::Unavailable(format!("VM failed during boot: {e}")));
                }
                _ => {}
            }
            match self.guest(id).await {
                Ok(mut g) => {
                    match tokio::time::timeout(Duration::from_secs(2), g.health(HealthRequest {}))
                        .await
                    {
                        Ok(Ok(h)) => {
                            let h = h.into_inner();
                            info!(event = "sandbox.healthy", sandbox = %id, guest_version = %h.version, kernel = %h.kernel, uptime_ms = h.uptime_ms);
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                                .unwrap_or(0);
                            g.sync_clock(SyncClockRequest { unix_nanos: now })
                                .await
                                .map_err(|s| {
                                    Error::Unavailable(format!(
                                        "cannot set the guest clock: {}",
                                        s.message()
                                    ))
                                })?;
                            return Ok(());
                        }
                        Ok(Err(s)) => last = s.message().to_owned(),
                        Err(_) => last = "health check timed out".into(),
                    }
                }
                Err(e) => last = e.to_string(),
            }
            tokio::time::sleep(POLL).await;
        }
        Err(Error::Unavailable(format!(
            "guest did not become ready in {BOOT_TIMEOUT:?} ({last})"
        )))
    }

    pub async fn stop(&self, query: &str, force: bool) -> Result<View> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        self.stop_locked(&rec.id, force).await?;
        Ok(self.view(rec).await)
    }

    async fn stop_locked(&self, id: &str, force: bool) -> Result<()> {
        if self.driver.status(id).await? == VmStatus::Stopped {
            return Ok(());
        }
        if !force {
            // Clean path: the guest syncs its disks and powers off.
            if let Ok(mut g) = self.guest(id).await {
                let _ =
                    tokio::time::timeout(Duration::from_secs(3), g.shutdown(ShutdownRequest {}))
                        .await;
            }
            let deadline = tokio::time::Instant::now() + SHUTDOWN_TIMEOUT;
            while tokio::time::Instant::now() < deadline {
                if self.driver.status(id).await? == VmStatus::Stopped {
                    info!(event = "sandbox.stop", sandbox = %id, mode = "clean");
                    return Ok(());
                }
                tokio::time::sleep(POLL).await;
            }
            warn!(sandbox = %id, "guest did not power off in time; forcing");
        }
        self.driver.stop(id, StopMode::Force).await?;
        info!(event = "sandbox.stop", sandbox = %id, mode = "force");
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
        let dir = self.paths.sandbox_dir(&rec.id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(io_err(format!("removing {}", dir.display())))?;
        }
        self.store.remove(&rec.id)?;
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

    /// A gRPC client for the guest channel of a running sandbox. The
    /// connector dials vsock through the driver, so the guest is never
    /// reachable over any network.
    pub async fn guest(&self, id: &str) -> Result<GuestClient<Channel>> {
        let driver = self.driver.clone();
        let id = id.to_owned();
        let channel = Endpoint::from_static("http://guest.sbx.invalid")
            .connect_timeout(Duration::from_secs(2))
            .connect_with_connector(tower::service_fn(move |_uri| {
                let driver = driver.clone();
                let id = id.clone();
                async move {
                    driver
                        .connect(&id, sbx_proto::GUEST_PORT)
                        .await
                        .map(TokioIo::new)
                        .map_err(std::io::Error::other)
                }
            }))
            .await
            .map_err(|e| Error::Unavailable(format!("cannot reach the guest: {e}")))?;
        Ok(GuestClient::new(channel))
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
