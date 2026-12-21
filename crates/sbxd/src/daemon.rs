//! Sandbox lifecycle: identity, disks, driver calls, guest health, shutdown.
//! The gRPC layer (`api.rs`) is a thin translation over this.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sbx_driver::{Disk, Driver, DriverError, StopMode, VmSpec, VmStatus};
use sbx_gateway::{Dialer, Gateway, HostNetwork, Upstream};
use sbx_proto::v1::guest_client::GuestClient;
use sha2::{Digest, Sha256};
use tonic::transport::Channel;
use tracing::{debug, info, warn};

use crate::activity::ActivityLog;
use crate::connlog::ConnLog;
use crate::custom_secrets::{self, CustomSecret, CustomSecrets};
use crate::paths::Paths;
use crate::policy::PolicyStore;
use crate::ports::{self, Port};
use crate::secrets::{self, SecretStore};
use crate::store::{Record, Store, StoreError};
use crate::templates::Templates;
use crate::{guest, workspaces};

/// How long [`Daemon::stats`] waits for each guest.
const STATS_TIMEOUT: Duration = Duration::from_millis(500);

pub const DEFAULT_CPUS: u32 = 2;
pub const DEFAULT_MEMORY_MIB: u64 = 2048;
const MAX_CPUS: u32 = 64;
const MIN_MEMORY_MIB: u64 = 256;
const MAX_MEMORY_MIB: u64 = 64 * 1024;

/// Per-sandbox disk files, inside the sandbox's directory.
pub(crate) const ROOT_DISK: &str = "root.img";
pub(crate) const STATE_DISK: &str = "state.img";
/// The sandbox's own CA (see `secrets`), inside its directory. The key
/// never leaves the host.
const CA_CERT: &str = "ca.pem";
const CA_KEY: &str = "ca.key";

/// Where the guest finds the sandbox CA (sbx-init writes it there and adds
/// it to the system bundle), and the variables that point tools at it.
pub const GUEST_CA_FILE: &str = "/etc/sbx/ca.pem";
const GUEST_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Variables every sandbox process gets, pointing its tools at the
/// sandbox CA.
pub const CA_ENV: [(&str, &str); 5] = [
    ("NODE_EXTRA_CA_CERTS", GUEST_CA_FILE),
    ("SSL_CERT_FILE", GUEST_CA_BUNDLE),
    ("REQUESTS_CA_BUNDLE", GUEST_CA_BUNDLE),
    ("CURL_CA_BUNDLE", GUEST_CA_BUNDLE),
    ("GIT_SSL_CAINFO", GUEST_CA_BUNDLE),
];

/// A stopped sandbox's saved VM (memory and devices, for fast resume), and
/// the fingerprint of the VM spec it was saved with.
pub(crate) const VM_STATE: &str = "vm.state";
/// The VM's platform identity (see `VmSpec::machine_id`).
const MACHINE_ID: &str = "machine-id";
pub(crate) const VM_STATE_SPEC: &str = "vm.state.spec";
const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_TIMEOUT: Duration = Duration::from_secs(10);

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
    NotFound(String),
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
    /// Set only when Create found this sandbox under the creation lock.
    pub reused: bool,
    pub record: Record,
    pub status: VmStatus,
    /// Its published ports, and whether each is forwarding.
    pub ports: Vec<PortView>,
}

/// Whether a published port is forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortState {
    /// Listening on this host address.
    Active(SocketAddr),
    /// The sandbox is not running.
    Inactive,
    /// The sandbox is running but the host port could not be had.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortView {
    pub port: Port,
    pub state: PortState,
}

impl PortView {
    pub fn bound(&self) -> Option<u16> {
        match self.state {
            PortState::Active(addr) => Some(addr.port()),
            _ => None,
        }
    }
}

/// Aborts its task when dropped.
#[derive(Debug)]
struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A published port's host listener, while its sandbox runs.
#[derive(Debug)]
struct Listener {
    port: Port,
    state: Result<(SocketAddr, Task), String>,
}

/// What a running sandbox holds on the host: its gateway, the listeners
/// for its published ports, and the collector of its command monitor once
/// the guest is up. Dropping it stops them all.
#[derive(Debug)]
struct Running {
    gateway: Gateway,
    listeners: Vec<Listener>,
    activity: Option<Task>,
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
    /// Ports to publish, as `[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]`.
    /// Applied when the sandbox is created; ignored when it already exists.
    pub publish: Vec<String>,
    /// The egress policy to give it; empty for the default. Ignored when
    /// it already exists.
    pub policy: String,
    /// Idle auto-stop (see [`crate::idle::Setting::parse`]); empty for the
    /// default. Ignored when it already exists.
    pub idle_stop: String,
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
    /// What programs ran in sandboxes, for `sbx activity`.
    pub activity: Arc<ActivityLog>,
    /// Console pumps and log followers, for `sbx logs`.
    pub logs: Arc<crate::logs::Logs>,
    /// Idle auto-stop: what each sandbox was last used for, and the default.
    pub idle: crate::idle::Idle,
    pub(crate) store: Store,
    /// The egress gateway and port listeners of each running sandbox.
    running: Mutex<HashMap<String, Running>>,
    upstream: Arc<dyn Upstream>,
    /// Stored secrets, for the gateways and for sandbox environments.
    pub secrets: Arc<dyn SecretStore>,
    /// Custom secrets' records (their values are in `secrets`).
    pub custom_secrets: Arc<CustomSecrets>,
    /// Verifies real servers when the gateway re-encrypts a request that
    /// carries a secret.
    upstream_tls: Arc<rustls::ClientConfig>,
    /// Serialises lifecycle operations per sandbox id.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Hosted: the directory this daemon makes every workspace in. When
    /// set, callers name no host paths and publish no host ports.
    workspace_root: Option<PathBuf>,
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
        // audit=1: every process is audited from the first, for the
        // command monitor (sbx-init reads the records); the backlog holds
        // bursts until it does.
        "console=hvc0 root=/dev/vda {} rootfstype=ext4 init={} panic=-1 audit=1 audit_backlog_limit=8192 sbx.id={id} sbx.hostname={hostname}",
        if rw { "rw" } else { "ro" },
        sbx_proto::GUEST_INIT,
    )
}

pub(crate) fn now_unix() -> i64 {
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
        let prefer_file = std::env::var("SBX_SECRET_STORE").is_ok_and(|v| v == "file");
        let secrets = secrets::default_store(paths.secrets_file.clone(), prefer_file);
        let custom_secrets =
            Arc::new(CustomSecrets::load(paths.custom_secrets_file.clone()).map_err(secret_err)?);
        let upstream_tls = Arc::new(platform_tls().map_err(|e| {
            Error::Unavailable(format!("cannot load the host's TLS trust settings: {e}"))
        })?);
        Ok(Self {
            paths,
            driver,
            templates,
            policy,
            connlog: Arc::new(ConnLog::default()),
            activity: Arc::new(ActivityLog::default()),
            logs: Arc::default(),
            idle: crate::idle::Idle::default(),
            store,
            running: Mutex::new(HashMap::new()),
            upstream: Arc::new(HostNetwork),
            secrets,
            custom_secrets,
            upstream_tls,
            locks: Mutex::new(HashMap::new()),
            workspace_root: None,
        })
    }

    /// Hosted: makes every sandbox's workspace in `root` (as
    /// `root/<name>`), and refuses host paths, extra workspaces, clones of a
    /// host repository and published ports. The caller is one of several
    /// tenants on a shared host, so none of those may name the host.
    pub fn with_workspace_root(mut self, root: PathBuf) -> Self {
        self.workspace_root = Some(root);
        self
    }

    /// The hosted workspace root, if this daemon has one.
    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    /// Hosted: checks `req` names nothing on the host, and points its
    /// workspace at `root/<name>`, made private (0700) if new.
    fn hosted_spec(&self, mut req: CreateSpec) -> Result<CreateSpec> {
        use std::os::unix::fs::DirBuilderExt;
        let Some(root) = &self.workspace_root else {
            return Ok(req);
        };
        let refuse = |what: &str| {
            Err(Error::Invalid(format!(
                "this daemon is hosted: {what} are not available"
            )))
        };
        if !req.workspace.is_empty() {
            return refuse("host workspaces (leave workspace empty)");
        }
        if !req.mounts.is_empty() {
            return refuse("extra workspaces");
        }
        if req.git_clone {
            return refuse("clones of a host repository");
        }
        if !req.publish.is_empty() {
            return refuse("published ports");
        }
        if !valid_name(&req.name) {
            return Err(Error::Invalid(format!(
                "name {:?} must be 1-63 letters, digits or '-', not starting or ending with '-'",
                req.name
            )));
        }
        let dir = root.join(&req.name);
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(&dir)
            .map_err(io_err(format!("making workspace {}", dir.display())))?;
        req.workspace = dir.to_string_lossy().into_owned();
        Ok(req)
    }

    /// Uses another secret store (tests).
    pub fn with_secret_store(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secrets = store;
        self
    }

    /// What the gateways ask for the secrets a sandbox may send to a host.
    pub fn credentials(&self) -> Arc<dyn sbx_gateway::Credentials> {
        Arc::new(secrets::StoreCredentials {
            store: self.secrets.clone(),
            custom: self.custom_secrets.clone(),
        })
    }

    /// Uses another upstream network and TLS trust (tests).
    pub fn with_upstream(
        mut self,
        upstream: Arc<dyn Upstream>,
        upstream_tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        self.upstream = upstream;
        self.upstream_tls = upstream_tls;
        self
    }

    /// The sandbox's CA, made the first time it is needed.
    pub fn sandbox_ca(&self, id: &str) -> Result<sbx_gateway::tls::CaPem> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let dir = self.paths.sandbox_dir(id);
        let (cert_path, key_path) = (dir.join(CA_CERT), dir.join(CA_KEY));
        if let (Ok(cert), Ok(key)) = (
            std::fs::read_to_string(&cert_path),
            std::fs::read_to_string(&key_path),
        ) {
            return Ok(sbx_gateway::tls::CaPem { cert, key });
        }
        let ca = sbx_gateway::tls::generate_ca(id)
            .map_err(|e| Error::Unavailable(format!("making the sandbox CA: {e}")))?;
        std::fs::create_dir_all(&dir).map_err(io_err("creating the sandbox directory"))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .map_err(io_err("writing the sandbox CA key"))?;
        f.write_all(ca.key.as_bytes())
            .map_err(io_err("writing the sandbox CA key"))?;
        std::fs::write(&cert_path, &ca.cert).map_err(io_err("writing the sandbox CA"))?;
        info!(event = "sandbox.ca", sandbox = %id, "made the sandbox CA");
        Ok(ca)
    }

    /// Environment every process in the sandbox gets: where its CA is, and
    /// a placeholder for each service (and custom secret) it has a secret
    /// for.
    pub async fn sandbox_env(&self, id: &str) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = CA_ENV
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let store = self.secrets.clone();
        let custom = self.custom_secrets.clone();
        let id = id.to_owned();
        // A keychain read can block.
        if let Ok(placeholders) =
            tokio::task::spawn_blocking(move || secrets::placeholder_env(&*store, &custom, &id))
                .await
        {
            env.extend(placeholders);
        }
        env
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Running>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Connects a just-started VM's network device to a new gateway,
    /// replacing (and so stopping) any left from an earlier boot, and
    /// listens on its published ports. A port that cannot be had is
    /// reported in `sbx port ls`; it does not stop the sandbox starting.
    async fn attach_gateway(&self, rec: &Record) -> Result<()> {
        let frames = self.driver.take_network(&rec.id).await?;
        let ca = self.sandbox_ca(&rec.id)?;
        let authority = sbx_gateway::tls::Authority::new(&rec.id, &ca)
            .map_err(|e| Error::Unavailable(format!("loading the sandbox CA: {e}")))?;
        let gateway = Gateway::spawn(
            frames,
            sbx_gateway::Config {
                sandbox: rec.id.clone(),
                policy: self.policy.clone(),
                upstream: self.upstream.clone(),
                events: self.idle.events(self.connlog.clone()),
                interception: Some(sbx_gateway::Interception {
                    credentials: self.credentials(),
                    authority: Arc::new(authority),
                    upstream_tls: self.upstream_tls.clone(),
                }),
            },
        )
        .map_err(io_err("starting the network gateway"))?;
        let dialer = gateway.dialer();
        // Release the last boot's ports before taking them again.
        self.live().remove(&rec.id);
        let mut listeners = Vec::new();
        for port in &rec.ports {
            let l = listen(*port, dialer.clone(), &rec.id, &self.idle.activity).await;
            if let Err(why) = &l.state {
                warn!(event = "port.unavailable", sandbox = %rec.id, port = %port.display(None), error = %why);
            }
            listeners.push(l);
        }
        self.live().insert(
            rec.id.clone(),
            Running {
                gateway,
                listeners,
                activity: None,
            },
        );
        Ok(())
    }

    /// Starts recording what runs in a sandbox whose guest is up. It stops
    /// with the rest of what the sandbox holds while it runs.
    fn start_monitor(&self, id: &str) {
        let task = Task(tokio::spawn(crate::activity::collect(
            self.driver.clone(),
            id.to_owned(),
            self.activity.clone(),
        )));
        if let Some(running) = self.live().get_mut(id) {
            running.activity = Some(task);
        }
    }

    /// Stops a sandbox's gateway, every connection it relays, and its port
    /// listeners.
    fn detach_gateway(&self, id: &str) {
        self.live().remove(id);
        self.activity.set_monitor(id, None);
    }

    /// Each of a sandbox's published ports, and whether it is forwarding.
    fn port_views(&self, rec: &Record) -> Vec<PortView> {
        let running = self.live();
        let live = running.get(&rec.id);
        rec.ports
            .iter()
            .map(|port| {
                let state = match live.and_then(|r| r.listeners.iter().find(|l| l.port == *port)) {
                    None => PortState::Inactive,
                    Some(Listener {
                        state: Ok((addr, _)),
                        ..
                    }) => PortState::Active(*addr),
                    Some(Listener { state: Err(e), .. }) => PortState::Failed(e.clone()),
                };
                PortView { port: *port, state }
            })
            .collect()
    }

    /// Checks ports about to be published for `id` against its own and
    /// every other sandbox's.
    fn check_ports(&self, id: &str, existing: &[Port], new: &[Port]) -> Result<()> {
        for (i, p) in new.iter().enumerate() {
            if existing.contains(p) || new[..i].contains(p) {
                return Err(Error::Invalid(format!(
                    "{} is already published",
                    p.display(None)
                )));
            }
            if let Some(q) = existing.iter().chain(&new[..i]).find(|q| q.overlaps(p)) {
                return Err(Error::Invalid(format!(
                    "{} and {} want the same host port",
                    q.display(None),
                    p.display(None)
                )));
            }
            for other in self.store.list().into_iter().filter(|r| r.id != id) {
                if let Some(q) = other.ports.iter().find(|q| q.overlaps(p)) {
                    return Err(Error::Precondition(format!(
                        "host port {}:{} is already published by sandbox {} ({})",
                        p.host_ip,
                        p.host_port,
                        other.name,
                        q.display(None)
                    )));
                }
            }
        }
        Ok(())
    }

    /// Publishes more ports. While the sandbox runs they are listened on at
    /// once, all or none; otherwise from its next start.
    pub async fn publish(&self, query: &str, specs: &[String]) -> Result<Vec<PortView>> {
        if self.workspace_root.is_some() {
            return Err(Error::Invalid(
                "this daemon is hosted: published ports are not available".into(),
            ));
        }
        let new = parse_ports(specs)?;
        let mut rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        rec = self.store.resolve(&rec.id)?;
        self.check_ports(&rec.id, &rec.ports, &new)?;
        let dialer = self.live().get(&rec.id).map(|r| r.gateway.dialer());
        if let Some(dialer) = dialer {
            let mut bound = Vec::new();
            for port in &new {
                let l = listen(*port, dialer.clone(), &rec.id, &self.idle.activity).await;
                if let Err(why) = &l.state {
                    // Dropping what was bound releases it.
                    return Err(Error::Unavailable(why.clone()));
                }
                bound.push(l);
            }
            if let Some(r) = self.live().get_mut(&rec.id) {
                r.listeners.extend(bound);
            }
        }
        rec.ports.extend(&new);
        self.store.insert(rec.clone())?;
        let views = self.port_views(&rec);
        for v in views.iter().filter(|v| new.contains(&v.port)) {
            info!(event = "port.publish", sandbox = %rec.id, port = %v.port.display(v.bound()));
        }
        Ok(views)
    }

    /// Stops publishing every port a spec matches; refused, changing
    /// nothing, if some spec matches none.
    pub async fn unpublish(&self, query: &str, specs: &[String]) -> Result<Vec<PortView>> {
        let specs = specs
            .iter()
            .map(|s| ports::parse(s).map_err(Error::Invalid))
            .collect::<Result<Vec<_>>>()?;
        if specs.is_empty() {
            return Err(Error::Invalid("name at least one port".into()));
        }
        let mut rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        rec = self.store.resolve(&rec.id)?;
        let views = self.port_views(&rec);
        let matched = |v: &PortView| specs.iter().any(|s| s.matches(&v.port, v.bound()));
        if let Some(s) = specs
            .iter()
            .find(|s| !views.iter().any(|v| s.matches(&v.port, v.bound())))
        {
            return Err(Error::Invalid(format!(
                "sandbox {} publishes nothing that matches {s}",
                rec.name
            )));
        }
        let removed: Vec<PortView> = views.into_iter().filter(|v| matched(v)).collect();
        rec.ports.retain(|p| !removed.iter().any(|v| v.port == *p));
        self.store.insert(rec.clone())?;
        if let Some(r) = self.live().get_mut(&rec.id) {
            r.listeners.retain(|l| rec.ports.contains(&l.port));
        }
        for v in &removed {
            info!(event = "port.unpublish", sandbox = %rec.id, port = %v.port.display(v.bound()));
        }
        Ok(removed)
    }

    /// A sandbox's published ports.
    pub fn ports(&self, query: &str) -> Result<Vec<PortView>> {
        let rec = self.store.resolve(query)?;
        Ok(self.port_views(&rec))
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

    pub(crate) fn lock_for(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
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
            machine_id: Some(dir.join(MACHINE_ID)),
        }
    }

    async fn view(&self, record: Record) -> View {
        let status = match self.driver.status(&record.id).await {
            Ok(s) => s,
            Err(e) => VmStatus::Error(e.to_string()),
        };
        let ports = self.port_views(&record);
        View {
            reused: false,
            record,
            status,
            ports,
        }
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
        self.create_with_progress(req, None).await
    }

    pub(crate) async fn create_with_progress(
        &self,
        req: CreateSpec,
        progress: Option<sbx_image::Progress>,
    ) -> Result<View> {
        let req = self.hosted_spec(req)?;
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
        let ports = parse_ports(&req.publish)?;
        // Refused before anything is built; empty means the default, which
        // may be none yet (then the sandbox has no network until one is
        // chosen).
        let policy = if req.policy.is_empty() {
            self.policy.policy_of(None)
        } else if self.policy.get().exists(&req.policy) {
            Some(req.policy.clone())
        } else {
            return Err(Error::Invalid(format!(
                "no policy called {} (see `sbx policy show`)",
                req.policy
            )));
        };
        let idle_stop = if req.idle_stop.is_empty() {
            crate::idle::Setting::Default
        } else {
            crate::idle::Setting::parse(&req.idle_stop).map_err(Error::Invalid)?
        };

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
            return Ok(View {
                reused: true,
                ..self.view(existing).await
            });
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
        let base = self
            .templates
            .disk_with_progress(&template, progress)
            .await?;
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
            ports,
            idle_stop,
        };
        self.check_ports(&id, &[], &record.ports)?;
        let dir = self.paths.sandbox_dir(&id);
        let result = async {
            std::fs::create_dir_all(&dir).map_err(io_err(format!("creating {}", dir.display())))?;
            crate::disk::copy(&base.path, &dir.join(ROOT_DISK))
                .map_err(io_err("cloning the template disk"))?;
            crate::disk::copy(&state, &dir.join(STATE_DISK))
                .map_err(io_err("cloning the empty state disk"))?;
            self.driver.create(&self.vm_spec(&record)).await?;
            if let Some(policy) = &policy {
                self.policy.assign(&id, policy)?;
            }
            self.store.insert(record.clone())?;
            Ok::<_, Error>(())
        }
        .await;
        if let Err(e) = result {
            let _ = self.policy.remove_sandbox(&id);
            let _ = self.driver.delete(&id).await;
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        info!(event = "sandbox.create", sandbox = %record.id, name = %record.name, template = %record.template, image = %record.image, policy = policy.as_deref().unwrap_or(""));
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
        let started = std::time::Instant::now();
        let resumed = self.resume(&rec).await;
        if !resumed {
            self.driver.start(&rec.id).await?;
        }
        self.logs.watch_console(&rec.id, &console);
        let mode = if resumed { "resume" } else { "boot" };
        let ready = async {
            self.attach_gateway(&rec).await?;
            // Also sets the guest clock, which stood still while saved.
            guest::wait_ready(&self.driver, &rec.id, BOOT_TIMEOUT).await?;
            // A resumed guest still has its users, mounts and CA.
            if !resumed {
                let mut req = workspaces::guest_request(
                    &rec,
                    nix::unistd::getuid().as_raw(),
                    nix::unistd::getgid().as_raw(),
                );
                req.ca_pem = self.sandbox_ca(&rec.id)?.cert;
                guest::prepare_workspaces(&self.driver, &rec.id, req).await?;
            }
            Ok::<_, Error>(())
        };
        if let Err(e) = ready.await {
            let _ = self.driver.stop(&rec.id, StopMode::Force).await;
            self.detach_gateway(&rec.id);
            self.logs.unwatch_console(&rec.id);
            return Err(Error::Unavailable(format!(
                "{e}; guest console log: {}",
                console.display()
            )));
        }
        self.start_monitor(&rec.id);
        self.idle
            .activity
            .restart(&rec.id, std::time::Instant::now());
        info!(event = "sandbox.start", sandbox = %rec.id, mode, ms = started.elapsed().as_millis() as u64);
        Ok(self.view(rec).await)
    }

    /// Resumes a sandbox from the VM state its last stop saved, if there is
    /// one for its current spec. The state is used once: it is deleted
    /// whether or not the resume works, and a sandbox that cannot resume
    /// boots instead.
    async fn resume(&self, rec: &Record) -> bool {
        let dir = self.paths.sandbox_dir(&rec.id);
        let (state, spec_file) = (dir.join(VM_STATE), dir.join(VM_STATE_SPEC));
        if !state.exists() {
            return false;
        }
        if !self.driver.capabilities().save_state {
            // This boot changes the disks, so the saved memory can never be
            // resumed safely after it, even by a driver that could (one
            // with a newer helper, say).
            discard_saved(&dir);
            info!(event = "sandbox.resume_skipped", sandbox = %rec.id, reason = "the driver cannot restore a saved VM", "booting instead");
            return false;
        }
        let saved_for = std::fs::read_to_string(&spec_file).unwrap_or_default();
        let result = match vm_fingerprint(&self.vm_spec(rec)) {
            Ok(fp) if fp == saved_for.trim() => self
                .driver
                .restore(&rec.id, &state)
                .await
                .map_err(|e| e.to_string()),
            Ok(_) => Err("the sandbox's VM changed since it was saved".to_owned()),
            Err(e) => Err(e.to_string()),
        };
        discard_saved(&dir);
        match result {
            Ok(()) => true,
            Err(why) => {
                info!(event = "sandbox.resume_skipped", sandbox = %rec.id, reason = %why, "booting instead");
                false
            }
        }
    }

    /// Saves a running sandbox's VM for a fast resume and stops it.
    async fn save(&self, id: &str) -> Result<()> {
        let rec = self
            .store
            .get(id)
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        let dir = self.paths.sandbox_dir(id);
        let fp = vm_fingerprint(&self.vm_spec(&rec))?;
        let state = dir.join(VM_STATE);
        discard_saved(&dir);
        // The disks must stand on their own: a saved state may never be
        // resumed (a forced stop later, a changed VM, a failed restore).
        guest::sync_disks(&self.driver, id, SYNC_TIMEOUT).await?;
        if let Err(e) = self.driver.save(id, &state).await {
            discard_saved(&dir);
            return Err(e.into());
        }
        // Guest memory: the user's only. (On macOS the framework also
        // encrypts it with a key tied to this Mac.) A driver saves a file
        // (vz) or a directory of files (kvm, whose files are already 0600).
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if state.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode))
            .and_then(|()| write_private(&dir.join(VM_STATE_SPEC), fp.as_bytes()))
            .map_err(|e| {
                discard_saved(&dir);
                io_err("recording the saved VM")(e)
            })?;
        Ok(())
    }

    /// Rebuilds a stopped sandbox's root disk from the image it was made
    /// from, with the current guest init (so it gets what that init brings,
    /// such as the command monitor). The state disk (`/root`, `/home`,
    /// `/var/lib/docker`), settings, ports, policy and secrets stay; changes
    /// made elsewhere on the root disk, such as packages installed into
    /// `/usr`, do not.
    pub async fn upgrade(&self, query: &str) -> Result<View> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        if !matches!(
            self.driver.status(&rec.id).await?,
            VmStatus::Stopped | VmStatus::Error(_)
        ) {
            return Err(Error::Precondition(format!(
                "sandbox {} is running; stop it first (`sbx stop {}`)",
                rec.name, rec.name
            )));
        }
        if rec.image.is_empty() {
            return Err(Error::Precondition(format!(
                "sandbox {} was made before templates were images; recreate it",
                rec.name
            )));
        }
        let base = self
            .templates
            .disk_for_image(&rec.template, &rec.image)
            .await
            .map_err(|e| match e {
                Error::Precondition(why) => {
                    Error::Precondition(format!("cannot upgrade sandbox {}: {why}", rec.name))
                }
                other => other,
            })?;
        let dir = self.paths.sandbox_dir(&rec.id);
        let root = dir.join(ROOT_DISK);
        let staged = dir.join(format!("{ROOT_DISK}.upgrade"));
        let swapped = crate::disk::copy(&base.path, &staged)
            .and_then(|_| std::fs::rename(&staged, &root))
            .map_err(io_err("replacing the root disk"));
        if swapped.is_err() {
            let _ = std::fs::remove_file(&staged);
        }
        swapped?;
        // A saved VM ran the old disk; it must not be resumed onto the new.
        discard_saved(&dir);
        info!(event = "sandbox.upgrade", sandbox = %rec.id, image = %base.image);
        Ok(self.view(rec).await)
    }

    pub async fn stop(&self, query: &str, force: bool) -> Result<View> {
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        self.stop_locked(&rec.id, force).await?;
        Ok(self.view(rec).await)
    }

    /// Stops a sandbox: with `force`, pulls the plug; otherwise saves its VM
    /// for a fast resume where the driver can, else shuts the guest down.
    pub(crate) async fn stop_locked(&self, id: &str, force: bool) -> Result<()> {
        let mode = if force {
            if self.driver.status(id).await? == VmStatus::Stopped {
                return Ok(());
            }
            self.driver.stop(id, StopMode::Force).await?;
            "force"
        } else if self.driver.capabilities().save_state
            && self.driver.status(id).await? == VmStatus::Running
        {
            match self.save(id).await {
                Ok(()) => "saved",
                Err(e) => {
                    warn!(event = "sandbox.save_failed", sandbox = %id, error = %e, "shutting down instead");
                    guest::power_off(&self.driver, id, SHUTDOWN_TIMEOUT).await?
                }
            }
        } else {
            guest::power_off(&self.driver, id, SHUTDOWN_TIMEOUT).await?
        };
        self.detach_gateway(id);
        self.logs.unwatch_console(id);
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
        self.logs.unwatch_console(&rec.id);
        let dir = self.paths.sandbox_dir(&rec.id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(io_err(format!("removing {}", dir.display())))?;
        }
        self.store.remove(&rec.id)?;
        // Its own policy rules and secrets go with it.
        self.policy.remove_sandbox(&rec.id)?;
        self.remove_sandbox_secrets(&rec.id).await;
        self.connlog.remove_sandbox(&rec.id);
        self.activity.remove_sandbox(&rec.id);
        self.idle.activity.forget(&rec.id);
        info!(event = "sandbox.remove", sandbox = %rec.id);
        Ok(())
    }

    /// The scope a request names: global, or a sandbox by id or name.
    fn secret_scope(&self, sandbox: &str) -> Result<(secrets::Scope, Option<Record>)> {
        if sandbox.is_empty() {
            return Ok((secrets::Scope::Global, None));
        }
        let rec = self.store.resolve(sandbox)?;
        Ok((secrets::Scope::Sandbox(rec.id.clone()), Some(rec)))
    }

    /// Stores a secret. Refuses to replace one unless `force`. Returns
    /// whether one was replaced.
    pub async fn set_secret(
        &self,
        service: &str,
        sandbox: &str,
        value: String,
        force: bool,
    ) -> Result<bool> {
        let svc = known_service(service)?;
        secrets::validate(&value).map_err(|e| Error::Invalid(e.to_string()))?;
        let (scope, _) = self.secret_scope(sandbox)?;
        let store = self.secrets.clone();
        let log_scope = scope.clone();
        let replaced = tokio::task::spawn_blocking(move || {
            let existing = store.get(&scope, svc.name)?;
            if existing.is_some() && !force {
                return Err(secrets::SecretError::Invalid(format!(
                    "a {} secret is already stored here; pass --force to replace it",
                    svc.name
                )));
            }
            store.set(&scope, svc.name, &value)?;
            Ok(existing.is_some())
        })
        .await
        .map_err(|e| Error::Unavailable(e.to_string()))?
        .map_err(secret_err)?;
        info!(event = "secret.set", service = svc.name, scope = ?log_scope, replaced);
        Ok(replaced)
    }

    /// Stores a custom secret (`sbx secret set-custom`). Refuses to
    /// replace one for the same variable in the same scope unless `force`.
    /// Returns its record and whether one was replaced.
    pub async fn set_custom_secret(
        &self,
        hosts: &[String],
        env: &str,
        headers: &[String],
        sandbox: &str,
        value: String,
        force: bool,
    ) -> Result<(CustomSecret, bool)> {
        let invalid = |e: secrets::SecretError| Error::Invalid(e.to_string());
        let hosts = custom_secrets::parse_hosts(hosts).map_err(invalid)?;
        let env = custom_secrets::parse_env(env).map_err(invalid)?;
        let headers = custom_secrets::parse_headers(headers).map_err(invalid)?;
        custom_secrets::validate_value(&value).map_err(invalid)?;
        let (scope, _) = self.secret_scope(sandbox)?;
        let spec = custom_secrets::Spec {
            scope: scope.clone(),
            env,
            hosts,
            headers,
        };
        let store = self.secrets.clone();
        let custom = self.custom_secrets.clone();
        let (record, replaced) =
            tokio::task::spawn_blocking(move || custom.set(&*store, spec, &value, force))
                .await
                .map_err(|e| Error::Unavailable(e.to_string()))?
                .map_err(secret_err)?;
        let hosts: Vec<String> = record.hosts.iter().map(ToString::to_string).collect();
        info!(
            event = "secret.set",
            service = %record.name(),
            scope = ?scope,
            hosts = %hosts.join(","),
            headers = %record.effective_headers().join(","),
            replaced
        );
        Ok((record, replaced))
    }

    /// A custom secret's hosts that the network policy blocks for its scope
    /// (its sandbox's rules, or the global ones): the secret never opens a
    /// host, so it is not used for these until they are allowed.
    pub fn blocked_hosts(&self, secret: &CustomSecret) -> Vec<String> {
        secret.blocked_hosts(|dest| {
            self.policy
                .check(dest, sbx_gateway::HTTPS_PORT, secret.sandbox.as_deref())
                .allowed
        })
    }

    pub async fn remove_secret(&self, service: &str, sandbox: &str) -> Result<()> {
        if let Some(env) = service.strip_prefix(custom_secrets::PREFIX) {
            return self.remove_custom_secret(env, sandbox).await;
        }
        let svc = known_service(service)?;
        let (scope, _) = self.secret_scope(sandbox)?;
        let store = self.secrets.clone();
        let s2 = scope.clone();
        let had = tokio::task::spawn_blocking(move || store.remove(&s2, svc.name))
            .await
            .map_err(|e| Error::Unavailable(e.to_string()))?
            .map_err(secret_err)?;
        if !had {
            return Err(Error::NotFound(format!(
                "no {} secret is stored {}",
                svc.name,
                match scope {
                    secrets::Scope::Global => "globally".to_owned(),
                    secrets::Scope::Sandbox(id) => format!("for sandbox {id}"),
                }
            )));
        }
        info!(event = "secret.remove", service = svc.name, scope = ?scope);
        Ok(())
    }

    async fn remove_custom_secret(&self, env: &str, sandbox: &str) -> Result<()> {
        let (scope, _) = self.secret_scope(sandbox)?;
        let store = self.secrets.clone();
        let custom = self.custom_secrets.clone();
        let (s2, e2) = (scope.clone(), env.to_owned());
        let had = tokio::task::spawn_blocking(move || custom.remove(&*store, &s2, &e2))
            .await
            .map_err(|e| Error::Unavailable(e.to_string()))?
            .map_err(secret_err)?;
        let name = custom_secrets::name(env);
        if !had {
            return Err(Error::NotFound(format!(
                "no {name} secret is stored {}",
                match scope {
                    secrets::Scope::Global => "globally".to_owned(),
                    secrets::Scope::Sandbox(id) => format!("for sandbox {id}"),
                }
            )));
        }
        info!(event = "secret.remove", service = %name, scope = ?scope);
        Ok(())
    }

    /// The custom secrets stored, with the sandbox each is scoped to (none
    /// if global); only `sandbox`'s when it is named.
    pub fn list_custom_secrets(
        &self,
        sandbox: &str,
    ) -> Result<Vec<(Option<Record>, CustomSecret)>> {
        let only = if sandbox.is_empty() {
            None
        } else {
            Some(self.store.resolve(sandbox)?.id)
        };
        let mut out = Vec::new();
        for c in self.custom_secrets.all() {
            match &c.sandbox {
                None if only.is_none() => out.push((None, c)),
                None => {}
                Some(id) => {
                    if only.as_ref().is_some_and(|o| o != id) {
                        continue;
                    }
                    if let Ok(rec) = self.store.resolve(id) {
                        out.push((Some(rec), c));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The built-in services' secrets stored, as (sandbox record if not
    /// global, service).
    pub async fn list_secrets(&self, sandbox: &str) -> Result<Vec<(Option<Record>, String)>> {
        let only = if sandbox.is_empty() {
            None
        } else {
            Some(self.store.resolve(sandbox)?.id)
        };
        let store = self.secrets.clone();
        let all = tokio::task::spawn_blocking(move || store.list())
            .await
            .map_err(|e| Error::Unavailable(e.to_string()))?
            .map_err(secret_err)?;
        let mut out = Vec::new();
        // Custom secrets' values are listed with their records instead.
        for (scope, service) in all
            .into_iter()
            .filter(|(_, s)| !s.starts_with(custom_secrets::PREFIX))
        {
            match scope {
                secrets::Scope::Global if only.is_none() => out.push((None, service)),
                secrets::Scope::Global => {}
                secrets::Scope::Sandbox(id) => {
                    if only.as_ref().is_some_and(|o| *o != id) {
                        continue;
                    }
                    // A secret left by a sandbox that no longer exists is
                    // not shown (and is removed with `sbx rm` normally).
                    if let Ok(rec) = self.store.resolve(&id) {
                        out.push((Some(rec), service));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Forgets the secrets stored for one sandbox only.
    async fn remove_sandbox_secrets(&self, id: &str) {
        let store = self.secrets.clone();
        let custom = self.custom_secrets.clone();
        let id = id.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(e) = custom.remove_sandbox(&*store, &id) {
                warn!(event = "secret.remove_failed", sandbox = %id, error = %e);
            }
            let scope = secrets::Scope::Sandbox(id.clone());
            match store.list() {
                Ok(all) => {
                    for (s, service) in all.into_iter().filter(|(s, _)| *s == scope) {
                        if let Err(e) = store.remove(&s, &service) {
                            warn!(event = "secret.remove_failed", sandbox = %id, service, error = %e);
                        }
                    }
                }
                Err(e) => warn!(event = "secret.remove_failed", sandbox = %id, error = %e),
            }
        })
        .await;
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

    /// Live CPU and memory counters of every running sandbox whose guest
    /// answers within [`STATS_TIMEOUT`]. A guest that is too old to report
    /// them, or does not answer, is left out rather than failing the rest.
    pub async fn stats(&self) -> Vec<(String, sbx_proto::v1::GuestStats)> {
        let mut running = Vec::new();
        for rec in self.store.list() {
            if matches!(self.driver.status(&rec.id).await, Ok(VmStatus::Running)) {
                running.push(rec.id);
            }
        }
        let asks = running.into_iter().map(|id| async move {
            let ask = async {
                let mut g = self.guest(&id).await.map_err(|e| e.to_string())?;
                g.stats(sbx_proto::v1::StatsRequest {})
                    .await
                    .map(tonic::Response::into_inner)
                    .map_err(|s| s.message().to_owned())
            };
            match tokio::time::timeout(STATS_TIMEOUT, ask).await {
                Ok(Ok(stats)) => Some((id, stats)),
                Ok(Err(error)) => {
                    debug!(sandbox = %id, %error, "no stats from guest");
                    None
                }
                Err(_) => {
                    debug!(sandbox = %id, "stats timed out");
                    None
                }
            }
        });
        futures::future::join_all(asks)
            .await
            .into_iter()
            .flatten()
            .collect()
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

/// Identifies everything a saved VM depends on: the spec (CPUs, memory,
/// disks, shares, command line), the kernel file, and this sbxd. A saved
/// state is only restored into an identical VM.
fn vm_fingerprint(spec: &VmSpec) -> Result<String> {
    let kernel = std::fs::metadata(&spec.kernel).map_err(io_err("reading the guest kernel"))?;
    let modified = kernel
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let mut h = Sha256::new();
    h.update(format!(
        "sbxd {}\n{spec:?}\nkernel {} {modified}\n",
        env!("CARGO_PKG_VERSION"),
        kernel.len()
    ));
    Ok(hex::encode(h.finalize()))
}

/// Deletes a saved VM, if any.
pub(crate) fn discard_saved(dir: &Path) {
    for f in [VM_STATE, VM_STATE_SPEC] {
        let _ = crate::disk::remove_item(&dir.join(f));
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn parse_ports(specs: &[String]) -> Result<Vec<Port>> {
    specs
        .iter()
        .map(|s| {
            ports::parse(s)
                .map(|spec| spec.port())
                .map_err(Error::Invalid)
        })
        .collect()
}

/// Listens on a published port's host address and hands each connection
/// to the sandbox's gateway.
fn known_service(name: &str) -> Result<&'static secrets::Service> {
    secrets::service(name).ok_or_else(|| {
        let names: Vec<&str> = secrets::SERVICES.iter().map(|s| s.name).collect();
        Error::Invalid(format!(
            "unknown service {name:?}; one of: {} (for any other API, use `sbx secret set-custom`)",
            names.join(", ")
        ))
    })
}

fn secret_err(e: secrets::SecretError) -> Error {
    match e {
        secrets::SecretError::Invalid(m) => Error::Precondition(m),
        secrets::SecretError::Store(m) => Error::Unavailable(m),
    }
}

/// TLS for re-encrypted requests: the host's own trust settings, so a
/// corporate root the host trusts works, and nothing else does.
fn platform_tls() -> Result<rustls::ClientConfig, rustls::Error> {
    use rustls_platform_verifier::BuilderVerifierExt as _;
    Ok(
        rustls::ClientConfig::builder_with_provider(sbx_gateway::tls::provider())
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()?
            .with_no_client_auth(),
    )
}

async fn listen(
    port: Port,
    dialer: Dialer,
    sandbox: &str,
    activity: &Arc<crate::idle::Activity>,
) -> Listener {
    let state = match tokio::net::TcpListener::bind((port.host_ip, port.host_port)).await {
        Ok(l) => match l.local_addr() {
            Ok(addr) => Ok((
                addr,
                Task(tokio::spawn(accept(
                    l,
                    dialer,
                    port,
                    sandbox.to_owned(),
                    activity.clone(),
                ))),
            )),
            Err(e) => Err(format!("{}: {e}", port.display(None))),
        },
        Err(e) => Err(format!(
            "cannot listen on {}:{}: {e}",
            port.host_ip, port.host_port
        )),
    };
    Listener { port, state }
}

async fn accept(
    listener: tokio::net::TcpListener,
    dialer: Dialer,
    port: Port,
    sandbox: String,
    activity: Arc<crate::idle::Activity>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // Someone on the host is using the sandbox.
                activity.touch(&sandbox, std::time::Instant::now());
                let _ = stream.set_nodelay(true);
                match dialer.forward(port.sandbox_port, Box::new(stream)) {
                    Ok(()) => {
                        debug!(event = "port.accept", sandbox = %sandbox, peer = %peer, sandbox_port = port.sandbox_port)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotConnected => return,
                    Err(e) => {
                        warn!(event = "port.dropped", sandbox = %sandbox, peer = %peer, sandbox_port = port.sandbox_port, error = %e)
                    }
                }
            }
            Err(e) => {
                // Out of file descriptors, say: back off rather than spin.
                warn!(event = "port.accept_failed", sandbox = %sandbox, error = %e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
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
