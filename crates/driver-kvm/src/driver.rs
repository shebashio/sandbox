//! [`KvmDriver`]: the [`Driver`] for Linux hosts.

use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use sbx_driver::{
    BoxConn, Caps, Driver, DriverError, HostCheck, Result, StopMode, VmSpec, VmStatus,
};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::args::{Extra, Layout, ch_args, check_paths};
use crate::helpers::{Helper, find};
use crate::net::NetHandle;
use crate::virtiofs::{self, Features, Sandbox};
use crate::{api, vsock};

const START_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const API_TIMEOUT: Duration = Duration::from_secs(5);
/// Writing a saved VM: as long as writing its memory out takes.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(300);
/// The VMM's own log, beside the console log: `console.vmm.log` for
/// `console.log`, so VMs sharing a directory (builders) keep their own.
const VMM_LOG_EXT: &str = "vmm.log";

/// Where the driver finds its helpers and keeps its sockets.
#[derive(Debug, Clone)]
pub struct Config {
    pub cloud_hypervisor: Option<PathBuf>,
    pub virtiofsd: Option<PathBuf>,
    /// This sbxd, re-run to confine helpers ([`crate::confine`]).
    pub sbxd: PathBuf,
    /// A private directory for per-VM sockets; short, since unix socket
    /// paths are limited to 107 bytes.
    pub run_dir: PathBuf,
    /// Where a VM's snapshot is written before it moves to the path
    /// [`Driver::save`] names. It must be on that path's filesystem, so the
    /// move is a rename, and on disk, not in tmpfs: a snapshot holds the
    /// guest's memory.
    pub save_dir: PathBuf,
}

impl Config {
    /// Finds the helpers next to `sbxd`, through the overrides and on the
    /// system ([`crate::helpers`]).
    pub fn discover(run_dir: PathBuf, save_dir: PathBuf) -> io::Result<Self> {
        let sbxd = std::env::current_exe()?;
        Ok(Self {
            cloud_hypervisor: find(Helper::CloudHypervisor, Some(&sbxd)),
            virtiofsd: find(Helper::Virtiofsd, Some(&sbxd)),
            sbxd,
            run_dir,
            save_dir,
        })
    }
}

/// One running VM and everything started for it.
#[derive(Debug)]
struct Running {
    ch: Child,
    virtiofsd: Vec<Child>,
    net: Option<NetHandle>,
    layout: Layout,
    console: JoinHandle<()>,
}

#[derive(Debug)]
struct Entry {
    spec: VmSpec,
    run: Option<Running>,
    /// Host end of the current boot's network socket, until taken.
    network: Option<OwnedFd>,
}

#[derive(Debug)]
pub struct KvmDriver {
    cfg: Config,
    vms: Mutex<HashMap<String, Entry>>,
    /// virtiofsd's sandbox, once known: namespaces where they work.
    fs_sandbox: Mutex<Option<Sandbox>>,
    /// What the virtiofsd found can do, read once at start.
    fs_features: Features,
    /// Whether the kernel lets Cloud Hypervisor confine itself with
    /// Landlock (it needs [`crate::confine::VMM_ABI`]).
    vmm_landlock: bool,
    /// KVM was found to lack what Cloud Hypervisor needs ([`KVM_TOO_OLD`]).
    kvm_too_old: bool,
}

fn backend(msg: impl Into<String>) -> DriverError {
    DriverError::Backend(msg.into())
}

fn not_running(id: &str, action: &'static str) -> DriverError {
    DriverError::InvalidState {
        id: id.to_owned(),
        state: "stopped".into(),
        action,
        needed: "running",
    }
}

/// The last lines of a log for an error message: its last errors and
/// warnings if it has any (the VMM logs at info), else its last lines.
fn tail(path: &Path, lines: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let bad: Vec<&str> = all
        .iter()
        .copied()
        .filter(|l| {
            ["ERROR", "WARN", "error:", "Error"]
                .iter()
                .any(|w| l.contains(w))
        })
        .collect();
    let pick = if bad.is_empty() { all } else { bad };
    pick[pick.len().saturating_sub(lines)..].join(" | ")
}

impl KvmDriver {
    /// A driver using `cfg`. Kills VM processes a previous sbxd left in
    /// `run_dir` (it crashed, or was killed) and clears the directory.
    pub fn new(cfg: Config) -> io::Result<Self> {
        reap_stale(&cfg.run_dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cfg.run_dir)?;
        let fs_features = cfg
            .virtiofsd
            .as_deref()
            .map(virtiofs::features)
            .unwrap_or_default();
        let vmm_landlock = crate::confine::kernel_has_landlock(crate::confine::VMM_ABI);
        if !vmm_landlock {
            warn!(
                "the kernel lacks Landlock ABI 3 (Linux 6.2): Cloud Hypervisor runs under its seccomp filter without Landlock"
            );
        }
        // Only a definite no: without access to /dev/kvm yet (the kvm
        // group needs a new login), boots report that themselves.
        let kvm_too_old = matches!(kvm_has_user_memory2(), Ok(false));
        if kvm_too_old {
            warn!("{KVM_TOO_OLD}");
        }
        Ok(Self {
            cfg,
            vms: Mutex::new(HashMap::new()),
            fs_sandbox: Mutex::new(None),
            fs_features,
            vmm_landlock,
            kvm_too_old,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.vms.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ch(&self) -> Result<&Path> {
        self.cfg.cloud_hypervisor.as_deref().ok_or_else(|| {
            backend("cloud-hypervisor was not found (install the sbx package, or set SBX_CH)")
        })
    }

    fn layout(&self, id: &str) -> Layout {
        Layout::new(self.cfg.run_dir.join(id))
    }

    /// The directory VM `id`'s VMM may write snapshots into.
    fn save_stage(&self, id: &str) -> PathBuf {
        self.cfg.save_dir.join(id)
    }

    /// Starts virtiofsd for each share. The first that fails in the
    /// namespace sandbox switches every later one to Landlock.
    async fn start_shares(&self, spec: &VmSpec, layout: &Layout, log: &Path) -> Result<Vec<Child>> {
        let mut children = Vec::new();
        if spec.shares.is_empty() {
            return Ok(children);
        }
        let virtiofsd = self.cfg.virtiofsd.clone().ok_or_else(|| {
            backend("virtiofsd was not found (install the sbx package, or set SBX_VIRTIOFSD)")
        })?;
        let features = self.fs_features;
        for (i, share) in spec.shares.iter().enumerate() {
            let preferred = (*self.fs_sandbox.lock().unwrap_or_else(|e| e.into_inner()))
                .unwrap_or(Sandbox::Namespace);
            let sandbox = virtiofs::sandbox_for(share, preferred, features);
            let socket = layout.fs(i);
            let started = virtiofs::spawn(
                &virtiofsd,
                &self.cfg.sbxd,
                share,
                &socket,
                sandbox,
                features,
                log,
            )
            .await;
            let child = match started {
                Ok(c) => {
                    if sandbox == preferred {
                        *self.fs_sandbox.lock().unwrap_or_else(|e| e.into_inner()) = Some(sandbox);
                    }
                    c
                }
                Err(e) if sandbox == Sandbox::Namespace => {
                    info!(error = %e, "virtiofsd cannot use its namespace sandbox here; using Landlock");
                    *self.fs_sandbox.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(Sandbox::Landlock);
                    let _ = std::fs::remove_file(&socket);
                    virtiofs::spawn(
                        &virtiofsd,
                        &self.cfg.sbxd,
                        share,
                        &socket,
                        Sandbox::Landlock,
                        features,
                        log,
                    )
                    .await?
                }
                Err(e) => return Err(e.into()),
            };
            children.push(child);
        }
        Ok(children)
    }

    async fn boot(&self, id: &str, restore: Option<PathBuf>) -> Result<()> {
        if self.kvm_too_old {
            return Err(backend(KVM_TOO_OLD));
        }
        let spec = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            if let Some(run) = e.run.as_mut()
                && run.ch.try_wait()?.is_none()
            {
                return Err(DriverError::InvalidState {
                    id: id.to_owned(),
                    state: "running".into(),
                    action: "start",
                    needed: "stopped",
                });
            }
            e.spec.clone()
        };
        // Whatever an earlier boot left behind goes first.
        let old = self.lock().get_mut(id).and_then(|e| e.run.take());
        if let Some(old) = old {
            shut_down(old).await;
        }
        let layout = self.layout(id);
        check_paths(&spec, &layout).map_err(backend)?;
        let _ = std::fs::remove_dir_all(&layout.dir);
        std::fs::DirBuilder::new().mode(0o700).create(&layout.dir)?;
        let log = spec.console_log.with_extension(VMM_LOG_EXT);
        let save_to = self.save_stage(id);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&save_to)?;
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&log)?;
        let mut started = Partial::new(layout.clone());
        started.virtiofsd = self.start_shares(&spec, &layout, &log).await?;
        let mut host_net = None;
        if spec.network {
            let (host, vm) = sbx_driver::frame_socketpair()?;
            started.net = Some(crate::net::spawn(&layout.net(), vm, id)?);
            host_net = Some(host);
        }
        let out = std::fs::OpenOptions::new().append(true).open(&log)?;
        let restoring = restore.is_some();
        let extra = Extra {
            restore,
            save_to: Some(save_to),
            landlock: self.vmm_landlock,
        };
        let mut cmd = Command::new(self.ch()?);
        cmd.arg("-v")
            .args(ch_args(&spec, &layout, &extra))
            .stdin(Stdio::null())
            .stdout(out.try_clone()?)
            .stderr(out)
            .process_group(0)
            .kill_on_drop(true);
        let mut ch = cmd
            .spawn()
            .map_err(|e| backend(format!("starting cloud-hypervisor: {e}")))?;
        if let Err(e) = wait_running(&mut ch, &mut started.virtiofsd, &layout, restoring).await {
            let _ = ch.start_kill();
            let _ = ch.wait().await;
            started.cleanup().await;
            return Err(backend(format!("{e}; {}", tail(&log, 5))));
        }
        let console = tokio::spawn(copy_console(layout.console(), spec.console_log.clone()));
        let run = Running {
            ch,
            virtiofsd: std::mem::take(&mut started.virtiofsd),
            net: started.net.take(),
            layout,
            console,
        };
        started.disarm();
        let mut vms = self.lock();
        match vms.get_mut(id) {
            Some(e) => {
                e.run = Some(run);
                e.network = host_net;
                debug!(sandbox = id, "VM running");
                Ok(())
            }
            None => {
                // Deleted while it booted.
                drop(vms);
                tokio::spawn(shut_down(run));
                Err(DriverError::NotFound(id.to_owned()))
            }
        }
    }
}

/// What a boot has started so far, cleaned up if it fails part-way.
struct Partial {
    layout: Layout,
    virtiofsd: Vec<Child>,
    net: Option<NetHandle>,
    armed: bool,
}

impl Partial {
    fn new(layout: Layout) -> Self {
        Self {
            layout,
            virtiofsd: Vec::new(),
            net: None,
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
    async fn cleanup(&mut self) {
        for mut c in self.virtiofsd.drain(..) {
            let _ = c.start_kill();
            let _ = c.wait().await;
        }
        self.net = None;
        let _ = std::fs::remove_dir_all(&self.layout.dir);
        self.armed = false;
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if self.armed {
            // kill_on_drop ends the children; the sockets go with the dir.
            let _ = std::fs::remove_dir_all(&self.layout.dir);
        }
    }
}

/// Waits until the VM runs (or, restoring, is paused, then resumes it).
/// A helper that dies meanwhile fails it at once: Cloud Hypervisor would
/// wait on its socket until the deadline.
async fn wait_running(
    ch: &mut Child,
    virtiofsd: &mut [Child],
    layout: &Layout,
    restoring: bool,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    let api_sock = layout.api();
    loop {
        if let Some(status) = ch.try_wait()? {
            return Err(io::Error::other(format!(
                "cloud-hypervisor exited ({status})"
            )));
        }
        for c in virtiofsd.iter_mut() {
            if let Some(status) = c.try_wait()? {
                return Err(io::Error::other(format!("virtiofsd exited ({status})")));
            }
        }
        if api_sock.exists()
            && let Ok(a) = api::call(&api_sock, "GET", "vm.info", None, API_TIMEOUT).await
        {
            match vm_state(&a.body).as_deref() {
                Some("Running") => return Ok(()),
                Some("Paused") if restoring => {
                    let r = api::call(&api_sock, "PUT", "vm.resume", None, API_TIMEOUT).await?;
                    if !r.ok() {
                        return Err(io::Error::other(format!(
                            "resuming the restored VM: {} {}",
                            r.status, r.body
                        )));
                    }
                }
                _ => {}
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the VM did not start in time",
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// `state` from a `vm.info` answer.
fn vm_state(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("state")?.as_str().map(str::to_owned)
}

/// Copies the guest console into `log`, opened for appending so that sbxd
/// may truncate it at any time.
async fn copy_console(socket: PathBuf, log: PathBuf) {
    let mut stream = None;
    for _ in 0..250 {
        match tokio::net::UnixStream::connect(&socket).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let Some(mut stream) = stream else {
        warn!(socket = %socket.display(), "no console to copy");
        return;
    };
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&log)
        .await;
    match file {
        Ok(mut f) => {
            let _ = tokio::io::copy(&mut stream, &mut f).await;
        }
        Err(e) => warn!(log = %log.display(), error = %e, "cannot write the console log"),
    }
}

/// Stops a VM's processes and removes its sockets.
async fn shut_down(mut run: Running) {
    let api_sock = run.layout.api();
    if run.ch.try_wait().ok().flatten().is_none() {
        let _ = api::call(&api_sock, "PUT", "vmm.shutdown", None, API_TIMEOUT).await;
        if tokio::time::timeout(STOP_TIMEOUT, run.ch.wait())
            .await
            .is_err()
        {
            warn!("cloud-hypervisor did not exit; killing it");
            let _ = run.ch.start_kill();
            let _ = run.ch.wait().await;
        }
    }
    for mut c in run.virtiofsd.drain(..) {
        let _ = c.start_kill();
        let _ = c.wait().await;
    }
    run.net = None;
    // The console copy ends at EOF; give it a moment to flush.
    let _ = tokio::time::timeout(Duration::from_secs(1), &mut run.console).await;
    run.console.abort();
    let _ = std::fs::remove_dir_all(&run.layout.dir);
}

/// Removes a directory and what it holds; one that is not there is fine.
fn remove_dir(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes `path`, a file or a directory; one that is not there is fine.
fn remove_any(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Copies a snapshot directory (flat: a few files) into a new private one.
fn copy_dir(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        std::fs::copy(entry.path(), dst.join(entry.file_name()))?;
    }
    Ok(())
}

/// Kills the helpers a previous sbxd left running for `run_dir` and clears
/// it. They are found by their command lines, which name `run_dir`.
fn reap_stale(run_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return;
    };
    let stale: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    if stale.is_empty() {
        return;
    }
    let needle = run_dir.to_string_lossy().into_owned();
    let me = nix::unistd::getuid();
    if let Ok(procs) = std::fs::read_dir("/proc") {
        for p in procs.flatten() {
            let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(p.path()) else {
                continue;
            };
            if std::os::unix::fs::MetadataExt::uid(&meta) != me.as_raw() {
                continue;
            }
            // Only the helpers this driver starts (comm is cut to 15 bytes).
            let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
            if !matches!(comm.trim(), "cloud-hyperviso" | "virtiofsd") {
                continue;
            }
            let cmdline = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
            if String::from_utf8_lossy(&cmdline).contains(&needle) {
                warn!(pid, "killing a VM process left by an earlier sbxd");
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
        }
    }
    for dir in stale {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[async_trait::async_trait]
impl Driver for KvmDriver {
    fn name(&self) -> &'static str {
        "kvm"
    }

    fn capabilities(&self) -> Caps {
        Caps {
            vsock: true,
            // A saved VM resumes only if its workspace's virtiofsd can
            // hand its state over; otherwise it would wake up with every
            // open file and cached lookup in the workspace broken.
            save_state: self.fs_features.migration,
            shared_dirs: true,
            network: true,
        }
    }

    async fn host_checks(&self) -> Vec<HostCheck> {
        crate::driver::host_checks(&self.cfg, self.fs_features).await
    }

    async fn create(&self, spec: &VmSpec) -> Result<()> {
        let mut vms = self.lock();
        if vms.contains_key(&spec.id) {
            return Err(DriverError::AlreadyExists(spec.id.clone()));
        }
        vms.insert(
            spec.id.clone(),
            Entry {
                spec: spec.clone(),
                run: None,
                network: None,
            },
        );
        Ok(())
    }

    async fn start(&self, id: &str) -> Result<()> {
        self.boot(id, None).await
    }

    async fn stop(&self, id: &str, mode: StopMode) -> Result<()> {
        let run = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            e.network = None;
            e.run.take()
        };
        let Some(run) = run else {
            return Ok(());
        };
        if mode == StopMode::Request {
            // An ACPI power button: the guest shuts itself down.
            let _ = api::call(
                &run.layout.api(),
                "PUT",
                "vm.power-button",
                None,
                API_TIMEOUT,
            )
            .await;
        }
        shut_down(run).await;
        Ok(())
    }

    async fn status(&self, id: &str) -> Result<VmStatus> {
        let exited = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            let Some(run) = e.run.as_mut() else {
                return Ok(VmStatus::Stopped);
            };
            if run.ch.try_wait()?.is_none() {
                return Ok(VmStatus::Running);
            }
            // The guest powered itself off (or the VMM died): the helpers
            // and the run directory go now, not at the next boot, so no
            // virtiofsd is left unreaped meanwhile.
            e.network = None;
            e.run.take()
        };
        if let Some(run) = exited {
            // Awaited, not spawned: a start right after must not race the
            // removal of the run directory it is about to recreate.
            shut_down(run).await;
        }
        Ok(VmStatus::Stopped)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let entry = self
            .lock()
            .remove(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        if let Some(run) = entry.run {
            shut_down(run).await;
        }
        let _ = std::fs::remove_dir_all(self.save_stage(id));
        // The VMM's log goes with its VM. (sbxd keeps or removes the console
        // log beside it; a failed boot already put the log's errors in its
        // error.)
        let _ = std::fs::remove_file(entry.spec.console_log.with_extension(VMM_LOG_EXT));
        Ok(())
    }

    async fn save(&self, id: &str, path: &Path) -> Result<()> {
        let api_sock = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            let Some(run) = e.run.as_mut() else {
                return Err(not_running(id, "save"));
            };
            if run.ch.try_wait()?.is_some() {
                return Err(not_running(id, "save"));
            }
            run.layout.api()
        };
        // The VMM writes into the directory its Landlock rules allow
        // (fixed when it started), then the snapshot moves into place.
        let staged = self.save_stage(id).join("snapshot");
        remove_dir(&staged)?;
        std::fs::DirBuilder::new().mode(0o700).create(&staged)?;
        let paused = api::call(&api_sock, "PUT", "vm.pause", None, API_TIMEOUT).await?;
        if !paused.ok() {
            let _ = remove_dir(&staged);
            return Err(backend(format!(
                "pausing the VM: {} {}",
                paused.status, paused.body
            )));
        }
        let body = serde_json::json!({ "destination_url": format!("file://{}", staged.display()) })
            .to_string();
        let snap = api::call(
            &api_sock,
            "PUT",
            "vm.snapshot",
            Some(&body),
            SNAPSHOT_TIMEOUT,
        )
        .await;
        let failed = match snap {
            Ok(a) if a.ok() => None,
            Ok(a) => Some(format!("{} {}", a.status, a.body)),
            Err(e) => Some(e.to_string()),
        };
        if let Some(why) = failed {
            // As the contract says: on error the VM goes on running.
            let _ = api::call(&api_sock, "PUT", "vm.resume", None, API_TIMEOUT).await;
            let _ = remove_dir(&staged);
            return Err(backend(format!("saving the VM: {why}")));
        }
        let run = {
            let mut vms = self.lock();
            vms.get_mut(id).and_then(|e| {
                e.network = None;
                e.run.take()
            })
        };
        if let Some(run) = run {
            shut_down(run).await;
        }
        let placed = remove_any(path).and_then(|()| match std::fs::rename(&staged, path) {
            // Another filesystem after all: copy, holes and all.
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => copy_dir(&staged, path),
            other => other,
        });
        let _ = remove_dir(&staged);
        placed.map_err(|e| {
            let _ = remove_any(path);
            backend(format!("keeping the saved VM at {}: {e}", path.display()))
        })?;
        info!(sandbox = id, "VM saved");
        Ok(())
    }

    async fn restore(&self, id: &str, path: &Path) -> Result<()> {
        if !path.join("config.json").is_file() {
            return Err(backend(format!(
                "{} is not a Cloud Hypervisor snapshot",
                path.display()
            )));
        }
        // The restored VMM is confined by the rules saved with it, which
        // cover its save directory but not `path`: the snapshot moves back
        // there to be read. It is used once either way (see the trait).
        let staged = self.save_stage(id).join("snapshot");
        remove_dir(&staged)?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.save_stage(id))?;
        let moved = match std::fs::rename(path, &staged) {
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => copy_dir(path, &staged),
            other => other,
        };
        if let Err(e) = moved {
            let _ = remove_dir(&staged);
            return Err(backend(format!("staging the saved VM: {e}")));
        }
        let restored = self.boot(id, Some(staged.clone())).await;
        // Cloud Hypervisor has read the memory in by the time the VM runs.
        let _ = remove_dir(&staged);
        restored
    }

    async fn connect(&self, id: &str, port: u32) -> Result<BoxConn> {
        let socket = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            let Some(run) = e.run.as_mut() else {
                return Err(not_running(id, "connect"));
            };
            if run.ch.try_wait()?.is_some() {
                return Err(not_running(id, "connect"));
            }
            run.layout.vsock()
        };
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let s = tokio::net::UnixStream::connect(&socket).await?;
            vsock::handshake(s, port).await
        })
        .await
        .map_err(|_| backend(format!("vsock connect to port {port}: timed out")))??;
        Ok(Box::new(stream))
    }

    async fn take_network(&self, id: &str) -> Result<OwnedFd> {
        let mut vms = self.lock();
        let e = vms
            .get_mut(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        e.network
            .take()
            .ok_or_else(|| sbx_driver::no_network(id, e.spec.network))
    }
}

impl Drop for KvmDriver {
    fn drop(&mut self) {
        // Children die with their handles (kill_on_drop); the sockets go.
        let _ = std::fs::remove_dir_all(&self.cfg.run_dir);
    }
}

/// Cloud Hypervisor maps guest memory with `KVM_SET_USER_MEMORY_REGION2`
/// and refuses to start a VM on a kernel without it.
const KVM_TOO_OLD: &str = "this kernel's KVM lacks KVM_CAP_USER_MEMORY2, which Cloud Hypervisor needs: run Linux 6.8 or later (Debian 12: the bookworm-backports kernel; Ubuntu 22.04: the HWE kernel)";

/// Whether KVM offers what Cloud Hypervisor needs, asked of a VM as it
/// asks (a distribution kernel may backport it, so the version is no guide).
fn kvm_has_user_memory2() -> io::Result<bool> {
    let vm = kvm_ioctls::Kvm::new()
        .and_then(|k| k.create_vm())
        .map_err(io::Error::from)?;
    Ok(vm.check_extension(kvm_ioctls::Cap::UserMemory2))
}

/// `sbx doctor`'s checks for a Linux host.
async fn host_checks(cfg: &Config, fs: Features) -> Vec<HostCheck> {
    let mut checks = Vec::new();
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm");
    checks.push(HostCheck {
        name: "kvm".into(),
        ok: kvm.is_ok() && matches!(kvm_has_user_memory2(), Ok(true)),
        detail: match kvm {
            Ok(_) => match kvm_has_user_memory2() {
                Ok(true) => "/dev/kvm is available".into(),
                Ok(false) => KVM_TOO_OLD.into(),
                Err(e) => format!("/dev/kvm opens, but KVM cannot create a VM: {e}"),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                "no /dev/kvm: enable virtualization (VT-x/AMD-V) in the firmware, or nested virtualization if this is a VM".into()
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                "no access to /dev/kvm: run `sudo usermod -aG kvm $USER`, then log out and in again".into()
            }
            Err(e) => format!("/dev/kvm: {e}"),
        },
    });
    for (name, path) in [
        ("cloud-hypervisor", &cfg.cloud_hypervisor),
        ("virtiofsd", &cfg.virtiofsd),
    ] {
        let detail = match path {
            Some(p) => {
                let v = Command::new(p)
                    .arg("--version")
                    .stdin(Stdio::null())
                    .output()
                    .await
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .unwrap_or_default();
                format!(
                    "{} ({})",
                    p.display(),
                    if v.is_empty() { "version unknown" } else { &v }
                )
            }
            None => format!(
                "not found: install the sbx package, or set {}",
                if name == "virtiofsd" {
                    "SBX_VIRTIOFSD"
                } else {
                    "SBX_CH"
                }
            ),
        };
        checks.push(HostCheck {
            name: name.into(),
            ok: path.is_some(),
            detail,
        });
    }
    if cfg.virtiofsd.is_some() {
        // Not a fault: without it a stop shuts the guest down cleanly.
        checks.push(HostCheck {
            name: "resume".into(),
            ok: true,
            detail: if fs.migration {
                "a stopped sandbox resumes where it was (virtiofsd hands its state over)".into()
            } else {
                "a stopped sandbox boots afresh: this virtiofsd cannot hand its state over (the one the sbx package ships can)".into()
            },
        });
    }
    checks.push(landlock_check(
        crate::confine::kernel_has_landlock(landlock::ABI::V1),
        crate::confine::kernel_has_landlock(crate::confine::VMM_ABI),
    ));
    checks.push(HostCheck {
        name: "architecture".into(),
        ok: cfg!(any(target_arch = "x86_64", target_arch = "aarch64")),
        detail: std::env::consts::ARCH.into(),
    });
    checks
}

/// `sbx doctor`'s Landlock line: whether the kernel has Landlock at all,
/// and whether it has the ABI Cloud Hypervisor needs to use it.
fn landlock_check(any: bool, vmm: bool) -> HostCheck {
    let detail = match (any, vmm) {
        (_, true) => "the kernel enforces Landlock (confines the VMM and file sharing)",
        (true, false) => {
            "the kernel's Landlock predates ABI 3 (Linux 6.2): it confines file sharing, and the VMM runs under its seccomp filter alone"
        }
        (false, false) => {
            "the kernel does not enforce Landlock: the VMM and virtiofsd run without it"
        }
    };
    HostCheck {
        name: "landlock".into(),
        ok: any,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn vm_state_is_read_from_vm_info() {
        assert_eq!(
            vm_state(r#"{"config":{},"state":"Running","memory_actual_size":1}"#).as_deref(),
            Some("Running")
        );
        assert_eq!(vm_state("not json"), None);
    }

    #[test]
    fn tail_keeps_the_last_lines() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("log");
        std::fs::write(&f, "a\nb\n\nc\nd\n").unwrap();
        assert_eq!(tail(&f, 2), "c | d");
        std::fs::write(&f, "INFO a\n[ERROR virtiofsd] x\nINFO b\nINFO c\n").unwrap();
        assert_eq!(tail(&f, 2), "[ERROR virtiofsd] x");
    }

    #[test]
    fn reaping_clears_leftover_vm_directories() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        std::fs::create_dir_all(run.join("abc")).unwrap();
        std::fs::write(run.join("abc/api.sock"), "").unwrap();
        reap_stale(&run);
        assert!(!run.join("abc").exists());
    }

    #[test]
    fn the_landlock_check_says_what_it_confines() {
        let full = landlock_check(true, true);
        assert!(full.ok && full.detail.contains("confines the VMM and file sharing"));
        // Debian 12's 6.1: Landlock, but not the ABI Cloud Hypervisor needs.
        let old = landlock_check(true, false);
        assert!(old.ok && old.detail.contains("seccomp filter alone"));
        let none = landlock_check(false, false);
        assert!(!none.ok && none.detail.contains("run without it"));
    }
}
