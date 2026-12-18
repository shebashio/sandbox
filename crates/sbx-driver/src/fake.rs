//! An in-process driver with no hypervisor, for tests and for developing the
//! daemon and CLI on hosts without virtualization.
//!
//! "VMs" are entries in a map. [`Driver::connect`] returns one end of an
//! in-memory pipe whose other end is served by [`FakeGuest`], a `Guest`
//! implementation that never runs host commands: `Exec` reports the argv it
//! was given, echoes stdin back, and exits 0.
//!
//! A VM made with [`VmSpec::network`] gets a real [`frame_socketpair`] at each
//! start. The host end is [`Driver::take_network`]'s, as on a real backend;
//! tests take the other end with [`FakeDriver::take_guest_network`] and play
//! the guest's network stack on it.
//!
//! Its command monitor (`Activity`) reports one exec and one exit for each
//! `Exec`, numbered per boot; a restore keeps the boot. A driver made with
//! [`FakeDriver::without_monitor`] has guests that predate the monitor.
//!
//! [`frame_socketpair`]: crate::frame_socketpair

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use futures::Stream;
use sbx_proto::v1::{
    ActivityRequest, ExecExited, ExecInput, ExecOutput, ExecStarted, GuestStats, HealthRequest,
    HealthResponse, PrepareWorkspacesRequest, PrepareWorkspacesResponse, ProcessEvent, ProcessExec,
    ProcessExit, ShutdownRequest, ShutdownResponse, StatsRequest, SyncClockRequest,
    SyncClockResponse, SyncDisksRequest, SyncDisksResponse, exec_input, exec_output,
    guest_server::{Guest, GuestServer},
    process_event,
};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::{BoxConn, Caps, Driver, DriverError, HostCheck, Result, StopMode, VmSpec, VmStatus};

/// Driver with no hypervisor. See the module docs.
#[derive(Debug, Default)]
pub struct FakeDriver {
    vms: Arc<Mutex<Vms>>,
    prepared: Arc<Mutex<Prepared>>,
    nets: Mutex<HashMap<String, Net>>,
    /// Whether to offer save/restore ([`FakeDriver::with_save_state`]).
    save_state: bool,
    monitors: Arc<Mutex<Monitors>>,
    /// Guests answer `Activity` with UNIMPLEMENTED.
    no_monitor: bool,
}

type Vms = HashMap<String, (VmSpec, VmStatus)>;
type Monitors = HashMap<String, Monitor>;

/// One VM's command monitor: what it saw this boot.
#[derive(Debug)]
struct Monitor {
    boots: u64,
    events: Vec<ProcessEvent>,
    live: broadcast::Sender<ProcessEvent>,
}

impl Monitor {
    fn boot_id(&self) -> String {
        format!("fake-boot-{}", self.boots)
    }

    fn record(&mut self, kind: process_event::Kind) -> u64 {
        let event = ProcessEvent {
            seq: self.events.len() as u64 + 1,
            boot_id: self.boot_id(),
            unix_nanos: 1,
            kind: Some(kind),
            sandbox: String::new(),
        };
        let _ = self.live.send(event.clone());
        self.events.push(event);
        self.events.len() as u64
    }
}

fn monitor<'a>(monitors: &'a mut Monitors, id: &str) -> &'a mut Monitor {
    monitors.entry(id.to_owned()).or_insert_with(|| Monitor {
        boots: 0,
        events: Vec::new(),
        live: broadcast::channel(256).0,
    })
}
type Prepared = HashMap<String, PrepareWorkspacesRequest>;

/// One boot's frame socket pair; each end is taken once.
#[derive(Debug)]
struct Net {
    host: Option<OwnedFd>,
    guest: Option<OwnedFd>,
}

impl FakeDriver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers [`Driver::save`]/[`Driver::restore`]: the "state" file names
    /// the VM, and a restore from another VM's file fails as a real one
    /// would.
    #[must_use]
    pub fn with_save_state(mut self) -> Self {
        self.save_state = true;
        self
    }

    /// Guests from before the command monitor: `Activity` is UNIMPLEMENTED.
    #[must_use]
    pub fn without_monitor(mut self) -> Self {
        self.no_monitor = true;
        self
    }

    fn state_tag(id: &str) -> String {
        format!("sbx-fake-state {id}\n")
    }

    /// The last `PrepareWorkspaces` a VM's guest received, for tests.
    pub fn prepared(&self, id: &str) -> Option<PrepareWorkspacesRequest> {
        let p = self.prepared.lock().unwrap_or_else(|p| p.into_inner());
        p.get(id).cloned()
    }

    /// Forgets the last `PrepareWorkspaces` for a VM, for tests.
    pub fn forget_prepared(&self, id: &str) {
        let mut p = self.prepared.lock().unwrap_or_else(|p| p.into_inner());
        p.remove(id);
    }

    /// The guest end of a running VM's network device, for a test to play
    /// the guest on. Taken once per boot.
    pub fn take_guest_network(&self, id: &str) -> Option<OwnedFd> {
        let mut nets = self.nets.lock().unwrap_or_else(|p| p.into_inner());
        nets.get_mut(id).and_then(|n| n.guest.take())
    }

    /// The spec a VM was created with, for tests to inspect.
    pub fn spec(&self, id: &str) -> Option<VmSpec> {
        let vms = self.vms.lock().unwrap_or_else(|p| p.into_inner());
        vms.get(id).map(|(spec, _)| spec.clone())
    }

    fn with_vm<T>(&self, id: &str, f: impl FnOnce(&mut VmStatus) -> Result<T>) -> Result<T> {
        let mut vms = self.vms.lock().unwrap_or_else(|p| p.into_inner());
        let (_, status) = vms
            .get_mut(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        f(status)
    }
}

impl FakeDriver {
    /// Starts a VM; `fresh` is a new boot (not a restore), which starts its
    /// command monitor's numbering again.
    fn boot(&self, id: &str, fresh: bool) -> Result<()> {
        let network = self.spec(id).is_some_and(|s| s.network);
        let booted = self.with_vm(id, |s| match s {
            VmStatus::Stopped | VmStatus::Error(_) => {
                *s = VmStatus::Running;
                Ok(true)
            }
            VmStatus::Running => Ok(false),
            other => Err(DriverError::InvalidState {
                id: id.to_owned(),
                state: state_name(other),
                action: "start",
                needed: "stopped",
            }),
        })?;
        if booted && network {
            let (host, guest) = crate::frame_socketpair()?;
            let mut nets = self.nets.lock().unwrap_or_else(|p| p.into_inner());
            nets.insert(
                id.to_owned(),
                Net {
                    host: Some(host),
                    guest: Some(guest),
                },
            );
        }
        if booted && fresh {
            let mut m = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
            let m = monitor(&mut m, id);
            m.boots += 1;
            m.events.clear();
        }
        Ok(())
    }
}

fn state_name(s: &VmStatus) -> String {
    match s {
        VmStatus::Error(e) => format!("in error ({e})"),
        other => format!("{other:?}").to_lowercase(),
    }
}

#[async_trait::async_trait]
impl Driver for FakeDriver {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn capabilities(&self) -> Caps {
        Caps {
            vsock: true,
            save_state: self.save_state,
            shared_dirs: true,
            network: true,
        }
    }

    async fn host_checks(&self) -> Vec<HostCheck> {
        vec![HostCheck {
            name: "fake driver".into(),
            ok: true,
            detail: "no hypervisor; for tests and development only".into(),
        }]
    }

    async fn create(&self, spec: &VmSpec) -> Result<()> {
        crate::check_shares(&spec.shares)?;
        let mut vms = self.vms.lock().unwrap_or_else(|p| p.into_inner());
        if vms.contains_key(&spec.id) {
            return Err(DriverError::AlreadyExists(spec.id.clone()));
        }
        vms.insert(spec.id.clone(), (spec.clone(), VmStatus::Stopped));
        Ok(())
    }

    async fn start(&self, id: &str) -> Result<()> {
        self.boot(id, true)
    }

    async fn stop(&self, id: &str, _mode: StopMode) -> Result<()> {
        self.with_vm(id, |s| {
            *s = VmStatus::Stopped;
            Ok(())
        })?;
        // Powering off unplugs the NIC: the gateway sees its socket close.
        let mut nets = self.nets.lock().unwrap_or_else(|p| p.into_inner());
        nets.remove(id);
        Ok(())
    }

    async fn save(&self, id: &str, path: &std::path::Path) -> Result<()> {
        if !self.save_state {
            return Err(DriverError::Unsupported("saving VM state".into()));
        }
        self.with_vm(id, |s| match s {
            VmStatus::Running => Ok(()),
            other => Err(DriverError::InvalidState {
                id: id.to_owned(),
                state: state_name(other),
                action: "save",
                needed: "running",
            }),
        })?;
        std::fs::write(path, Self::state_tag(id))?;
        self.stop(id, StopMode::Force).await
    }

    async fn restore(&self, id: &str, path: &std::path::Path) -> Result<()> {
        if !self.save_state {
            return Err(DriverError::Unsupported("restoring VM state".into()));
        }
        if std::fs::read_to_string(path)? != Self::state_tag(id) {
            return Err(DriverError::Backend(format!(
                "{} is not VM {id}'s saved state",
                path.display()
            )));
        }
        self.boot(id, false)
    }

    async fn status(&self, id: &str) -> Result<VmStatus> {
        self.with_vm(id, |s| Ok(s.clone()))
    }

    async fn delete(&self, id: &str) -> Result<()> {
        self.nets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        let mut vms = self.vms.lock().unwrap_or_else(|p| p.into_inner());
        vms.remove(id)
            .map(|_| ())
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))
    }

    async fn connect(&self, id: &str, port: u32) -> Result<BoxConn> {
        self.with_vm(id, |s| match s {
            VmStatus::Running => Ok(()),
            other => Err(DriverError::InvalidState {
                id: id.to_owned(),
                state: state_name(other),
                action: "connect",
                needed: "running",
            }),
        })?;
        if port != sbx_proto::GUEST_PORT {
            return Err(DriverError::Backend(format!(
                "connection refused on vsock port {port}"
            )));
        }
        let (client, server) = tokio::io::duplex(64 * 1024);
        let guest = FakeGuest {
            vms: self.vms.clone(),
            prepared: self.prepared.clone(),
            monitors: self.monitors.clone(),
            no_monitor: self.no_monitor,
            id: id.to_owned(),
        };
        tokio::spawn(async move {
            let incoming = tokio_stream::once(Ok::<_, std::io::Error>(server));
            if let Err(e) = tonic::transport::Server::builder()
                .add_service(GuestServer::new(guest))
                .serve_with_incoming(incoming)
                .await
            {
                tracing::warn!(error = %e, "fake guest connection ended");
            }
        });
        Ok(Box::new(client))
    }

    async fn take_network(&self, id: &str) -> Result<OwnedFd> {
        let network = self
            .spec(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?
            .network;
        let mut nets = self.nets.lock().unwrap_or_else(|p| p.into_inner());
        nets.get_mut(id)
            .and_then(|n| n.host.take())
            .ok_or_else(|| crate::no_network(id, network))
    }
}

/// A `Guest` service that runs nothing. See the module docs. `Shutdown`
/// marks its VM stopped, as a real guest powering off would.
#[derive(Debug, Clone)]
pub struct FakeGuest {
    vms: Arc<Mutex<Vms>>,
    prepared: Arc<Mutex<Prepared>>,
    monitors: Arc<Mutex<Monitors>>,
    no_monitor: bool,
    id: String,
}

impl FakeGuest {
    fn record(&self, kind: process_event::Kind) -> u64 {
        let mut m = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
        monitor(&mut m, &self.id).record(kind)
    }
}

type ActivityStream = Pin<Box<dyn Stream<Item = std::result::Result<ProcessEvent, Status>> + Send>>;

type OutStream = Pin<Box<dyn Stream<Item = std::result::Result<ExecOutput, Status>> + Send>>;

fn out(o: exec_output::Output) -> std::result::Result<ExecOutput, Status> {
    Ok(ExecOutput { output: Some(o) })
}

#[tonic::async_trait]
impl Guest for FakeGuest {
    async fn health(
        &self,
        _req: Request<HealthRequest>,
    ) -> std::result::Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            version: "fake".into(),
            kernel: "none".into(),
            uptime_ms: 0,
        }))
    }

    /// Fixed counters: 1 GiB of memory, half of it in use.
    async fn stats(
        &self,
        _req: Request<StatsRequest>,
    ) -> std::result::Result<Response<GuestStats>, Status> {
        Ok(Response::new(GuestStats {
            cpu_busy_ticks: 250,
            cpu_total_ticks: 1000,
            mem_total_bytes: 1 << 30,
            mem_available_bytes: 1 << 29,
        }))
    }

    type ExecStream = OutStream;

    async fn exec(
        &self,
        req: Request<Streaming<ExecInput>>,
    ) -> std::result::Result<Response<Self::ExecStream>, Status> {
        let mut input = req.into_inner();
        let first = input
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty exec stream"))?;
        let Some(exec_input::Input::Start(start)) = first.input else {
            return Err(Status::invalid_argument("first exec message must be start"));
        };
        let session = if start.session.is_empty() {
            "exec".to_owned()
        } else {
            start.session.clone()
        };
        let exec_seq = self.record(process_event::Kind::Exec(ProcessExec {
            pid: 1,
            ppid: 1,
            uid: if start.user == "root" { 0 } else { 1000 },
            session,
            session_pid: 1,
            exe: start
                .argv
                .first()
                .cloned()
                .unwrap_or_else(|| "/bin/sh".into()),
            argv: start.argv.clone(),
            cwd: start.cwd.clone(),
            omitted_args: 0,
        }));
        let guest = self.clone();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let _ = tx
                .send(out(exec_output::Output::Started(ExecStarted { pid: 1 })))
                .await;
            let banner = format!(
                "fake-exec[{}@{}]: {}\n",
                start.user,
                start.cwd,
                start.argv.join(" ")
            );
            let _ = tx
                .send(out(exec_output::Output::Stdout(banner.into_bytes())))
                .await;
            // `env` prints the environment it was given, like the real one.
            if start.argv == ["env"] {
                let mut vars: Vec<_> = start.env.iter().collect();
                vars.sort();
                let text: String = vars.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
                let _ = tx
                    .send(out(exec_output::Output::Stdout(text.into_bytes())))
                    .await;
            }
            while let Ok(Some(msg)) = input.message().await {
                match msg.input {
                    Some(exec_input::Input::Stdin(b)) => {
                        let _ = tx.send(out(exec_output::Output::Stdout(b))).await;
                    }
                    Some(exec_input::Input::StdinEof(_)) | None => break,
                    Some(_) => {}
                }
            }
            guest.record(process_event::Kind::Exit(ProcessExit {
                pid: 1,
                exec_seq,
                code: 0,
                signal: 0,
                duration_ms: 0,
            }));
            let _ = tx
                .send(out(exec_output::Output::Exited(ExecExited {
                    code: 0,
                    signal: 0,
                })))
                .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type ActivityStream = ActivityStream;

    /// Replays this boot's events after `after_seq` (all of them for
    /// another boot), then follows.
    async fn activity(
        &self,
        req: Request<ActivityRequest>,
    ) -> std::result::Result<Response<Self::ActivityStream>, Status> {
        if self.no_monitor {
            return Err(Status::unimplemented("Activity"));
        }
        let req = req.into_inner();
        let (held, mut live) = {
            let mut m = self.monitors.lock().unwrap_or_else(|p| p.into_inner());
            let m = monitor(&mut m, &self.id);
            let after = if req.boot_id == m.boot_id() {
                req.after_seq
            } else {
                0
            };
            let held: Vec<ProcessEvent> =
                m.events.iter().filter(|e| e.seq > after).cloned().collect();
            (held, m.live.subscribe())
        };
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            for e in held {
                if tx.send(Ok(e)).await.is_err() {
                    return;
                }
            }
            while let Ok(e) = live.recv().await {
                if tx.send(Ok(e)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn sync_clock(
        &self,
        _req: Request<SyncClockRequest>,
    ) -> std::result::Result<Response<SyncClockResponse>, Status> {
        Ok(Response::new(SyncClockResponse {}))
    }

    async fn prepare_workspaces(
        &self,
        req: Request<PrepareWorkspacesRequest>,
    ) -> std::result::Result<Response<PrepareWorkspacesResponse>, Status> {
        let req = req.into_inner();
        for m in &req.mounts {
            sbx_proto::workspace::check_target(&m.target).map_err(Status::failed_precondition)?;
        }
        let mut p = self.prepared.lock().unwrap_or_else(|p| p.into_inner());
        p.insert(self.id.clone(), req);
        Ok(Response::new(PrepareWorkspacesResponse {}))
    }

    async fn sync_disks(
        &self,
        _req: Request<SyncDisksRequest>,
    ) -> std::result::Result<Response<SyncDisksResponse>, Status> {
        Ok(Response::new(SyncDisksResponse {}))
    }

    async fn shutdown(
        &self,
        _req: Request<ShutdownRequest>,
    ) -> std::result::Result<Response<ShutdownResponse>, Status> {
        let mut vms = self.vms.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, status)) = vms.get_mut(&self.id) {
            *status = VmStatus::Stopped;
        }
        Ok(Response::new(ShutdownResponse {}))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn spec(id: &str) -> VmSpec {
        VmSpec {
            id: id.into(),
            cpus: 1,
            memory_mib: 256,
            kernel: "/k".into(),
            cmdline: String::new(),
            disks: vec![crate::Disk::read_write("/r")],
            shares: Vec::new(),
            console_log: "/c".into(),
            network: false,
            machine_id: None,
        }
    }

    #[tokio::test]
    async fn network_pair_per_boot() {
        use std::os::unix::net::UnixDatagram;
        let d = FakeDriver::new();
        d.create(&spec("off")).await.unwrap();
        d.start("off").await.unwrap();
        assert!(matches!(
            d.take_network("off").await,
            Err(DriverError::Invalid(_))
        ));

        let mut on = spec("on");
        on.network = true;
        d.create(&on).await.unwrap();
        d.start("on").await.unwrap();
        let host = UnixDatagram::from(d.take_network("on").await.unwrap());
        let guest = UnixDatagram::from(d.take_guest_network("on").unwrap());
        assert!(matches!(
            d.take_network("on").await,
            Err(DriverError::InvalidState { .. })
        ));
        guest.send(b"frame").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(host.recv(&mut buf).unwrap(), 5);

        // Stopping closes the VM side; a new boot brings a new pair.
        drop(guest);
        d.stop("on", StopMode::Force).await.unwrap();
        d.start("on").await.unwrap();
        assert!(d.take_network("on").await.is_ok());
    }

    #[tokio::test]
    async fn create_checks_shares() {
        let d = FakeDriver::new();
        let dir = tempfile::tempdir().unwrap();
        let share = |tag: &str, path: &std::path::Path| crate::Share {
            tag: tag.into(),
            host_path: path.to_owned(),
            read_only: false,
        };
        let mut ok = spec("ok");
        ok.shares = vec![share("ws0", dir.path()), share("ws1", dir.path())];
        d.create(&ok).await.unwrap();
        assert_eq!(d.spec("ok").unwrap().shares.len(), 2);

        let file = dir.path().join("f");
        std::fs::write(&file, b"").unwrap();
        for bad in [
            vec![share("", dir.path())],
            vec![share("Has Space", dir.path())],
            vec![share(&"a".repeat(37), dir.path())],
            vec![share("ws0", dir.path()), share("ws0", dir.path())],
            vec![share("ws0", std::path::Path::new("relative"))],
            vec![share("ws0", &file)],
        ] {
            let mut s = spec("bad");
            s.shares = bad;
            assert!(matches!(d.create(&s).await, Err(DriverError::Invalid(_))));
        }
    }

    #[tokio::test]
    async fn lifecycle() {
        let d = FakeDriver::new();
        d.create(&spec("a")).await.unwrap();
        assert!(matches!(
            d.create(&spec("a")).await,
            Err(DriverError::AlreadyExists(_))
        ));
        assert_eq!(d.status("a").await.unwrap(), VmStatus::Stopped);
        assert!(
            d.connect("a", sbx_proto::GUEST_PORT).await.is_err(),
            "stopped VM must refuse connections"
        );
        d.start("a").await.unwrap();
        assert_eq!(d.status("a").await.unwrap(), VmStatus::Running);
        d.stop("a", StopMode::Force).await.unwrap();
        d.delete("a").await.unwrap();
        assert!(matches!(d.status("a").await, Err(DriverError::NotFound(_))));
    }

    #[tokio::test]
    async fn connect_rejects_unknown_port() {
        let d = FakeDriver::new();
        d.create(&spec("a")).await.unwrap();
        d.start("a").await.unwrap();
        assert!(d.connect("a", 9).await.is_err());
        assert!(d.connect("a", sbx_proto::GUEST_PORT).await.is_ok());
    }
}
