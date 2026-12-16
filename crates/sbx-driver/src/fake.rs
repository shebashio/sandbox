//! An in-process driver with no hypervisor, for tests and for developing the
//! daemon and CLI on hosts without virtualization.
//!
//! "VMs" are entries in a map. [`Driver::connect`] returns one end of an
//! in-memory pipe whose other end is served by [`FakeGuest`], a `Guest`
//! implementation that never runs host commands: `Exec` reports the argv it
//! was given, echoes stdin back, and exits 0.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use futures::Stream;
use sbx_proto::v1::{
    ExecExited, ExecInput, ExecOutput, ExecStarted, HealthRequest, HealthResponse,
    PrepareWorkspacesRequest, PrepareWorkspacesResponse, ShutdownRequest, ShutdownResponse,
    SyncClockRequest, SyncClockResponse, exec_input, exec_output,
    guest_server::{Guest, GuestServer},
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::{BoxConn, Caps, Driver, DriverError, HostCheck, Result, StopMode, VmSpec, VmStatus};

/// Driver with no hypervisor. See the module docs.
#[derive(Debug, Default)]
pub struct FakeDriver {
    vms: Arc<Mutex<Vms>>,
    prepared: Arc<Mutex<Prepared>>,
}

type Vms = HashMap<String, (VmSpec, VmStatus)>;
type Prepared = HashMap<String, PrepareWorkspacesRequest>;

impl FakeDriver {
    pub fn new() -> Self {
        Self::default()
    }

    /// The last `PrepareWorkspaces` a VM's guest received, for tests.
    pub fn prepared(&self, id: &str) -> Option<PrepareWorkspacesRequest> {
        let p = self.prepared.lock().unwrap_or_else(|p| p.into_inner());
        p.get(id).cloned()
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
            save_state: false,
            shared_dirs: true,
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
        self.with_vm(id, |s| match s {
            VmStatus::Stopped | VmStatus::Error(_) => {
                *s = VmStatus::Running;
                Ok(())
            }
            VmStatus::Running => Ok(()),
            other => Err(DriverError::InvalidState {
                id: id.to_owned(),
                state: state_name(other),
                action: "start",
                needed: "stopped",
            }),
        })
    }

    async fn stop(&self, id: &str, _mode: StopMode) -> Result<()> {
        self.with_vm(id, |s| {
            *s = VmStatus::Stopped;
            Ok(())
        })
    }

    async fn status(&self, id: &str) -> Result<VmStatus> {
        self.with_vm(id, |s| Ok(s.clone()))
    }

    async fn delete(&self, id: &str) -> Result<()> {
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
}

/// A `Guest` service that runs nothing. See the module docs. `Shutdown`
/// marks its VM stopped, as a real guest powering off would.
#[derive(Debug, Clone)]
pub struct FakeGuest {
    vms: Arc<Mutex<Vms>>,
    prepared: Arc<Mutex<Prepared>>,
    id: String,
}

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
            while let Ok(Some(msg)) = input.message().await {
                match msg.input {
                    Some(exec_input::Input::Stdin(b)) => {
                        let _ = tx.send(out(exec_output::Output::Stdout(b))).await;
                    }
                    Some(exec_input::Input::StdinEof(_)) | None => break,
                    Some(_) => {}
                }
            }
            let _ = tx
                .send(out(exec_output::Output::Exited(ExecExited {
                    code: 0,
                    signal: 0,
                })))
                .await;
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
        }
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
