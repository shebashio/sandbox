//! The `sbx.v1.Guest` API on vsock. Only the host (CID 2) may connect.

use std::pin::Pin;
use std::time::Duration;

use futures::Stream;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use sbx_proto::v1::{
    ActivityRequest, ExecInput, ExecOutput, ExecStarted, GuestStats, HealthRequest, HealthResponse,
    PrepareWorkspacesRequest, PrepareWorkspacesResponse, ShutdownRequest, ShutdownResponse,
    StatsRequest, SyncClockRequest, SyncClockResponse, SyncDisksRequest, SyncDisksResponse,
    exec_input::Input,
    exec_output::Output,
    guest_server::{Guest, GuestServer},
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockConnectInfo, VsockListener};
use tonic::{Request, Response, Status, Streaming};
use tracing::info;

use super::process::{self, Control, Spec};
use super::{docker, monitor, system, workspace};

fn only_host(req: Request<()>) -> Result<Request<()>, Status> {
    let cid = req
        .extensions()
        .get::<VsockConnectInfo>()
        .and_then(VsockConnectInfo::peer_addr)
        .map(|a| a.cid());
    if cid == Some(VMADDR_CID_HOST) {
        Ok(req)
    } else {
        Err(Status::permission_denied(
            "only the host may use the guest API",
        ))
    }
}

pub async fn serve(port: u32) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
    info!(port, "guest API listening on vsock");
    tonic::transport::Server::builder()
        .add_service(GuestServer::with_interceptor(GuestSvc, only_host))
        .serve_with_incoming(listener.incoming())
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct GuestSvc;

type ExecStream = Pin<Box<dyn Stream<Item = Result<ExecOutput, Status>> + Send>>;

fn to_u16(v: u32) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}

#[tonic::async_trait]
impl Guest for GuestSvc {
    async fn health(
        &self,
        _req: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            kernel: system::kernel_release(),
            uptime_ms: system::uptime_ms(),
        }))
    }

    type ExecStream = ExecStream;

    async fn exec(
        &self,
        req: Request<Streaming<ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        let mut inbound = req.into_inner();
        let first = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty exec stream"))?;
        let Some(Input::Start(start)) = first.input else {
            return Err(Status::invalid_argument("first exec message must be start"));
        };
        let size = start.size.unwrap_or_default();
        let spec = Spec {
            argv: start.argv,
            env: start.env,
            cwd: start.cwd,
            user: start.user,
            tty: start.tty,
            rows: to_u16(size.rows),
            cols: to_u16(size.cols),
            session: start.session,
        };

        let (out_tx, out_rx) = mpsc::channel(64);
        let proc = process::spawn(&spec, &out_tx).map_err(|e| {
            let what = spec.argv.first().map(String::as_str).unwrap_or("shell");
            Status::failed_precondition(format!("cannot start {what}: {e}"))
        })?;
        info!(pid = proc.pid, tty = spec.tty, "process started");
        let _ = out_tx
            .send(Ok(ExecOutput {
                output: Some(Output::Started(ExecStarted {
                    pid: proc.pid.unsigned_abs(),
                })),
            }))
            .await;

        let (ctl_tx, ctl_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Ok(Some(m)) = inbound.message().await {
                let ctl = match m.input {
                    Some(Input::Stdin(b)) => Control::Stdin(b),
                    Some(Input::StdinEof(_)) => Control::StdinEof,
                    Some(Input::Resize(s)) => Control::Resize {
                        rows: to_u16(s.rows),
                        cols: to_u16(s.cols),
                    },
                    Some(Input::Signal(n)) => Control::Signal(n),
                    Some(Input::Start(_)) | None => continue,
                };
                if ctl_tx.send(ctl).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(proc.supervise(ctl_rx, out_tx));
        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    type ActivityStream = monitor::ActivityStream;

    async fn activity(
        &self,
        req: Request<ActivityRequest>,
    ) -> Result<Response<Self::ActivityStream>, Status> {
        let req = req.into_inner();
        monitor::subscribe(req.after_seq, &req.boot_id).map(Response::new)
    }

    async fn stats(&self, _req: Request<StatsRequest>) -> Result<Response<GuestStats>, Status> {
        system::stats()
            .map(Response::new)
            .ok_or_else(|| Status::unavailable("cannot read /proc/stat or /proc/meminfo"))
    }

    async fn sync_clock(
        &self,
        req: Request<SyncClockRequest>,
    ) -> Result<Response<SyncClockResponse>, Status> {
        let nanos = req.into_inner().unix_nanos;
        system::set_clock(nanos).map_err(|e| Status::internal(format!("cannot set clock: {e}")))?;
        Ok(Response::new(SyncClockResponse {}))
    }

    async fn prepare_workspaces(
        &self,
        req: Request<PrepareWorkspacesRequest>,
    ) -> Result<Response<PrepareWorkspacesResponse>, Status> {
        let req = req.into_inner();
        let gid = req.gid;
        // Mounting and rewriting /etc are blocking filesystem work.
        tokio::task::spawn_blocking(move || workspace::prepare(&req))
            .await
            .map_err(|e| Status::internal(format!("prepare task failed: {e}")))?
            .map_err(Status::failed_precondition)?;
        // The engine's socket is for the agent's group, which exists now.
        docker::start(gid);
        Ok(Response::new(PrepareWorkspacesResponse {}))
    }

    async fn sync_disks(
        &self,
        _req: Request<SyncDisksRequest>,
    ) -> Result<Response<SyncDisksResponse>, Status> {
        tokio::task::spawn_blocking(nix::unistd::sync)
            .await
            .map_err(|e| Status::internal(format!("sync task failed: {e}")))?;
        info!("disks synced");
        Ok(Response::new(SyncDisksResponse {}))
    }

    async fn shutdown(
        &self,
        _req: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        info!("shutdown requested by host");
        tokio::spawn(async {
            // Reply first, then give every process a chance to exit cleanly.
            tokio::time::sleep(Duration::from_millis(100)).await;
            docker::stop().await;
            // kill(-1) reaches every process but init; only safe as PID 1.
            if std::process::id() == 1 {
                let _ = kill(Pid::from_raw(-1), Signal::SIGTERM);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            system::power_off();
        });
        Ok(Response::new(ShutdownResponse {}))
    }
}
