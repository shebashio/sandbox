//! Talking to `sbx-init` in a running VM: connect over vsock, wait for it to
//! be ready, run a command to completion, and power the VM off. Used for
//! sandboxes and for the short-lived builder VMs that make template disks.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper_util::rt::TokioIo;
use sbx_driver::{Driver, StopMode, VmStatus};
use sbx_proto::v1::{
    ExecInput, ExecStart, HealthRequest, PrepareWorkspacesRequest, ShutdownRequest,
    SyncClockRequest, SyncDisksRequest, exec_input, exec_output, guest_client::GuestClient,
};
use tonic::transport::{Channel, Endpoint};
use tracing::{info, warn};

use crate::daemon::{Error, Result};

const POLL: Duration = Duration::from_millis(200);
/// Output kept from a command run with [`run`]; older bytes are dropped.
const MAX_OUTPUT: usize = 64 * 1024;

/// A gRPC client for the guest channel of a running VM. The connector dials
/// vsock through the driver, so the guest is never reachable over a network.
pub async fn client(driver: &Arc<dyn Driver>, id: &str) -> Result<GuestClient<Channel>> {
    let driver = driver.clone();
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

/// Waits until the guest answers a health check, then sets its clock.
pub async fn wait_ready(driver: &Arc<dyn Driver>, id: &str, timeout: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = String::from("no answer");
    while tokio::time::Instant::now() < deadline {
        match driver.status(id).await? {
            VmStatus::Stopped => return Err(Error::Unavailable("VM stopped during boot".into())),
            VmStatus::Error(e) => {
                return Err(Error::Unavailable(format!("VM failed during boot: {e}")));
            }
            _ => {}
        }
        match client(driver, id).await {
            Ok(mut g) => {
                match tokio::time::timeout(Duration::from_secs(2), g.health(HealthRequest {})).await
                {
                    Ok(Ok(h)) => {
                        let h = h.into_inner();
                        info!(event = "guest.ready", vm = %id, guest_version = %h.version, kernel = %h.kernel, uptime_ms = h.uptime_ms);
                        g.sync_clock(SyncClockRequest {
                            unix_nanos: now_nanos(),
                        })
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
        "guest did not become ready in {timeout:?} ({last})"
    )))
}

/// Creates the agent user and mounts the workspaces in a ready guest.
pub async fn prepare_workspaces(
    driver: &Arc<dyn Driver>,
    id: &str,
    req: PrepareWorkspacesRequest,
) -> Result<()> {
    let (n, uid, gid, git_clone) = (req.mounts.len(), req.uid, req.gid, req.git_clone);
    client(driver, id)
        .await?
        .prepare_workspaces(req)
        .await
        .map_err(|s| Error::Unavailable(format!("cannot set up workspaces: {}", s.message())))?;
    info!(event = "guest.workspaces", vm = %id, mounts = n, uid, gid, git_clone);
    Ok(())
}

/// Has the guest write all dirty pages to disk.
pub async fn sync_disks(driver: &Arc<dyn Driver>, id: &str, timeout: Duration) -> Result<()> {
    let mut g = client(driver, id).await?;
    match tokio::time::timeout(timeout, g.sync_disks(SyncDisksRequest {})).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(s)) => Err(Error::Unavailable(format!(
            "guest disk sync failed: {}",
            s.message()
        ))),
        Err(_) => Err(Error::Unavailable(format!(
            "guest disk sync timed out after {timeout:?}"
        ))),
    }
}

/// The result of [`run`].
#[derive(Debug)]
pub struct Output {
    /// Exit code, or 128 + signal.
    pub code: i32,
    /// The last [`MAX_OUTPUT`] bytes of stdout and stderr, interleaved.
    pub output: String,
}

/// Runs `argv` in the guest with no stdin and no tty, and waits for it.
pub async fn run(
    driver: &Arc<dyn Driver>,
    id: &str,
    argv: &[&str],
    timeout: Duration,
) -> Result<Output> {
    let mut g = client(driver, id).await?;
    let start = ExecInput {
        input: Some(exec_input::Input::Start(ExecStart {
            sandbox: id.to_owned(),
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        })),
    };
    let eof = ExecInput {
        input: Some(exec_input::Input::StdinEof(true)),
    };
    let work = async {
        let mut stream = g
            .exec(tokio_stream::iter([start, eof]))
            .await
            .map_err(|s| Error::Unavailable(format!("exec in guest: {}", s.message())))?
            .into_inner();
        let mut output: Vec<u8> = Vec::new();
        while let Some(msg) = stream
            .message()
            .await
            .map_err(|s| Error::Unavailable(format!("exec in guest: {}", s.message())))?
        {
            match msg.output {
                Some(exec_output::Output::Stdout(b)) | Some(exec_output::Output::Stderr(b)) => {
                    output.extend_from_slice(&b);
                    if output.len() > MAX_OUTPUT {
                        output.drain(..output.len() - MAX_OUTPUT);
                    }
                }
                Some(exec_output::Output::Exited(x)) => {
                    let code = if x.signal != 0 {
                        128 + x.signal
                    } else {
                        x.code
                    };
                    return Ok(Output {
                        code,
                        output: String::from_utf8_lossy(&output).into_owned(),
                    });
                }
                Some(exec_output::Output::Started(_)) | None => {}
            }
        }
        Err(Error::Unavailable(
            "guest closed the exec stream without an exit status".into(),
        ))
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| Error::Unavailable(format!("{} did not finish in {timeout:?}", argv[0])))?
}

/// Asks the guest to power off; forces it after `timeout`. Returns how it stopped.
pub async fn power_off(
    driver: &Arc<dyn Driver>,
    id: &str,
    timeout: Duration,
) -> Result<&'static str> {
    if driver.status(id).await? == VmStatus::Stopped {
        return Ok("already");
    }
    if let Ok(mut g) = client(driver, id).await {
        let _ = tokio::time::timeout(Duration::from_secs(3), g.shutdown(ShutdownRequest {})).await;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if driver.status(id).await? == VmStatus::Stopped {
            return Ok("clean");
        }
        tokio::time::sleep(POLL).await;
    }
    warn!(vm = %id, "guest did not power off in time; forcing");
    driver.stop(id, StopMode::Force).await?;
    Ok("force")
}

fn now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
