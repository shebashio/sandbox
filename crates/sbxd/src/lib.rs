//! SHE BASH Sandbox daemon library. The binary in `main.rs` wires it to a
//! driver and a unix socket; tests drive it with the fake driver.

#![forbid(unsafe_code)]

pub mod activity;
pub mod agents;
pub mod api;
pub mod checkpoints;
pub mod connlog;
pub mod custom_secrets;
pub mod daemon;
pub mod disk;
pub mod guest;
pub mod idle;
pub mod logs;
pub mod paths;
pub mod policy;
pub mod ports;
pub mod secrets;
pub mod store;
pub mod templates;
pub mod workspaces;

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use sbx_proto::v1::{
    policies_server::PoliciesServer, sandboxes_server::SandboxesServer,
    secrets_server::SecretsServer, system_server::SystemServer,
};
use std::os::unix::fs::PermissionsExt;
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::wrappers::UnixListenerStream;

/// Binds the API socket, refusing to steal one a live daemon is serving.
pub async fn bind_socket(path: &Path) -> Result<UnixListener> {
    bind_socket_mode(path, 0o600).await
}

/// Hosted: binds the API socket for the user sbxd runs as *and* a control
/// plane running as another user. The socket is 0666 so that the control
/// plane can connect; what keeps everybody else out is its directory,
/// which must be sbxd's own, a real directory (not a link), writable by
/// sbxd alone and not reachable by others (no `o` bits: the host's
/// tmpfiles or the service unit makes it `0750 <tenant>:sbx-api`), and the
/// peer check in [`api::Access`].
pub async fn bind_shared_socket(path: &Path) -> Result<UnixListener> {
    use std::os::unix::fs::MetadataExt as _;
    let dir = path
        .parent()
        .with_context(|| format!("{} has no directory", path.display()))?;
    let m = std::fs::symlink_metadata(dir).with_context(|| format!("reading {}", dir.display()))?;
    let mode = m.mode();
    let me = nix::unistd::geteuid().as_raw();
    if !m.is_dir() {
        bail!("{} must be a directory, not a link", dir.display());
    }
    if m.uid() != me {
        bail!(
            "{} belongs to uid {}, not to sbxd's uid {me}; a shared sbxd socket needs a directory of its own",
            dir.display(),
            m.uid()
        );
    }
    if mode & 0o027 != 0 {
        bail!(
            "{} is reachable by other users (mode {:o}); a shared sbxd socket needs a directory only its user can change and only it and the control plane can enter",
            dir.display(),
            mode & 0o777
        );
    }
    bind_socket_mode(path, 0o666).await
}

async fn bind_socket_mode(path: &Path, mode: u32) -> Result<UnixListener> {
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("sbxd is already running on {}", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("removing stale {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Serves the API on `listener` until `shutdown` resolves, to the user sbxd
/// runs as only.
pub async fn serve(
    daemon: Arc<daemon::Daemon>,
    listener: UnixListener,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<()> {
    serve_with(daemon, listener, api::Access::owner_only(), shutdown).await
}

/// Serves the API on `listener` to the callers `access` admits.
pub async fn serve_with(
    daemon: Arc<daemon::Daemon>,
    listener: UnixListener,
    access: api::Access,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<()> {
    // Followers of the connection and activity logs never finish on their own; end them
    // so that the server's graceful shutdown does not wait on them forever.
    let (connlog, activity) = (daemon.connlog.clone(), daemon.activity.clone());
    let logs = daemon.logs.clone();
    let shutdown = async move {
        shutdown.await;
        connlog.close();
        activity.close();
        logs.close();
    };
    let api = api::Api::new(daemon);
    let check = move |req| access.check(req);
    tonic::transport::Server::builder()
        .add_service(SandboxesServer::with_interceptor(api.clone(), check))
        .add_service(PoliciesServer::with_interceptor(api.clone(), check))
        .add_service(SecretsServer::with_interceptor(api.clone(), check))
        .add_service(SystemServer::with_interceptor(api, check))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), shutdown)
        .await
        .context("API server failed")
}
