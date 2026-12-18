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
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("sbxd is already running on {}", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("removing stale {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serves the API on `listener` until `shutdown` resolves.
pub async fn serve(
    daemon: Arc<daemon::Daemon>,
    listener: UnixListener,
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
    tonic::transport::Server::builder()
        .add_service(SandboxesServer::with_interceptor(
            api.clone(),
            api::check_peer,
        ))
        .add_service(PoliciesServer::with_interceptor(
            api.clone(),
            api::check_peer,
        ))
        .add_service(SecretsServer::with_interceptor(
            api.clone(),
            api::check_peer,
        ))
        .add_service(SystemServer::with_interceptor(api, api::check_peer))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), shutdown)
        .await
        .context("API server failed")
}
