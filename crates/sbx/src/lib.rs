//! Client side of SHE BASH Sandbox: connecting to a daemon and streaming exec
//! sessions. The `sbx` binary is a thin layer of commands over this.

#![forbid(unsafe_code)]

pub mod exec;
pub mod mounts;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use hyper_util::rt::TokioIo;
use sbx_proto::v1::{sandboxes_client::SandboxesClient, system_client::SystemClient};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint};

/// Clients for one daemon.
#[derive(Debug, Clone)]
pub struct Client {
    pub sandboxes: SandboxesClient<Channel>,
    pub system: SystemClient<Channel>,
}

/// Resolves the socket for `home`, or the default home.
pub fn socket_for(home: Option<&Path>) -> Result<PathBuf> {
    let home = match home {
        Some(h) => h.to_owned(),
        None => sbx_proto::local::default_home()
            .context("cannot find the user data directory; set SBX_HOME")?,
    };
    Ok(sbx_proto::local::socket_path(&home))
}

/// Connects to the daemon listening on `socket`.
pub async fn connect(socket: &Path) -> Result<Client> {
    if !socket.exists() {
        return Err(anyhow!(
            "sbxd is not running (no socket at {}). Start it with `sbxd`.",
            socket.display()
        ));
    }
    let path = socket.to_owned();
    let channel = Endpoint::from_static("http://sbxd.local.invalid")
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .with_context(|| format!("connecting to sbxd at {}", socket.display()))?;
    Ok(Client {
        sandboxes: SandboxesClient::new(channel.clone()),
        system: SystemClient::new(channel),
    })
}

/// Turns a gRPC status into an error message a person can act on.
pub fn status_error(s: tonic::Status) -> anyhow::Error {
    anyhow!("{}", s.message())
}
