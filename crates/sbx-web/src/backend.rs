//! Where a principal's requests go: which sbxd, and what may pass. Locally
//! there is one sbxd, the user's own; hosted, `sbx-api` routes each tenant
//! to its own sbxd and checks every request against the tenant's limits.

use std::any::Any;
use std::path::PathBuf;

use async_trait::async_trait;
use sbx_proto::local::Client;
use tokio::sync::Mutex;

use crate::auth::Principal;
use crate::error::ApiError;

/// How the UI is served; the browser app adapts to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `sbx web`: one user, their own machine.
    Local,
    /// `sbx-api`: signed-in people, each in a tenant of their own.
    Hosted,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Hosted => "hosted",
        }
    }
}

/// One API method, as the web API names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    pub service: &'static str,
    pub method: &'static str,
    /// Whether it changes anything (and so is audited).
    pub mutates: bool,
}

/// The query parameters a call may carry besides its body: only
/// `repository` on a hosted `Sandboxes.Create` (docs/web-api.md).
pub type Params = std::collections::BTreeMap<String, String>;

impl std::fmt::Display for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.service, self.method)
    }
}

/// Something a backend hands out and the caller keeps for as long as it
/// needs what it stands for: a terminal slot, a stream slot, or a lock held
/// from a request's check until sbxd has answered it.
pub type Hold = Box<dyn Send + Sync>;

/// Resolves principals to daemons, and checks requests on the way.
#[async_trait]
pub trait Backend: Send + Sync + std::fmt::Debug {
    fn mode(&self) -> Mode;

    /// A client for the daemon serving `p`.
    async fn client(&self, p: &Principal) -> Result<Client, ApiError>;

    /// Checks, and may rewrite, a request before it is sent. `req` is the
    /// decoded request message (`CreateRequest` for `Sandboxes.Create`, and
    /// so on). The caller keeps what it returns until sbxd has answered, so
    /// that a check (a quota) still holds when the call is made. The
    /// default lets everything through unchanged.
    async fn prepare(
        &self,
        _p: &Principal,
        _call: Call,
        _params: &Params,
        _req: &mut (dyn Any + Send),
    ) -> Result<Hold, ApiError> {
        Ok(Box::new(()))
    }

    /// Runs after `call` succeeded, with its response message (`Sandbox`
    /// for `Sandboxes.Create`, and so on). The default does nothing.
    async fn complete(
        &self,
        _p: &Principal,
        _call: Call,
        _params: &Params,
        _resp: &(dyn Any + Send + Sync),
    ) {
    }

    /// Whether `p` may open one more terminal session; the guard it returns
    /// is held for the session's life.
    fn terminal_permit(&self, _p: &Principal) -> Result<Hold, ApiError> {
        Ok(Box::new(()))
    }

    /// Whether `p` may open one more live stream (stats, activity, network,
    /// logs); the guard it returns is held for the stream's life.
    fn stream_permit(&self, _p: &Principal) -> Result<Hold, ApiError> {
        Ok(Box::new(()))
    }

    /// Records that `p` called `call` and how it ended. sbxd audits what it
    /// does itself; this records who asked, which matters when hosted.
    fn audit(&self, _p: &Principal, _call: Call, _target: &str, _outcome: Result<(), &ApiError>) {}

    /// Whether the daemons behind this backend answer (`/readyz`).
    async fn ready(&self) -> bool;
}

/// `sbx web`: the user's own sbxd, on its socket.
#[derive(Debug)]
pub struct LocalBackend {
    socket: PathBuf,
    client: Mutex<Option<Client>>,
}

impl LocalBackend {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            client: Mutex::new(None),
        }
    }
}

#[async_trait]
impl Backend for LocalBackend {
    fn mode(&self) -> Mode {
        Mode::Local
    }

    async fn client(&self, _p: &Principal) -> Result<Client, ApiError> {
        // One connection, made on first use. tonic reconnects it by itself
        // after sbxd restarts; if sbxd was never up, the next call tries
        // again.
        let mut c = self.client.lock().await;
        if let Some(c) = c.as_ref() {
            return Ok(c.clone());
        }
        let fresh = sbx_proto::local::connect(&self.socket).await?;
        *c = Some(fresh.clone());
        Ok(fresh)
    }

    async fn ready(&self) -> bool {
        let Ok(mut c) = self.client(&Principal::local()).await else {
            return false;
        };
        c.system.info(sbx_proto::v1::InfoRequest {}).await.is_ok()
    }
}
