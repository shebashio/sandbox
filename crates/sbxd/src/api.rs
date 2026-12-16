//! gRPC surface of sbxd: translates the `sbx.v1` API onto [`Daemon`].

use sbx_proto::workspace::AGENT_USER;
use std::pin::Pin;
use std::sync::Arc;

use futures::{Stream, StreamExt, future, stream};
use sbx_driver::VmStatus;
use sbx_proto::v1::{
    Check, CreateRequest, ExecInput, ExecOutput, GetRequest, InfoRequest, InfoResponse,
    ListRequest, ListResponse, RemoveRequest, RemoveResponse, Sandbox, StartRequest, State,
    StopRequest, exec_input, sandboxes_server::Sandboxes, system_server::System,
};
use tonic::transport::server::UdsConnectInfo;
use tonic::{Request, Response, Status, Streaming};
use tracing::info;

use crate::daemon::{CreateSpec, Daemon, Error, View};

impl From<Error> for Status {
    fn from(e: Error) -> Self {
        use crate::store::StoreError;
        use sbx_driver::DriverError;
        let msg = e.to_string();
        match e {
            Error::Invalid(_) => Status::invalid_argument(msg),
            Error::Store(StoreError::NotFound(_)) | Error::Driver(DriverError::NotFound(_)) => {
                Status::not_found(msg)
            }
            Error::Store(StoreError::Ambiguous { .. }) => Status::invalid_argument(msg),
            Error::Precondition(_) | Error::Driver(DriverError::InvalidState { .. }) => {
                Status::failed_precondition(msg)
            }
            Error::Driver(DriverError::AlreadyExists(_)) => Status::already_exists(msg),
            Error::Driver(DriverError::Unsupported(_)) => Status::unimplemented(msg),
            Error::Unavailable(_) => Status::unavailable(msg),
            Error::Store(_) | Error::Driver(_) | Error::Io { .. } => Status::internal(msg),
        }
    }
}

fn to_proto(v: View) -> Sandbox {
    let (state, error) = match v.status {
        VmStatus::Stopped => (State::Stopped, String::new()),
        VmStatus::Starting => (State::Starting, String::new()),
        VmStatus::Running => (State::Running, String::new()),
        VmStatus::Stopping => (State::Stopping, String::new()),
        VmStatus::Error(e) => (State::Error, e),
    };
    let r = v.record;
    Sandbox {
        id: r.id,
        name: r.name,
        workspace: r.workspace.to_string_lossy().into_owned(),
        template: r.template,
        state: state.into(),
        cpus: r.cpus,
        memory_mib: r.memory_mib,
        driver: String::new(),
        created_at_unix: r.created_at_unix,
        error,
        mounts: r
            .mounts
            .into_iter()
            .map(|m| sbx_proto::v1::Mount {
                host_path: m.host_path.to_string_lossy().into_owned(),
                target: m.target,
                read_only: m.read_only,
            })
            .collect(),
        git_clone: r.git_clone,
    }
}

/// Only the user who runs sbxd may use its socket. The socket already sits
/// in a 0700 directory; this is the second check, on the peer's credentials.
pub fn check_peer(req: Request<()>) -> Result<Request<()>, Status> {
    let uid = req
        .extensions()
        .get::<UdsConnectInfo>()
        .and_then(|i| i.peer_cred)
        .map(|c| c.uid());
    if uid == Some(nix::unistd::geteuid().as_raw()) {
        Ok(req)
    } else {
        Err(Status::permission_denied(
            "sbxd serves only the user it runs as",
        ))
    }
}

#[derive(Debug, Clone)]
pub struct Api {
    d: Arc<Daemon>,
}

impl Api {
    pub fn new(d: Arc<Daemon>) -> Self {
        Self { d }
    }

    fn sandbox(&self, v: View) -> Sandbox {
        let mut s = to_proto(v);
        s.driver = self.d.driver.name().to_owned();
        s
    }
}

type ExecStream = Pin<Box<dyn Stream<Item = Result<ExecOutput, Status>> + Send>>;

#[tonic::async_trait]
impl Sandboxes for Api {
    async fn create(&self, req: Request<CreateRequest>) -> Result<Response<Sandbox>, Status> {
        let r = req.into_inner();
        let v = self
            .d
            .create(CreateSpec {
                name: r.name,
                workspace: r.workspace,
                template: r.template,
                cpus: r.cpus,
                memory_mib: r.memory_mib,
                mounts: r.mounts,
                git_clone: r.git_clone,
            })
            .await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn get(&self, req: Request<GetRequest>) -> Result<Response<Sandbox>, Status> {
        let v = self.d.get(&req.into_inner().sandbox).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn list(&self, _req: Request<ListRequest>) -> Result<Response<ListResponse>, Status> {
        let sandboxes = self
            .d
            .list()
            .await
            .into_iter()
            .map(|v| self.sandbox(v))
            .collect();
        Ok(Response::new(ListResponse { sandboxes }))
    }

    async fn start(&self, req: Request<StartRequest>) -> Result<Response<Sandbox>, Status> {
        let v = self.d.start(&req.into_inner().sandbox).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn stop(&self, req: Request<StopRequest>) -> Result<Response<Sandbox>, Status> {
        let r = req.into_inner();
        let v = self.d.stop(&r.sandbox, r.force).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn remove(
        &self,
        req: Request<RemoveRequest>,
    ) -> Result<Response<RemoveResponse>, Status> {
        let r = req.into_inner();
        self.d.remove(&r.sandbox, r.force).await?;
        Ok(Response::new(RemoveResponse {}))
    }

    type ExecStream = ExecStream;

    /// Proxies an exec stream to the sandbox's guest. sbxd never runs the
    /// command itself.
    async fn exec(
        &self,
        req: Request<Streaming<ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        let mut inbound = req.into_inner();
        let first = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty exec stream"))?;
        let Some(exec_input::Input::Start(mut start)) = first.input else {
            return Err(Status::invalid_argument("first exec message must be start"));
        };
        let rec = self.d.running(&start.sandbox).await?;
        // Agent commands run as the agent user in the primary workspace
        // unless the caller asks otherwise.
        match start.user.as_str() {
            "" => start.user = AGENT_USER.to_owned(),
            u if u == AGENT_USER || u == "root" => {}
            other => {
                return Err(Status::invalid_argument(format!(
                    "user {other:?} does not exist in sandboxes; use {AGENT_USER:?} or \"root\""
                )));
            }
        }
        if start.cwd.is_empty() {
            start.cwd = rec.workspace.to_string_lossy().into_owned();
        }
        // argv can carry secrets, so only the program name is logged.
        info!(
            event = "sandbox.exec",
            sandbox = %rec.id,
            program = start.argv.first().map(String::as_str).unwrap_or("<shell>"),
            user = %start.user,
            tty = start.tty
        );
        start.sandbox.clear();
        let mut guest = self.d.guest(&rec.id).await?;
        let head = ExecInput {
            input: Some(exec_input::Input::Start(start)),
        };
        let rest = inbound
            .take_while(|r| future::ready(r.is_ok()))
            .filter_map(|r| future::ready(r.ok()));
        let outbound = stream::once(future::ready(head)).chain(rest);
        let resp = guest.exec(outbound).await?;
        Ok(Response::new(Box::pin(resp.into_inner())))
    }
}

#[tonic::async_trait]
impl System for Api {
    async fn info(&self, _req: Request<InfoRequest>) -> Result<Response<InfoResponse>, Status> {
        let mut checks: Vec<Check> = self
            .d
            .driver
            .host_checks()
            .await
            .into_iter()
            .map(|c| Check {
                name: c.name,
                ok: c.ok,
                detail: c.detail,
            })
            .collect();
        for (name, path) in [
            ("guest kernel", self.d.paths.kernel()),
            ("guest builder disk", self.d.paths.builder_disk()),
            ("guest init", self.d.paths.guest_init()),
        ] {
            let ok = path.is_file();
            checks.push(Check {
                name: name.into(),
                ok,
                detail: if ok {
                    path.display().to_string()
                } else {
                    format!("missing {}; run `make guest-install`", path.display())
                },
            });
        }
        Ok(Response::new(InfoResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            driver: self.d.driver.name().into(),
            checks,
        }))
    }
}
