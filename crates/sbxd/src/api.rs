//! gRPC surface of sbxd: translates the `sbx.v1` API onto [`Daemon`].

use sbx_proto::workspace::AGENT_USER;
use std::pin::Pin;
use std::sync::Arc;

use futures::{Stream, StreamExt, future, stream};
use sbx_driver::VmStatus;
use sbx_proto::v1::SetIdleStopRequest;
use sbx_proto::v1::{
    Check, CreateProgress, CreateRequest, ExecInput, ExecOutput, GetRequest, InfoRequest,
    InfoResponse, ListRequest, ListResponse, PortsRequest, PortsResponse, ProcessEvent,
    PublishedPort, RemoveRequest, RemoveResponse, Sandbox, SandboxActivityRequest, SandboxStats,
    SandboxStatsRequest, SandboxStatsResponse, StartRequest, State, StopRequest, UpgradeRequest,
    exec_input, sandboxes_server::Sandboxes, system_server::System,
};
use tonic::transport::server::UdsConnectInfo;
use tonic::{Request, Response, Status, Streaming};
use tracing::info;

use sbx_proto::v1::{
    AddRulesRequest, AddRulesResponse, CheckPolicyRequest, CheckPolicyResponse,
    CreatePolicyRequest, DeletePolicyRequest, DeletePolicyResponse, GetPolicyRequest,
    InitPolicyRequest, ListPoliciesRequest, ListPoliciesResponse, LogEntry, LogRequest,
    LogResponse, NamedPolicy, Policy as PolicyMsg, PolicyRule, RemoveRulesRequest,
    RemoveRulesResponse, ResetPolicyRequest, UsePolicyRequest, UsePolicyResponse,
    policies_server::Policies, remove_rules_request, use_policy_request,
};
use sbx_proto::v1::{
    Checkpoint as CheckpointMsg, CheckpointRequest, CreateCheckpointRequest,
    ListCheckpointsResponse,
};
use sbx_proto::v1::{
    ListSecretsRequest, ListSecretsResponse, RemoveSecretRequest, RemoveSecretResponse,
    ServiceInfo, SetCustomSecretRequest, SetCustomSecretResponse, SetSecretRequest,
    SetSecretResponse, StoredSecret, secrets_server::Secrets,
};
use tokio::sync::{broadcast, watch};

use crate::checkpoints;
use crate::connlog::Entry;
use crate::daemon::{CreateSpec, Daemon, Error, PortState, PortView, View};

impl From<Error> for Status {
    fn from(e: Error) -> Self {
        use crate::store::StoreError;
        use sbx_driver::DriverError;
        let msg = e.to_string();
        match e {
            Error::Invalid(_) => Status::invalid_argument(msg),
            Error::NotFound(_)
            | Error::Store(StoreError::NotFound(_))
            | Error::Driver(DriverError::NotFound(_)) => Status::not_found(msg),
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

fn port_proto(v: PortView) -> PublishedPort {
    let (state, bound_port, error) = match v.state {
        PortState::Active(addr) => ("active", u32::from(addr.port()), String::new()),
        PortState::Inactive => ("inactive", 0, String::new()),
        PortState::Failed(e) => ("failed", 0, e),
    };
    PublishedPort {
        host_ip: v.port.host_ip.to_string(),
        host_port: v.port.host_port.into(),
        sandbox_port: v.port.sandbox_port.into(),
        protocol: "tcp4".into(),
        state: state.into(),
        bound_port,
        error,
    }
}

fn ports_response(ports: Vec<PortView>) -> Response<PortsResponse> {
    Response::new(PortsResponse {
        ports: ports.into_iter().map(port_proto).collect(),
    })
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
        image: r.image,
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
        ports: v.ports.into_iter().map(port_proto).collect(),
        policy: String::new(),
        monitor: String::new(),
        // Filled in by `Api::sandbox`, which knows the daemon's default.
        idle_stop: String::new(),
        idle_stop_secs: 0,
        idle_stop_at_unix: 0,
        reused: v.reused,
    }
}

/// Who may call sbxd: the user it runs as and, when hosted, one control
/// plane (sbx-api) that serves that user through the browser. The socket
/// sits in a directory only they can reach; this is the second check, on
/// the peer's kernel-reported credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub owner: u32,
    pub control: Option<u32>,
}

impl Access {
    /// Only the user sbxd runs as.
    pub fn owner_only() -> Self {
        Self {
            owner: nix::unistd::geteuid().as_raw(),
            control: None,
        }
    }

    /// Whether a peer with `uid` may call.
    pub fn admits(&self, uid: Option<u32>) -> bool {
        uid.is_some_and(|u| u == self.owner || Some(u) == self.control)
    }

    /// The tonic interceptor.
    pub fn check(&self, req: Request<()>) -> Result<Request<()>, Status> {
        let uid = req
            .extensions()
            .get::<UdsConnectInfo>()
            .and_then(|i| i.peer_cred)
            .map(|c| c.uid());
        if self.admits(uid) {
            Ok(req)
        } else {
            Err(Status::permission_denied(
                "sbxd serves only the user it runs as",
            ))
        }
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
        let idle = self.d.idle_view(&v);
        let mut s = to_proto(v);
        s.driver = self.d.driver.name().to_owned();
        s.policy = self.d.policy.policy_of(Some(&s.id)).unwrap_or_default();
        if s.state == i32::from(State::Running) {
            s.monitor = self
                .d
                .activity
                .monitor(&s.id)
                .map(|m| m.as_str().to_owned())
                .unwrap_or_default();
        }
        idle.apply(&mut s);
        s
    }
}

impl From<CreateRequest> for CreateSpec {
    fn from(r: CreateRequest) -> Self {
        Self {
            name: r.name,
            workspace: r.workspace,
            template: r.template,
            cpus: r.cpus,
            memory_mib: r.memory_mib,
            mounts: r.mounts,
            git_clone: r.git_clone,
            publish: r.publish,
            policy: r.policy,
            idle_stop: r.idle_stop,
        }
    }
}

type ExecStream = Pin<Box<dyn Stream<Item = Result<ExecOutput, Status>> + Send>>;
type ActivityStream = Pin<Box<dyn Stream<Item = Result<ProcessEvent, Status>> + Send>>;

#[tonic::async_trait]
impl Sandboxes for Api {
    async fn create(&self, req: Request<CreateRequest>) -> Result<Response<Sandbox>, Status> {
        let v = self.d.create(req.into_inner().into()).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    type CreateWithProgressStream =
        Pin<Box<dyn Stream<Item = Result<CreateProgress, Status>> + Send>>;

    async fn create_with_progress(
        &self,
        req: Request<CreateRequest>,
    ) -> Result<Response<Self::CreateWithProgressStream>, Status> {
        // A slow reader must neither stall a pull under the build lock nor
        // accumulate one message per network chunk. Keep only the latest pair.
        let (tx, rx) = watch::channel((0, 0));
        let latest = rx.clone();
        let progress: sbx_image::Progress = Arc::new(move |downloaded, total| {
            tx.send_replace((downloaded, total));
        });
        let api = self.clone();
        let spec = req.into_inner().into();
        let create = tokio::spawn(async move {
            let view = api.d.create_with_progress(spec, Some(progress)).await?;
            Ok::<_, Status>(api.sandbox(view))
        });

        // Dropping the pull callback closes the watch. Drain its last unseen
        // sample before delivering the separate, non-coalescible result.
        let updates = stream::unfold(rx, |mut rx| async move {
            rx.changed().await.ok()?;
            let (downloaded_bytes, total_bytes) = *rx.borrow_and_update();
            let update = CreateProgress {
                downloaded_bytes,
                total_bytes,
                sandbox: None,
            };
            Some((Ok(update), rx))
        });
        let result = stream::once(async move {
            let sandbox = create
                .await
                .map_err(|_| Status::internal("sandbox creation task failed"))??;
            let (downloaded_bytes, total_bytes) = *latest.borrow();
            Ok(CreateProgress {
                downloaded_bytes,
                total_bytes,
                sandbox: Some(sandbox),
            })
        });
        Ok(Response::new(Box::pin(updates.chain(result))))
    }

    async fn publish_ports(
        &self,
        req: Request<PortsRequest>,
    ) -> Result<Response<PortsResponse>, Status> {
        let r = req.into_inner();
        Ok(ports_response(self.d.publish(&r.sandbox, &r.specs).await?))
    }

    async fn unpublish_ports(
        &self,
        req: Request<PortsRequest>,
    ) -> Result<Response<PortsResponse>, Status> {
        let r = req.into_inner();
        Ok(ports_response(
            self.d.unpublish(&r.sandbox, &r.specs).await?,
        ))
    }

    async fn list_ports(
        &self,
        req: Request<GetRequest>,
    ) -> Result<Response<PortsResponse>, Status> {
        Ok(ports_response(self.d.ports(&req.into_inner().sandbox)?))
    }

    type ActivityStream = ActivityStream;

    async fn activity(
        &self,
        req: Request<SandboxActivityRequest>,
    ) -> Result<Response<Self::ActivityStream>, Status> {
        let req = req.into_inner();
        let scope = self.scope(&req.sandbox)?;
        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let events = self.d.activity.events(scope, limit, req.follow).map(Ok);
        Ok(Response::new(Box::pin(events)))
    }

    async fn upgrade(&self, req: Request<UpgradeRequest>) -> Result<Response<Sandbox>, Status> {
        let v = self.d.upgrade(&req.into_inner().sandbox).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn stats(
        &self,
        _req: Request<SandboxStatsRequest>,
    ) -> Result<Response<SandboxStatsResponse>, Status> {
        let sandboxes = self
            .d
            .stats()
            .await
            .into_iter()
            .map(|(sandbox_id, stats)| SandboxStats {
                sandbox_id,
                stats: Some(stats),
            })
            .collect();
        Ok(Response::new(SandboxStatsResponse { sandboxes }))
    }

    async fn get(&self, req: Request<GetRequest>) -> Result<Response<Sandbox>, Status> {
        let v = self.d.get(&req.into_inner().sandbox).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn list(&self, req: Request<ListRequest>) -> Result<Response<ListResponse>, Status> {
        let matches = req.get_ref().predicate()?;
        let sandboxes = self
            .d
            .list()
            .await
            .into_iter()
            .map(|v| self.sandbox(v))
            .filter(matches)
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
        // The sandbox is in use until the stream ends.
        let session = self.d.idle.activity.session(&rec.id);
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
        // What the command monitor calls this session; never the client's.
        start.session = if start.argv.is_empty() {
            "shell"
        } else {
            "exec"
        }
        .to_owned();
        // `sbx run` on an agent template starts the agent; argv are its
        // arguments. The guest never sees the flag.
        if std::mem::take(&mut start.agent)
            && let Some(agent) = crate::agents::find(&rec.template)
        {
            start.argv = crate::agents::argv(agent, &start.argv);
            start.session = "agent".to_owned();
            info!(event = "sandbox.agent", sandbox = %rec.id, agent = agent.name);
        }
        // The sandbox CA and secret placeholders, unless the caller set
        // the variable itself.
        for (k, v) in self.d.sandbox_env(&rec.id).await {
            start.env.entry(k).or_insert(v);
        }
        crate::agents::default_npm_prefix(&rec.template, &mut start);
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
        Ok(Response::new(session.hold(resp.into_inner())))
    }

    async fn set_idle_stop(
        &self,
        req: Request<SetIdleStopRequest>,
    ) -> Result<Response<Sandbox>, Status> {
        let r = req.into_inner();
        let v = self.d.set_idle_stop(&r.sandbox, &r.idle_stop).await?;
        Ok(Response::new(self.sandbox(v)))
    }

    async fn create_checkpoint(
        &self,
        req: Request<CreateCheckpointRequest>,
    ) -> Result<Response<CheckpointMsg>, Status> {
        let r = req.into_inner();
        let (rec, cp) = self.d.checkpoint(&r.sandbox, &r.label).await?;
        Ok(Response::new(checkpoints::to_proto(&rec, cp)))
    }

    async fn list_checkpoints(
        &self,
        req: Request<GetRequest>,
    ) -> Result<Response<ListCheckpointsResponse>, Status> {
        let (rec, all) = self.d.checkpoints(&req.into_inner().sandbox).await?;
        let checkpoints = all
            .into_iter()
            .map(|cp| checkpoints::to_proto(&rec, cp))
            .collect();
        Ok(Response::new(ListCheckpointsResponse { checkpoints }))
    }

    async fn restore_checkpoint(
        &self,
        req: Request<CheckpointRequest>,
    ) -> Result<Response<CheckpointMsg>, Status> {
        let r = req.into_inner();
        let (rec, cp) = self.d.restore_checkpoint(&r.sandbox, &r.checkpoint).await?;
        Ok(Response::new(checkpoints::to_proto(&rec, cp)))
    }

    async fn remove_checkpoint(
        &self,
        req: Request<CheckpointRequest>,
    ) -> Result<Response<CheckpointMsg>, Status> {
        let r = req.into_inner();
        let (rec, cp) = self.d.remove_checkpoint(&r.sandbox, &r.checkpoint).await?;
        Ok(Response::new(checkpoints::to_proto(&rec, cp)))
    }

    type LogsStream = crate::logs::EntryStream;

    async fn logs(
        &self,
        req: Request<sbx_proto::v1::SandboxLogsRequest>,
    ) -> Result<Response<Self::LogsStream>, Status> {
        let r = req.into_inner();
        let rec = self.d.record(&r.sandbox)?;
        let q = crate::logs::Query::from(&r);
        Ok(Response::new(self.d.logs.stream(&self.d.paths, &rec.id, q)))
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

impl Api {
    fn rule(&self, r: &sbx_policy::Rule) -> PolicyRule {
        let id = r.sandbox.clone().unwrap_or_default();
        PolicyRule {
            id: r.id.clone(),
            decision: match r.decision {
                sbx_policy::Decision::Allow => sbx_proto::v1::Decision::Allow,
                sbx_policy::Decision::Deny => sbx_proto::v1::Decision::Deny,
            }
            .into(),
            resource: r.resource.to_string(),
            sandbox_name: self.d.name_of(&id).unwrap_or_default(),
            sandbox_id: id,
            origin: r.origin.to_string(),
            policy: r.policy.clone().unwrap_or_default(),
        }
    }

    /// `name`'s view of `p`, with `rules`.
    fn policy_msg<'a>(
        &self,
        p: &sbx_policy::Policy,
        name: Option<&str>,
        rules: impl Iterator<Item = &'a sbx_policy::Rule>,
    ) -> PolicyMsg {
        let name = name.unwrap_or_default();
        PolicyMsg {
            name: name.to_owned(),
            rules: rules.map(|r| self.rule(r)).collect(),
            builtin: sbx_policy::is_builtin(name),
            from: p
                .custom
                .get(name)
                .map(|c| c.from.clone())
                .unwrap_or_default(),
            default: p.default.clone().unwrap_or_default(),
        }
    }

    /// The default policy and every rule: its rules, then every sandbox's
    /// own.
    fn whole_policy(&self, p: &sbx_policy::Policy) -> PolicyMsg {
        let name = p.default.as_deref();
        let own = p.rules.iter().filter(|r| r.policy.is_none());
        self.policy_msg(p, name, p.rules_of(name.unwrap_or_default()).chain(own))
    }

    /// Where a rule request adds or removes: a sandbox's own, a named
    /// policy, or the default.
    fn rule_scope(&self, sandbox: &str, policy: &str) -> Result<sbx_policy::Scope, Status> {
        match (sandbox.is_empty(), policy.is_empty()) {
            (false, false) => Err(Status::invalid_argument(
                "name a sandbox or a policy, not both",
            )),
            (false, true) => Ok(sbx_policy::Scope::Sandbox(self.d.record(sandbox)?.id)),
            (true, false) => Ok(sbx_policy::Scope::Policy(policy.to_owned())),
            (true, true) => Ok(sbx_policy::Scope::Default),
        }
    }

    fn log_entry(&self, e: Entry) -> LogEntry {
        LogEntry {
            sandbox_name: self.d.name_of(&e.sandbox).unwrap_or_default(),
            sandbox_id: e.sandbox,
            allowed: e.allowed,
            host: e.host,
            port: e.port.map_or(0, u32::from),
            sni: e.sni.unwrap_or_default(),
            rule_id: e.rule_id.unwrap_or_default(),
            rule: e.rule.unwrap_or_default(),
            reason: e.reason,
            count: e.count,
            first_seen_ms: unix_ms(e.first_seen),
            last_seen_ms: unix_ms(e.last_seen),
            bytes_up: e.bytes_up,
            bytes_down: e.bytes_down,
            duration_ms: u64::try_from(e.duration.as_millis()).unwrap_or(u64::MAX),
            secrets: e.secrets.into_iter().collect(),
        }
    }

    /// The sandbox id a request's `sandbox` names; empty means every sandbox.
    fn scope(&self, query: &str) -> Result<Option<String>, Status> {
        if query.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.d.record(query)?.id))
    }
}

fn unix_ms(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

type LogStream = Pin<Box<dyn Stream<Item = Result<LogEntry, Status>> + Send>>;

fn parse_resource(s: &str) -> Result<sbx_policy::Resource, Status> {
    s.parse()
        .map_err(|e: sbx_policy::PolicyError| Status::invalid_argument(e.to_string()))
}

#[tonic::async_trait]
impl Policies for Api {
    type FollowLogStream = LogStream;

    async fn log(&self, req: Request<LogRequest>) -> Result<Response<LogResponse>, Status> {
        let req = req.into_inner();
        let scope = self.scope(&req.sandbox)?;
        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let entries = self
            .d
            .connlog
            .query(scope.as_deref(), limit)
            .into_iter()
            .map(|e| self.log_entry(e))
            .collect();
        Ok(Response::new(LogResponse { entries }))
    }

    async fn follow_log(
        &self,
        req: Request<LogRequest>,
    ) -> Result<Response<Self::FollowLogStream>, Status> {
        let scope = self.scope(&req.into_inner().sandbox)?;
        let rx = self.d.connlog.subscribe();
        let api = self.clone();
        let events = stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => return Some((ev, rx)),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        info!(event = "policy.log.lagged", skipped = n);
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        });
        let entries = events
            .filter(move |ev| future::ready(scope.as_deref().is_none_or(|s| ev.sandbox == s)))
            .map(move |ev| Ok(api.log_entry(Entry::of(&ev))));
        Ok(Response::new(Box::pin(entries)))
    }

    async fn get(&self, req: Request<GetPolicyRequest>) -> Result<Response<PolicyMsg>, Status> {
        let req = req.into_inner();
        let scope = self.scope(&req.sandbox)?;
        let p = self.d.policy.get();
        let msg = match (scope.as_deref(), req.policy.as_str()) {
            (Some(_), name) if !name.is_empty() => {
                return Err(Status::invalid_argument(
                    "name a sandbox or a policy, not both",
                ));
            }
            (Some(id), _) => self.policy_msg(&p, p.policy_of(Some(id)), p.rules_for(Some(id))),
            (None, "") => self.whole_policy(&p),
            (None, name) if p.exists(name) => self.policy_msg(&p, Some(name), p.rules_of(name)),
            (None, name) => {
                return Err(Status::not_found(format!("no policy called {name}")));
            }
        };
        Ok(Response::new(msg))
    }

    async fn list_policies(
        &self,
        _: Request<ListPoliciesRequest>,
    ) -> Result<Response<ListPoliciesResponse>, Status> {
        let p = self.d.policy.get();
        let policies = p
            .names()
            .into_iter()
            .map(|name| {
                let mut sandboxes: Vec<String> = p
                    .users(&name)
                    .map(|id| self.d.name_of(id).unwrap_or_else(|| id.to_owned()))
                    .collect();
                sandboxes.sort();
                NamedPolicy {
                    builtin: sbx_policy::is_builtin(&name),
                    from: p
                        .custom
                        .get(&name)
                        .map(|c| c.from.clone())
                        .unwrap_or_default(),
                    rule_count: u32::try_from(p.rules_of(&name).count()).unwrap_or(u32::MAX),
                    default: p.default.as_deref() == Some(name.as_str()),
                    sandboxes,
                    name,
                }
            })
            .collect();
        Ok(Response::new(ListPoliciesResponse { policies }))
    }

    async fn create_policy(
        &self,
        req: Request<CreatePolicyRequest>,
    ) -> Result<Response<NamedPolicy>, Status> {
        let req = req.into_inner();
        self.d.policy.create(&req.name, &req.from)?;
        let p = self.d.policy.get();
        Ok(Response::new(NamedPolicy {
            rule_count: u32::try_from(p.rules_of(&req.name).count()).unwrap_or(u32::MAX),
            name: req.name,
            builtin: false,
            from: req.from,
            sandboxes: Vec::new(),
            default: false,
        }))
    }

    async fn delete_policy(
        &self,
        req: Request<DeletePolicyRequest>,
    ) -> Result<Response<DeletePolicyResponse>, Status> {
        let name = req.into_inner().name;
        let d = self.d.clone();
        self.d
            .policy
            .delete(&name, |id| d.name_of(id).unwrap_or_else(|| id.to_owned()))?;
        Ok(Response::new(DeletePolicyResponse {}))
    }

    async fn use_policy(
        &self,
        req: Request<UsePolicyRequest>,
    ) -> Result<Response<UsePolicyResponse>, Status> {
        let req = req.into_inner();
        let previous = match req.target {
            Some(use_policy_request::Target::Sandbox(s)) => {
                let id = self.d.record(&s)?.id;
                let before = self.d.policy.policy_of(Some(&id));
                self.d.policy.assign(&id, &req.name)?;
                before
            }
            Some(use_policy_request::Target::Default(true)) => {
                let before = self.d.policy.policy_of(None);
                self.d.policy.set_default(&req.name)?;
                before
            }
            _ => {
                return Err(Status::invalid_argument(
                    "say which sandbox uses it, or make it the default",
                ));
            }
        };
        Ok(Response::new(UsePolicyResponse {
            previous: previous.unwrap_or_default(),
        }))
    }

    async fn init(&self, req: Request<InitPolicyRequest>) -> Result<Response<PolicyMsg>, Status> {
        let preset: sbx_policy::Preset = req
            .into_inner()
            .preset
            .parse()
            .map_err(|e: sbx_policy::PolicyError| Status::invalid_argument(e.to_string()))?;
        let p = self.d.policy.init(preset)?;
        Ok(Response::new(self.whole_policy(&p)))
    }

    async fn reset(&self, _: Request<ResetPolicyRequest>) -> Result<Response<PolicyMsg>, Status> {
        let p = self.d.policy.reset()?;
        Ok(Response::new(self.whole_policy(&p)))
    }

    async fn add_rules(
        &self,
        req: Request<AddRulesRequest>,
    ) -> Result<Response<AddRulesResponse>, Status> {
        let req = req.into_inner();
        let decision = match sbx_proto::v1::Decision::try_from(req.decision) {
            Ok(sbx_proto::v1::Decision::Allow) => sbx_policy::Decision::Allow,
            Ok(sbx_proto::v1::Decision::Deny) => sbx_policy::Decision::Deny,
            _ => return Err(Status::invalid_argument("decision must be allow or deny")),
        };
        let resources = req
            .resources
            .iter()
            .flat_map(|r| r.split(','))
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(parse_resource)
            .collect::<Result<Vec<_>, _>>()?;
        let scope = self.rule_scope(&req.sandbox, &req.policy)?;
        let rules = self.d.policy.add(decision, &resources, &scope)?;
        Ok(Response::new(AddRulesResponse {
            rules: rules.iter().map(|r| self.rule(r)).collect(),
        }))
    }

    async fn remove_rules(
        &self,
        req: Request<RemoveRulesRequest>,
    ) -> Result<Response<RemoveRulesResponse>, Status> {
        let req = req.into_inner();
        let removed = match req.by {
            Some(remove_rules_request::By::Id(id)) => self.d.policy.remove_id(&id)?,
            Some(remove_rules_request::By::Resource(r)) => {
                let scope = self.rule_scope(&req.sandbox, &req.policy)?;
                self.d
                    .policy
                    .remove_resource(&parse_resource(&r)?, &scope)?
            }
            None => return Err(Status::invalid_argument("give a rule id or a resource")),
        };
        Ok(Response::new(RemoveRulesResponse {
            removed: removed.iter().map(|r| self.rule(r)).collect(),
        }))
    }

    async fn check(
        &self,
        req: Request<CheckPolicyRequest>,
    ) -> Result<Response<CheckPolicyResponse>, Status> {
        let req = req.into_inner();
        let (dest, port) = sbx_policy::parse_check_target(&req.target)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let scope = self.scope(&req.sandbox)?;
        let v = self.d.policy.check(&dest, port, scope.as_deref());
        Ok(Response::new(CheckPolicyResponse {
            allowed: v.allowed,
            rule: v.rule.as_ref().map(|r| self.rule(r)),
            reason: v.reason,
            destination: dest.to_string(),
            port: port.into(),
        }))
    }
}

#[tonic::async_trait]
impl Secrets for Api {
    async fn set(
        &self,
        req: Request<SetSecretRequest>,
    ) -> Result<Response<SetSecretResponse>, Status> {
        let r = req.into_inner();
        let replaced = self
            .d
            .set_secret(&r.service, &r.sandbox, r.value, r.force)
            .await?;
        Ok(Response::new(SetSecretResponse { replaced }))
    }

    async fn set_custom(
        &self,
        req: Request<SetCustomSecretRequest>,
    ) -> Result<Response<SetCustomSecretResponse>, Status> {
        let r = req.into_inner();
        let (record, replaced) = self
            .d
            .set_custom_secret(&r.hosts, &r.env, &r.headers, &r.sandbox, r.value, r.force)
            .await?;
        Ok(Response::new(SetCustomSecretResponse {
            blocked: self.d.blocked_hosts(&record),
            replaced,
            name: record.name(),
            hosts: record.hosts.iter().map(ToString::to_string).collect(),
            headers: strings(&record.effective_headers()),
            placeholder: record.placeholder,
        }))
    }

    async fn list(
        &self,
        req: Request<ListSecretsRequest>,
    ) -> Result<Response<ListSecretsResponse>, Status> {
        let r = req.into_inner();
        let host = r.host.trim_end_matches('.').to_ascii_lowercase();
        let mut secrets: Vec<StoredSecret> = self
            .d
            .list_secrets(&r.sandbox)
            .await?
            .into_iter()
            .filter_map(|(rec, service)| {
                let svc = crate::secrets::service(&service);
                if !host.is_empty() && !svc.is_some_and(|s| s.hosts.contains(&host.as_str())) {
                    return None;
                }
                Some(StoredSecret {
                    sandbox_id: rec.as_ref().map(|r| r.id.clone()).unwrap_or_default(),
                    sandbox_name: rec.map(|r| r.name).unwrap_or_default(),
                    hosts: svc.map(|s| strings(s.hosts)).unwrap_or_default(),
                    env: svc.map(|s| strings(s.env)).unwrap_or_default(),
                    headers: svc.map(|s| strings(s.headers)).unwrap_or_default(),
                    service,
                    ..Default::default()
                })
            })
            .collect();
        for (rec, c) in self.d.list_custom_secrets(&r.sandbox)? {
            if !host.is_empty() && !c.sends_to(&host) {
                continue;
            }
            secrets.push(StoredSecret {
                sandbox_id: rec.as_ref().map(|r| r.id.clone()).unwrap_or_default(),
                sandbox_name: rec.map(|r| r.name).unwrap_or_default(),
                service: c.name(),
                hosts: c.hosts.iter().map(ToString::to_string).collect(),
                headers: strings(&c.effective_headers()),
                custom: true,
                default_headers: c.headers.is_empty(),
                env: vec![c.env],
                placeholder: c.placeholder,
            });
        }
        if !r.env_name.is_empty() {
            secrets.retain(|s| s.env.contains(&r.env_name));
        }
        // Global first, then by sandbox; built-ins before custom secrets.
        secrets.sort_by(|a, b| {
            (
                !a.sandbox_id.is_empty(),
                &a.sandbox_name,
                a.custom,
                &a.service,
            )
                .cmp(&(
                    !b.sandbox_id.is_empty(),
                    &b.sandbox_name,
                    b.custom,
                    &b.service,
                ))
        });
        let services = crate::secrets::SERVICES
            .iter()
            .map(|s| ServiceInfo {
                name: s.name.to_owned(),
                hosts: strings(s.hosts),
                env: strings(s.env),
            })
            .collect();
        Ok(Response::new(ListSecretsResponse { secrets, services }))
    }

    async fn remove(
        &self,
        req: Request<RemoveSecretRequest>,
    ) -> Result<Response<RemoveSecretResponse>, Status> {
        let r = req.into_inner();
        self.d.remove_secret(&r.service, &r.sandbox).await?;
        Ok(Response::new(RemoveSecretResponse {}))
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[cfg(test)]
mod access_tests {
    use super::Access;

    #[test]
    fn the_owner_only_by_default() {
        let a = Access {
            owner: 501,
            control: None,
        };
        assert!(a.admits(Some(501)));
        assert!(!a.admits(Some(502)));
        assert!(!a.admits(Some(0)));
        assert!(!a.admits(None));
    }

    #[test]
    fn a_control_uid_is_admitted_too_and_nobody_else() {
        let a = Access {
            owner: 1201,
            control: Some(990),
        };
        assert!(a.admits(Some(1201)));
        assert!(a.admits(Some(990)));
        assert!(!a.admits(Some(1202)));
        assert!(!a.admits(None));
    }
}
