//! The tenant router: every request goes to the signed-in person's own
//! sbxd (`<runtime>/<n>/sbxd.sock`, served by Linux user `sbxt-<n>`), after
//! the checks a shared host needs: no host paths or ports, quotas, a rate
//! limit on changes, and a cap on terminals.

use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use futures::StreamExt as _;
use sbx_proto::local::Client;
use sbx_proto::v1::{
    CreateRequest, ExecInput, ExecStart, GetRequest, ListRequest, Sandbox, StartRequest,
    exec_input::Input, exec_output::Output,
};
use sbx_web::{ApiError, Backend, Call, Hold, Mode, Params, Principal};
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tracing::{info, warn};

use crate::audit::Audit;
use crate::quota;
use crate::store::{self, Store, TenantState, tenant_n};

/// Terminals one tenant may have open at once.
pub const TERMINALS_PER_TENANT: usize = 8;
/// Live streams (stats, activity, network, logs) one tenant may have open.
pub const STREAMS_PER_TENANT: usize = 16;
/// Changes one person may make: a burst of this many…
const BURST: f64 = 30.0;
/// …refilled at this many a second.
const REFILL_PER_SEC: f64 = 1.0;
/// The longest repository URL accepted.
const MAX_URL: usize = 2048;

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Debug)]
pub struct Tenants {
    store: Arc<Store>,
    runtime: PathBuf,
    clients: tokio::sync::Mutex<HashMap<i64, Client>>,
    buckets: std::sync::Mutex<HashMap<String, Bucket>>,
    terminals: std::sync::Mutex<HashMap<i64, Arc<Semaphore>>>,
    streams: std::sync::Mutex<HashMap<i64, Arc<Semaphore>>>,
    /// One per tenant: held from a quota check until sbxd has answered the
    /// call it allowed, and by a suspension while it stops what runs.
    changes: std::sync::Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>,
    audit: Option<Arc<Audit>>,
    /// Itself, for work that outlives a request (repository clones).
    me: std::sync::Weak<Tenants>,
}

impl Tenants {
    pub fn new(store: Arc<Store>, runtime: PathBuf, audit: Option<Arc<Audit>>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            store,
            runtime,
            clients: tokio::sync::Mutex::new(HashMap::new()),
            buckets: std::sync::Mutex::new(HashMap::new()),
            terminals: std::sync::Mutex::new(HashMap::new()),
            streams: std::sync::Mutex::new(HashMap::new()),
            changes: std::sync::Mutex::new(HashMap::new()),
            audit,
            me: me.clone(),
        })
    }

    /// Tenant `n`'s sbxd socket.
    pub fn socket(runtime: &Path, n: i64) -> PathBuf {
        runtime.join(n.to_string()).join("sbxd.sock")
    }

    /// A client for tenant `n`'s sbxd (also used by the meter and admin):
    /// only one that runs as the tenant's own user.
    pub async fn client_for(&self, n: i64) -> Result<Client, ApiError> {
        let mut clients = self.clients.lock().await;
        if let Some(c) = clients.get(&n) {
            return Ok(c.clone());
        }
        let uid = store::blocking(&self.store, move |s| s.get(n))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| ApiError::forbidden("no such tenant"))?
            .uid;
        let c = sbx_proto::local::connect_as(&Self::socket(&self.runtime, n), uid)
            .await
            .map_err(|e| {
                warn!(event = "api.tenant_unreachable", tenant = n, error = %e);
                ApiError::unavailable(
                    "your sandbox service is not running; ask your admin to check it",
                )
            })?;
        clients.insert(n, c.clone());
        Ok(c)
    }

    /// Forgets a cached client (after its sbxd was restarted or removed).
    pub async fn forget(&self, n: i64) {
        self.clients.lock().await.remove(&n);
    }

    /// Waits for tenant `n`'s other changes (quota-checked calls, a
    /// suspension) to finish, and keeps them waiting until the guard drops.
    pub async fn lock(&self, n: i64) -> OwnedMutexGuard<()> {
        let m = self
            .changes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(n)
            .or_default()
            .clone();
        m.lock_owned().await
    }

    /// [`Self::lock`], then refuses a tenant that is no longer active: a
    /// request signed in before a suspension does not slip past it.
    async fn hold(&self, n: i64) -> Result<OwnedMutexGuard<()>, ApiError> {
        let guard = self.lock(n).await;
        let t = store::blocking(&self.store, move |s| s.get(n))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        match t.map(|t| t.state) {
            Some(TenantState::Active) => Ok(guard),
            Some(TenantState::Suspended) => Err(suspended()),
            _ => Err(ApiError::forbidden("no such tenant")),
        }
    }

    /// One of tenant `n`'s `max` slots in `map`, or why not.
    fn slot(
        map: &std::sync::Mutex<HashMap<i64, Arc<Semaphore>>>,
        n: i64,
        max: usize,
        what: &str,
    ) -> Result<Hold, ApiError> {
        let sem = map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(n)
            .or_insert_with(|| Arc::new(Semaphore::new(max)))
            .clone();
        let permit: OwnedSemaphorePermit = sem.try_acquire_owned().map_err(|_| {
            ApiError::exhausted(format!(
                "{max} {what} are open for this account; close one first"
            ))
        })?;
        Ok(Box::new(permit))
    }

    fn tenant_of(p: &Principal) -> Result<i64, ApiError> {
        if p.suspended {
            return Err(suspended());
        }
        p.tenant
            .as_deref()
            .and_then(tenant_n)
            .ok_or_else(|| crate::access::not_provisioned(p.email.as_deref().unwrap_or("you")))
    }

    fn rate_limit(&self, p: &Principal) -> Result<(), ApiError> {
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let bucket = b.entry(p.id.clone()).or_insert(Bucket {
            tokens: BURST,
            at: now,
        });
        bucket.tokens = (bucket.tokens
            + now.duration_since(bucket.at).as_secs_f64() * REFILL_PER_SEC)
            .min(BURST);
        bucket.at = now;
        if bucket.tokens < 1.0 {
            return Err(ApiError::new(
                http::StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "too many changes at once; wait a few seconds",
            ));
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    async fn quota_of(&self, n: i64) -> Result<store::Quota, ApiError> {
        store::blocking(&self.store, move |s| s.get(n))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map(|t| t.quota)
            .ok_or_else(|| ApiError::forbidden("no such tenant"))
    }

    async fn current(c: &mut Client) -> Result<(Vec<Sandbox>, quota::Current), ApiError> {
        let list = c
            .sandboxes
            .list(ListRequest::default())
            .await?
            .into_inner()
            .sandboxes;
        let now = quota::count(&list);
        Ok((list, now))
    }

    async fn check_create(
        &self,
        n: i64,
        req: &mut CreateRequest,
        params: &Params,
    ) -> Result<(), ApiError> {
        let refuse = |what: &str| {
            Err(ApiError::bad_request(format!(
                "{what} are not available on the hosted service"
            )))
        };
        if !req.workspace.is_empty() {
            return refuse("host workspaces (each sandbox gets its own)");
        }
        if !req.mounts.is_empty() {
            return refuse("extra workspaces");
        }
        if req.git_clone {
            return refuse("clones of a host repository (use repository)");
        }
        if !req.publish.is_empty() {
            return refuse("published ports");
        }
        if let Some(url) = params.get("repository") {
            check_repository(url)?;
        }
        let mut c = self.client_for(n).await?;
        let (list, now) = Self::current(&mut c).await?;
        if req.name.is_empty() {
            req.name = fresh_name(&req.template, &list);
        }
        // Creating a sandbox that exists returns it: no new one to count.
        if list.iter().any(|s| s.name == req.name) {
            return Ok(());
        }
        let q = self.quota_of(n).await?;
        let cpus = if req.cpus == 0 { 2 } else { req.cpus };
        let memory = if req.memory_mib == 0 {
            2048
        } else {
            req.memory_mib
        };
        quota::may_create(&q, &now, cpus, memory).map_err(over)
    }

    async fn check_start(&self, n: i64, sandbox: &str) -> Result<(), ApiError> {
        let mut c = self.client_for(n).await?;
        let s = c
            .sandboxes
            .get(GetRequest {
                sandbox: sandbox.to_owned(),
            })
            .await?
            .into_inner();
        if quota::holds_host(s.state()) {
            return Ok(());
        }
        let (_, now) = Self::current(&mut c).await?;
        let q = self.quota_of(n).await?;
        quota::may_start(&q, &now, s.cpus, s.memory_mib).map_err(over)
    }

    /// Hosted `repository`: start the new sandbox and clone into its
    /// workspace from inside it, so the tenant's egress policy governs the
    /// fetch and the host never fetches a URL it was handed.
    fn clone_into(self: Arc<Self>, p: Principal, n: i64, s: Sandbox, url: String) {
        tokio::spawn(async move {
            let result = async {
                // Under the tenant's lock, as any Start: the quota is
                // checked against what runs now, and a suspension since
                // the Create is honoured.
                let held = self.hold(n).await?;
                self.check_start(n, &s.id).await?;
                let mut c = self.client_for(n).await?;
                c.sandboxes
                    .start(StartRequest {
                        sandbox: s.id.clone(),
                    })
                    .await?;
                drop(held);
                let start = ExecStart {
                    sandbox: s.id.clone(),
                    // No shell: the URL is one argument, after `--`.
                    argv: ["git", "clone", "--quiet", "--", &url, "."]
                        .map(str::to_owned)
                        .to_vec(),
                    cwd: s.workspace.clone(),
                    user: "agent".into(),
                    ..Default::default()
                };
                let input = futures::stream::iter([ExecInput {
                    input: Some(Input::Start(start)),
                }]);
                let mut out = c.sandboxes.exec(input).await?.into_inner();
                let mut code = None;
                while let Some(msg) = out.next().await {
                    if let Some(Output::Exited(e)) = msg?.output {
                        code = Some((e.code, e.signal));
                    }
                }
                match code {
                    Some((0, 0)) => Ok(()),
                    Some((code, signal)) => Err(ApiError::internal(format!(
                        "git clone exited {code} (signal {signal})"
                    ))),
                    None => Err(ApiError::internal("git clone did not report an exit")),
                }
            }
            .await;
            let call = Call {
                service: "Sandboxes",
                method: "Clone",
                mutates: true,
            };
            match &result {
                Ok(()) => {
                    info!(event = "api.clone", principal = %p.id, sandbox = %s.name, ok = true)
                }
                Err(e) => {
                    warn!(event = "api.clone", principal = %p.id, sandbox = %s.name, ok = false, error = %e.message)
                }
            }
            self.audit(&p, call, &s.name, result.as_ref().map(|_| ()));
        });
    }
}

fn suspended() -> ApiError {
    ApiError::new(
        http::StatusCode::FORBIDDEN,
        "SUSPENDED",
        "this account is suspended; ask your admin",
    )
}

fn over(why: String) -> ApiError {
    ApiError::new(http::StatusCode::TOO_MANY_REQUESTS, "QUOTA", why)
}

/// An `https://` git URL with a host, no credentials and nothing odd.
pub fn check_repository(url: &str) -> Result<(), ApiError> {
    let bad = |why: &str| Err(ApiError::bad_request(format!("repository: {why}")));
    if url.len() > MAX_URL {
        return bad("too long");
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("must not contain spaces or control characters");
    }
    let Ok(u) = url.parse::<http::Uri>() else {
        return bad("not a URL");
    };
    if u.scheme_str() != Some("https") {
        return bad("must be an https:// URL");
    }
    let Some(auth) = u.authority() else {
        return bad("has no host");
    };
    if auth.as_str().contains('@') {
        return bad("must not carry credentials (store a secret instead)");
    }
    if auth.host().is_empty() {
        return bad("has no host");
    }
    Ok(())
}

/// `<template>-<4 hex>`, not yet taken.
fn fresh_name(template: &str, list: &[Sandbox]) -> String {
    let label: String = template
        .rsplit('/')
        .next()
        .unwrap_or(template)
        .split([':', '@'])
        .next()
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let label = label.trim_matches('-');
    let label = if label.is_empty() { "sandbox" } else { label };
    loop {
        let suffix = sbx_web::auth::random_hex(2).unwrap_or_else(|_| "0000".into());
        let name = format!("{label}-{suffix}");
        if !list.iter().any(|s| s.name == name) {
            return name;
        }
    }
}

#[async_trait]
impl Backend for Tenants {
    fn mode(&self) -> Mode {
        Mode::Hosted
    }

    async fn client(&self, p: &Principal) -> Result<Client, ApiError> {
        let n = Self::tenant_of(p)?;
        self.client_for(n).await
    }

    async fn prepare(
        &self,
        p: &Principal,
        call: Call,
        params: &Params,
        req: &mut (dyn Any + Send),
    ) -> Result<Hold, ApiError> {
        let n = Self::tenant_of(p)?;
        if call.mutates {
            self.rate_limit(p)?;
        }
        // Create and Start are checked against the quota and then made
        // under the tenant's lock, so that calls at once cannot each see
        // room for one more.
        match (call.service, call.method) {
            ("Sandboxes", "Create") => {
                let req = req
                    .downcast_mut::<CreateRequest>()
                    .ok_or_else(|| ApiError::internal("Create without a CreateRequest"))?;
                let held = self.hold(n).await?;
                self.check_create(n, req, params).await?;
                Ok(Box::new(held))
            }
            ("Sandboxes", "Start") => {
                let req = req
                    .downcast_ref::<StartRequest>()
                    .ok_or_else(|| ApiError::internal("Start without a StartRequest"))?;
                let held = self.hold(n).await?;
                self.check_start(n, &req.sandbox).await?;
                Ok(Box::new(held))
            }
            ("Sandboxes", "PublishPorts") => Err(ApiError::bad_request(
                "published ports are not available on the hosted service",
            )),
            _ => Ok(Box::new(())),
        }
    }

    async fn complete(
        &self,
        p: &Principal,
        call: Call,
        params: &Params,
        resp: &(dyn Any + Send + Sync),
    ) {
        if (call.service, call.method) != ("Sandboxes", "Create") {
            return;
        }
        let (Some(url), Some(s), Ok(n)) = (
            params.get("repository"),
            resp.downcast_ref::<Sandbox>(),
            Self::tenant_of(p),
        ) else {
            return;
        };
        // Idempotent Create must never clone into an existing workspace.
        if s.reused {
            return;
        }
        if let Some(me) = self.me.upgrade() {
            me.clone_into(p.clone(), n, s.clone(), url.clone());
        }
    }

    fn terminal_permit(&self, p: &Principal) -> Result<Hold, ApiError> {
        let n = Self::tenant_of(p)?;
        Self::slot(&self.terminals, n, TERMINALS_PER_TENANT, "terminals")
    }

    fn stream_permit(&self, p: &Principal) -> Result<Hold, ApiError> {
        let n = Self::tenant_of(p)?;
        Self::slot(&self.streams, n, STREAMS_PER_TENANT, "live views")
    }

    fn audit(&self, p: &Principal, call: Call, target: &str, outcome: Result<(), &ApiError>) {
        if let Some(a) = &self.audit {
            a.call(p, call, target, outcome);
        }
    }

    async fn ready(&self) -> bool {
        store::blocking(&self.store, |s| s.version()).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn repositories() {
        assert!(check_repository("https://github.com/acme/app.git").is_ok());
        assert!(check_repository("https://git.example.com:8443/x").is_ok());
        for bad in [
            "http://github.com/acme/app",
            "git@github.com:acme/app.git",
            "ssh://github.com/acme/app",
            "https://user:pw@github.com/acme/app",
            "https://token@github.com/acme/app",
            "https:///nohost",
            "https://github.com/a b",
            "file:///etc/passwd",
            "--upload-pack=touch /tmp/x",
            "",
        ] {
            assert!(check_repository(bad).is_err(), "{bad}");
        }
        assert!(check_repository(&format!("https://x.io/{}", "a".repeat(3000))).is_err());
    }

    #[test]
    fn fresh_names_are_labels() {
        let n = fresh_name("ghcr.io/acme/Claude:1.2", &[]);
        assert!(
            n.starts_with("claude-") && n.len() == "claude-".len() + 4,
            "{n}"
        );
        assert!(fresh_name("", &[]).starts_with("sandbox-"));
    }

    fn principal(tenant: Option<&str>, suspended: bool) -> Principal {
        Principal {
            id: "pat@example.com".into(),
            email: Some("pat@example.com".into()),
            tenant: tenant.map(Into::into),
            admin: false,
            suspended,
        }
    }

    #[test]
    fn suspended_and_unprovisioned_are_refused() {
        assert_eq!(
            Tenants::tenant_of(&principal(Some("t3"), false)).unwrap(),
            3
        );
        assert_eq!(
            Tenants::tenant_of(&principal(Some("t3"), true))
                .unwrap_err()
                .code,
            "SUSPENDED"
        );
        assert_eq!(
            Tenants::tenant_of(&principal(None, false))
                .unwrap_err()
                .code,
            "NOT_PROVISIONED"
        );
    }

    #[test]
    fn changes_are_rate_limited_per_person() {
        let t = Tenants::new(
            Arc::new(Store::memory().unwrap()),
            PathBuf::from("/nowhere"),
            None,
        );
        let a = principal(Some("t1"), false);
        let mut b = principal(Some("t2"), false);
        b.id = "sam@example.com".into();
        for _ in 0..30 {
            t.rate_limit(&a).unwrap();
        }
        assert_eq!(t.rate_limit(&a).unwrap_err().code, "RATE_LIMITED");
        assert!(t.rate_limit(&b).is_ok());
    }

    #[test]
    fn terminals_are_capped_per_tenant() {
        let t = Tenants::new(
            Arc::new(Store::memory().unwrap()),
            PathBuf::from("/nowhere"),
            None,
        );
        let p = principal(Some("t1"), false);
        let held: Vec<_> = (0..TERMINALS_PER_TENANT)
            .map(|_| t.terminal_permit(&p).unwrap())
            .collect();
        assert!(t.terminal_permit(&p).is_err());
        assert!(t.terminal_permit(&principal(Some("t2"), false)).is_ok());
        drop(held);
        assert!(t.terminal_permit(&p).is_ok());
    }
}
