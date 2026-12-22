//! The web UI of SHE BASH Sandbox: an HTTP server holding the browser app
//! and a JSON, server-sent-event and WebSocket API over sbxd's gRPC API
//! (docs/web-api.md).
//!
//! The same server runs locally (`sbx web`: [`LocalToken`] and
//! [`LocalBackend`]) and hosted (`sbx-api`: Cloudflare Access and one sbxd
//! per tenant), through the [`Authenticator`] and [`Backend`] traits.

#![forbid(unsafe_code)]

pub mod assets;
pub mod auth;
pub mod backend;
pub mod bulk;
mod creations;
pub mod error;
pub mod history;
pub mod kubernetes;
mod rpc;
pub mod security;
mod streams;
mod terminal;

use std::future::Future;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use http::StatusCode;
use http::header::SET_COOKIE;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tower_http::request_id::{
    MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
};
use tower_http::trace::TraceLayer;

pub use auth::{Authenticator, LocalToken, Principal};
pub use backend::{Backend, Call, Hold, LocalBackend, Mode, Params};
pub use error::ApiError;
pub use rpc::{METHODS, Method, catalog, query_local};
pub use security::Guard;

/// Largest request body accepted.
const MAX_BODY: usize = 1 << 20;
/// Most terminals open at once across the server, unless
/// [`Server::with_max_terminals`] says otherwise.
const MAX_TERMINALS: usize = 64;

/// Resolves a registered local host at the requested generation.
/// Unknown or stale registrations must fail without falling back to another host.
#[async_trait::async_trait]
pub trait Fleet: Send + Sync + std::fmt::Debug {
    async fn backend(&self, name: &str, generation: &str) -> Result<Arc<dyn Backend>, ApiError>;
}

#[derive(Deserialize)]
struct HostPath {
    host: String,
    generation: String,
}

#[derive(Deserialize)]
struct SandboxPath {
    sandbox: String,
}

/// Everything a request handler needs.
#[derive(Debug, Clone)]
pub struct AppState {
    pub backend: Arc<dyn Backend>,
    pub auth: Arc<dyn Authenticator>,
    pub guard: Arc<Guard>,
    /// Turns true when the server stops; streams and terminals end then.
    pub shutdown: watch::Receiver<bool>,
    terminals: Arc<Semaphore>,
    max_terminals: Arc<std::sync::atomic::AtomicUsize>,
    host: Option<(String, String)>,
    creations: Arc<creations::Jobs>,
    version: String,
}

impl AppState {
    /// Terminal sessions open now, across everybody (for metrics).
    pub fn terminals_open(&self) -> usize {
        self.max_terminals
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_sub(self.terminals.available_permits())
    }
}

/// A web server, ready to be given a listener.
#[derive(Debug)]
pub struct Server {
    state: Arc<AppState>,
    stop: watch::Sender<bool>,
    /// More routes (sbx-api's admin API), behind the same guards.
    extra: Router,
    fleet: Option<Arc<dyn Fleet>>,
}

impl Server {
    pub fn new(
        auth: Arc<dyn Authenticator>,
        backend: Arc<dyn Backend>,
        guard: Guard,
        version: impl Into<String>,
    ) -> Self {
        let (stop, shutdown) = watch::channel(false);
        Self {
            state: Arc::new(AppState {
                backend,
                auth,
                guard: Arc::new(guard),
                shutdown,
                terminals: Arc::new(Semaphore::new(MAX_TERMINALS)),
                max_terminals: Arc::new(MAX_TERMINALS.into()),
                host: None,
                creations: Arc::default(),
                version: version.into(),
            }),
            stop,
            extra: Router::new(),
            fleet: None,
        }
    }

    /// Adds `routes` to the application, behind the same security headers,
    /// guards, body limit and request ids. They authenticate themselves:
    /// layer them with [`require_principal`] to get a [`Principal`].
    pub fn with_routes(mut self, routes: Router) -> Self {
        self.extra = self.extra.merge(routes);
        self
    }

    /// Enables authenticated host-scoped sandbox routes on local servers.
    pub fn with_fleet(mut self, fleet: Arc<dyn Fleet>) -> Self {
        self.fleet = Some(fleet);
        self
    }

    /// Raises the server-wide cap on open terminals (hosted: many tenants,
    /// each with its own cap). Lower values are ignored.
    pub fn with_max_terminals(self, n: usize) -> Self {
        use std::sync::atomic::Ordering::Relaxed;
        let now = self.state.max_terminals.load(Relaxed);
        if n > now {
            self.state.terminals.add_permits(n - now);
            self.state.max_terminals.store(n, Relaxed);
        }
        self
    }

    pub fn state(&self) -> &Arc<AppState> {
        &self.state
    }

    /// The whole application: API, app files and every guard.
    pub fn router(&self) -> Router {
        router(self.state.clone(), self.extra.clone(), self.fleet.clone())
    }

    /// Only identity, Kubernetes, probes and embedded assets. The caller
    /// must authenticate the TLS peer before handing this router any HTTP.
    /// Fleet, session, daemon and extra routes are deliberately absent.
    pub fn standalone_router(&self) -> Router {
        let api = cluster_api::<true>()
            .route("/api/v1/stream/network", get(streams::network::<true>))
            .layer(Extension(self.state.clone()));
        guarded(self.state.clone(), api, Router::new())
    }

    /// Serves on `listener` until `signal` completes, then ends every
    /// stream and terminal and waits for requests in flight.
    pub async fn serve(
        self,
        listener: TcpListener,
        signal: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let app = self.router();
        self.serve_router(app, listener, signal).await
    }

    /// As [`Server::serve`], with `app` (this server's [`Server::router`],
    /// wrapped in more layers) in place of the plain router.
    pub async fn serve_router(
        self,
        app: Router,
        listener: TcpListener,
        signal: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let stop = self.stop.clone();
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                signal.await;
                let _ = stop.send(true);
            })
            .await;
        self.shutdown().await;
        result
    }

    /// Upgraded connections outlive the HTTP task. Signal them and give
    /// their handlers a bounded opportunity to reap children before exit.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let count = self
            .state
            .max_terminals
            .load(std::sync::atomic::Ordering::Relaxed);
        if let Ok(count) = u32::try_from(count) {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                self.state.terminals.acquire_many(count),
            )
            .await;
        }
    }
}

/// Request ids: 16 random hex digits, echoed in `x-request-id` and in every
/// log line about the request.
#[derive(Debug, Clone, Copy)]
struct RandomId;

impl MakeRequestId for RandomId {
    fn make_request_id<B>(&mut self, _: &http::Request<B>) -> Option<RequestId> {
        let id = auth::random_hex(8).ok()?;
        http::HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

fn sandbox_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/creations", post(creations::submit).get(creations::latest))
        .route("/creations/{job}", get(creations::status))
        .route("/rpc/{service}/{method}", post(rpc::handle))
        .route("/stream/stats", get(streams::stats))
        .route("/stream/history", get(streams::history))
        .route("/stream/activity", get(streams::activity))
        .route("/stream/network", get(streams::network::<false>))
        .route("/stream/logs/{sandbox}", get(streams::logs))
        .route("/terminal/{sandbox}", get(terminal::open))
}

async fn select_host(
    State((app, fleet)): State<(Arc<AppState>, Arc<dyn Fleet>)>,
    Path(path): Path<HostPath>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let backend = fleet.backend(&path.host, &path.generation).await?;
    if backend.mode() != Mode::Local {
        return Err(ApiError::forbidden("host must use a local backend"));
    }
    req.extensions_mut().insert(Arc::new(AppState {
        backend,
        host: Some((path.host, path.generation)),
        ..(*app).clone()
    }));
    Ok(next.run(req).await)
}

fn cluster_api<const STANDALONE: bool>() -> Router<Arc<AppState>> {
    let mut api = Router::new();
    for method in ["Get", "AddRules", "RemoveRules"] {
        api = api.route(
            &format!("/api/v1/rpc/Policies/{method}"),
            post(kubernetes::rules::handle::<STANDALONE>).layer(Extension(method)),
        );
    }
    api.route("/api/v1/me", get(me::<STANDALONE>))
        .route(
            "/api/v1/rpc/Policies/Log",
            post(kubernetes::network::log::<STANDALONE>),
        )
        .route("/api/v1/kubernetes", get(kubernetes::index))
        .route("/api/v1/kubernetes/{cluster}", post(kubernetes::post))
        .route(
            "/api/v1/kubernetes/{cluster}/terminal/{id}",
            get(kubernetes::open),
        )
}

fn router(state: Arc<AppState>, extra: Router, fleet: Option<Arc<dyn Fleet>>) -> Router {
    let mut api = cluster_api::<false>()
        .route("/api/v1/methods", get(|| async { Json(catalog()) }))
        .nest("/api/v1", sandbox_routes().layer(Extension(state.clone())));
    if let Some(fleet) = fleet
        && state.backend.mode() == Mode::Local
    {
        api = api.nest(
            "/api/v1/hosts/{host}/{generation}",
            sandbox_routes().route_layer(middleware::from_fn_with_state(
                (state.clone(), fleet),
                select_host,
            )),
        );
    }
    let session = Router::new()
        .route("/api/v1/session", post(session))
        .with_state(state.clone());
    guarded(state, api, session.merge(extra))
}

fn guarded(state: Arc<AppState>, api: Router<Arc<AppState>>, extra: Router) -> Router {
    let api = api.route_layer(middleware::from_fn_with_state(
        state.clone(),
        require_principal,
    ));
    let guard = state.guard.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready))
        .merge(api)
        .fallback(get(assets::serve))
        .with_state(state)
        .merge(extra)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(guard, security::middleware))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &http::Request<_>| {
                let id = req
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                tracing::info_span!("web", request_id = %id, method = %req.method(), path = %req.uri().path())
            }),
        )
        .layer(SetRequestIdLayer::x_request_id(RandomId))
}

/// Resolves the principal, or answers `401`/`403`. A route layer
/// (`axum::middleware::from_fn_with_state(server.state().clone(), require_principal)`)
/// for routes added with [`Server::with_routes`].
pub async fn require_principal(
    State(app): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    match app.auth.authenticate(req.headers()).await {
        Ok(p) => {
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    token: String,
}

/// `POST /api/v1/session`: trade the launch token for a session cookie.
async fn session(State(app): State<Arc<AppState>>, Json(r): Json<SessionRequest>) -> Response {
    match app.auth.exchange(&r.token) {
        Some(id) => (
            StatusCode::NO_CONTENT,
            [(
                SET_COOKIE,
                auth::session_cookie(&id, app.auth.secure_cookies()),
            )],
        )
            .into_response(),
        None => {
            tracing::warn!(event = "web.session.refused");
            ApiError::unauthenticated("that link is not valid: run `sbx web` again").into_response()
        }
    }
}

#[derive(Serialize)]
struct Me<'a> {
    mode: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    standalone: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<&'a str>,
    admin: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    suspended: bool,
    version: &'a str,
}

/// `GET /api/v1/me`: who the app is talking to, and how it is served.
async fn me<const STANDALONE: bool>(
    State(app): State<Arc<AppState>>,
    axum::Extension(p): axum::Extension<Principal>,
) -> Response {
    Json(Me {
        mode: app.backend.mode().as_str(),
        standalone: STANDALONE,
        email: p.email.as_deref(),
        tenant: p.tenant.as_deref(),
        admin: p.admin,
        suspended: p.suspended,
        version: &app.version,
    })
    .into_response()
}

/// `GET /readyz`: whether sbxd answers.
async fn ready(State(app): State<Arc<AppState>>) -> StatusCode {
    if app.backend.ready().await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
