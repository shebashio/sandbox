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
pub mod error;
pub mod history;
mod rpc;
pub mod security;
mod streams;
mod terminal;

use std::future::Future;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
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

/// Everything a request handler needs.
#[derive(Debug)]
pub struct AppState {
    pub backend: Arc<dyn Backend>,
    pub auth: Arc<dyn Authenticator>,
    pub guard: Arc<Guard>,
    /// Turns true when the server stops; streams and terminals end then.
    pub shutdown: watch::Receiver<bool>,
    terminals: Arc<Semaphore>,
    max_terminals: std::sync::atomic::AtomicUsize,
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
                max_terminals: MAX_TERMINALS.into(),
                version: version.into(),
            }),
            stop,
            extra: Router::new(),
        }
    }

    /// Adds `routes` to the application, behind the same security headers,
    /// guards, body limit and request ids. They authenticate themselves:
    /// layer them with [`require_principal`] to get a [`Principal`].
    pub fn with_routes(mut self, routes: Router) -> Self {
        self.extra = self.extra.merge(routes);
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
        router(self.state.clone(), self.extra.clone())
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
        let stop = self.stop;
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                signal.await;
                let _ = stop.send(true);
            })
            .await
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

fn router(state: Arc<AppState>, extra: Router) -> Router {
    let api = Router::new()
        .route("/api/v1/me", get(me))
        .route("/api/v1/methods", get(|| async { Json(catalog()) }))
        .route("/api/v1/rpc/{service}/{method}", post(rpc::handle))
        .route("/api/v1/stream/stats", get(streams::stats))
        .route("/api/v1/stream/history", get(streams::history))
        .route("/api/v1/stream/activity", get(streams::activity))
        .route("/api/v1/stream/network", get(streams::network))
        .route("/api/v1/stream/logs/{sandbox}", get(streams::logs))
        .route("/api/v1/terminal/{sandbox}", get(terminal::open))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_principal,
        ));
    let guard = state.guard.clone();
    Router::new()
        .route("/api/v1/session", post(session))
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
async fn me(
    State(app): State<Arc<AppState>>,
    axum::Extension(p): axum::Extension<Principal>,
) -> Response {
    Json(Me {
        mode: app.backend.mode().as_str(),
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
