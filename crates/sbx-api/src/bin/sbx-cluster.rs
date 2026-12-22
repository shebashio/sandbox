//! Single-tenant workbench control plane. Pinned mTLS for the embedded app,
//! optionally bearer authentication for the Kubernetes CLI and web proxy.
//! Probes use an independent router and connection budget.
#![forbid(unsafe_code)]

#[path = "cluster/bootstrap.rs"]
mod bootstrap;
#[path = "cluster/oauth.rs"]
mod oauth;
#[cfg(test)]
#[path = "cluster/tests.rs"]
mod tests;
#[path = "cluster/tls.rs"]
mod tls;

use std::{env, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Router,
    extract::{Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    serve::Listener,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header, uri::Authority};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use sbx_web::{ApiError, Authenticator, Backend, Guard, Mode, Principal, Server};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::timeout,
};

fn main() -> Result<()> {
    bootstrap::prepare()?;
    run()
}

#[tokio::main]
async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    ensure!(
        sbx_web::assets::BUILT,
        "build the embedded web UI before packaging sbx-cluster"
    );
    let host = env::var("SBX_PUBLIC_HOST").context("SBX_PUBLIC_HOST is required")?;
    let input = Path::new("/run/sbx-input");
    let oauth = oauth::Verifier::load(input.join("oauth.json"))?;
    let allow_bearer = oauth.is_some();
    let tls = tls::Pinned::load(input, allow_bearer)?;
    let (server, app) = application(&host, tls.identity.clone(), oauth)?;
    let mut public = TcpListener::bind("0.0.0.0:8443").await?;
    let mut health = TcpListener::bind("0.0.0.0:8081").await?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let probes = probes();
    let mut sessions = JoinSet::new();
    let mut checks = JoinSet::new();
    tracing::info!(
        event = "cluster.listening",
        allow_bearer,
        tls_port = 8443,
        probe_port = 8081
    );
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            (socket, _) = Listener::accept(&mut public), if sessions.len() < 64 => {
                sessions.spawn(https(socket, tls.clone(), app.clone()));
            }
            (socket, _) = Listener::accept(&mut health), if checks.len() < 8 => {
                checks.spawn(http(socket, probes.clone(), Duration::from_secs(3)));
            }
            Some(_) = sessions.join_next() => {}
            Some(_) = checks.join_next() => {}
        }
    }
    // Stop admitting work before draining bounded in-flight requests.
    drop((public, health, checks));
    server.shutdown().await;
    while sessions.join_next().await.is_some() {}
    Ok(())
}

async fn https<I>(io: I, tls: tls::Pinned, app: Router)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match timeout(Duration::from_secs(5), tls.accept(io)).await {
        Ok(Ok((stream, peer))) => {
            http(stream, app.layer(Extension(peer)), Duration::from_secs(45)).await;
        }
        _ => tracing::warn!(event = "cluster.tls.refused"),
    }
}

// A single request per connection makes the outer deadline independent
// of keep-alive age. Leave room for the broker's full 35-second deadline.
async fn http<I>(io: I, app: Router, deadline: Duration)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connection = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(32 * 1024)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(app))
        .with_upgrades();
    if !matches!(timeout(deadline, connection).await, Ok(Ok(()))) {
        tracing::debug!(event = "cluster.http.closed");
    }
}

#[derive(Debug)]
struct Cluster;

fn principal() -> Principal {
    Principal {
        id: "mtls-t1".into(),
        tenant: Some("t1".into()),
        email: None,
        admin: false,
        suspended: false,
    }
}

struct ClusterAuth {
    identity: Arc<tls::Identity>,
    oauth: Option<oauth::Verifier>,
}

impl std::fmt::Debug for ClusterAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterAuth").finish_non_exhaustive()
    }
}

// Admission binds the presence of Authorization to the TLS peer mode.
// The shared terminal retains those same headers for periodic rechecks.
#[async_trait::async_trait]
impl Authenticator for ClusterAuth {
    fn stream_expiry(&self, headers: &HeaderMap) -> Option<std::time::SystemTime> {
        if !headers.contains_key(header::AUTHORIZATION) {
            return None;
        }
        // A token that expired since admission has no remaining stream time.
        let exp = self
            .oauth
            .as_ref()
            .and_then(|v| v.expiry(headers))
            .unwrap_or(0);
        Some(std::time::UNIX_EPOCH + Duration::from_secs(exp))
    }

    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, ApiError> {
        if headers.contains_key(header::AUTHORIZATION) {
            if let Some(verifier) = &self.oauth
                && verifier.accepts(headers).await
            {
                return Ok(Principal {
                    id: "oauth-t1".into(),
                    ..principal()
                });
            }
            return Err(ApiError::unauthenticated("Invalid access token"));
        }
        if !self.identity.still_valid().await {
            return Err(ApiError::unauthenticated(
                "Client certificate no longer valid",
            ));
        }
        Ok(principal())
    }
}

#[async_trait::async_trait]
impl Backend for Cluster {
    fn mode(&self) -> Mode {
        Mode::Hosted
    }

    async fn client(&self, _: &Principal) -> Result<sbx_proto::local::Client, ApiError> {
        Err(ApiError::forbidden("Daemon access is disabled"))
    }

    async fn ready(&self) -> bool {
        let cluster = match env::var("SBX_CLUSTER_NAME") {
            Ok(name) => name,
            Err(env::VarError::NotPresent) => "workbench".to_owned(),
            Err(_) => return false,
        };
        list_ready(&cluster, sbx_web::kubernetes::invoke).await
    }
}

// Invoke validates the full inventory schema. Bound profile lookup, SSH and
// decoding together. Dropping the transport future kills its SSH child.
async fn list_ready(
    cluster: &str,
    invoke: impl AsyncFnOnce(&Principal, &str, serde_json::Value) -> Result<serde_json::Value, ApiError>,
) -> bool {
    let p = principal();
    let list = invoke(&p, cluster, serde_json::json!({"action": "list"}));
    matches!(
        timeout(Duration::from_secs(2), list).await,
        Ok(Ok(inventory)) if inventory["sandboxes"].is_array()
    )
}

fn application(
    host: &str,
    identity: Arc<tls::Identity>,
    oauth: Option<oauth::Verifier>,
) -> Result<(Server, Router)> {
    let authority: Authority = host.parse().context("invalid SBX_PUBLIC_HOST")?;
    let name = authority.host();
    let canonical = match authority.port_u16() {
        Some(0) => anyhow::bail!("invalid SBX_PUBLIC_HOST port"),
        Some(port) => format!("{name}:{port}"),
        None => name.to_owned(),
    };
    ensure!(
        host == canonical && rustls::pki_types::ServerName::try_from(name).is_ok(),
        "SBX_PUBLIC_HOST must be a single hostname or hostname:port"
    );
    let guard = Guard::new([canonical], true);
    let auth = Arc::new(ClusterAuth { identity, oauth });
    let gate = Gate {
        guard: guard.clone(),
        auth: auth.clone(),
        cli_origin: format!("https://{host}").parse()?,
    };
    let server = Server::new(auth, Arc::new(Cluster), guard, env!("CARGO_PKG_VERSION"));
    let app = server
        .standalone_router()
        .layer(middleware::from_fn_with_state(gate, check_authority));
    Ok((server, app))
}

#[derive(Clone)]
struct Gate {
    guard: Guard,
    auth: Arc<ClusterAuth>,
    cli_origin: HeaderValue,
}

impl Gate {
    async fn admit(&self, req: &mut Request) -> Result<(), ApiError> {
        // A wire header cannot create a TLS peer extension. Neither a bad
        // token nor a rejected certificate can fall back to the other mode.
        let auth = req.headers().contains_key(header::AUTHORIZATION);
        if req.uri().authority().is_some()
            || req.headers().get_all(header::HOST).iter().count() != 1
        {
            return Err(ApiError::forbidden("Invalid request authority"));
        }
        let web = req.headers().contains_key(oauth::WEB_MARKER);
        match (req.extensions().get::<tls::Peer>(), auth, web) {
            (Some(tls::Peer::Pinned), false, false) => {}
            (Some(tls::Peer::NoCertificate), true, false) if self.auth.oauth.is_some() => {
                if req.headers().contains_key(header::ORIGIN)
                    || !req.headers().get_all("x-sbx-request").iter().eq(["1"])
                {
                    return Err(ApiError::forbidden("Invalid CLI request"));
                }
                Self::admit_kubernetes(req, Some(&self.cli_origin))?;
            }
            (Some(tls::Peer::NoCertificate), true, true) if self.auth.oauth.is_some() => {
                let path = req.uri().path();
                if Self::standalone_asset(req) {
                    // The shared API has require_principal. Its static file
                    // fallback does not, so authenticate before dispatching it.
                    self.auth.authenticate(req.headers()).await?;
                } else if !(req.method() == Method::GET
                    && path == "/api/v1/me"
                    && req.uri().query().is_none()
                    && !req.headers().contains_key(header::UPGRADE))
                {
                    Self::admit_kubernetes(req, None)?;
                }
            }
            _ => {
                return Err(ApiError::unauthenticated(
                    "Expected one TLS or bearer identity",
                ));
            }
        }
        // Include HTTPS health routes that the shared guard exempts for probes.
        self.guard.check(req.method(), "/", req.headers())
    }

    fn standalone_asset(req: &Request) -> bool {
        let path = req.uri().path();
        matches!(*req.method(), Method::GET | Method::HEAD)
            && !req.headers().contains_key(header::UPGRADE)
            && (matches!(
                path,
                "/" | "/index.html"
                    | "/network"
                    | "/network/"
                    | "/kubernetes"
                    | "/kubernetes/"
                    | "/favicon.svg"
                    | "/sbx.svg"
                    | "/fleet.svg"
                    | "/shebash-inline-white.png"
            ) || Self::sandbox_asset(path)
                || ((path.starts_with("/assets/") || path.starts_with("/fonts/"))
                    && !path.contains(['%', '\\'])
                    && !path.split('/').any(|s| matches!(s, "." | ".."))))
    }

    fn sandbox_asset(path: &str) -> bool {
        let Some(rest) = path.strip_prefix("/sandboxes/") else {
            return false;
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (id, tab) = rest
            .split_once('/')
            .map_or((rest, None), |(id, tab)| (id, Some(tab)));
        bootstrap::valid_cluster(id)
            && matches!(
                tab,
                None | Some(
                    "overview"
                        | "terminal"
                        | "logs"
                        | "activity"
                        | "network"
                        | "ports"
                        | "checkpoints"
                        | "settings"
                )
            )
    }

    fn admit_kubernetes(
        req: &mut Request,
        cli_origin: Option<&HeaderValue>,
    ) -> Result<(), ApiError> {
        // Only these network endpoints accept query strings. The shared handlers
        // require a cluster and validate the entire query before dispatch.
        if !req.headers().contains_key(header::UPGRADE)
            && matches!(
                (req.method(), req.uri().path()),
                (&Method::GET, "/api/v1/stream/network")
                    | (&Method::POST, "/api/v1/rpc/Policies/Log")
                    | (&Method::POST, "/api/v1/rpc/Policies/Get")
                    | (&Method::POST, "/api/v1/rpc/Policies/AddRules")
                    | (&Method::POST, "/api/v1/rpc/Policies/RemoveRules")
            )
        {
            return Ok(());
        }
        if req.uri().query().is_some() || req.uri().path().contains('%') {
            return Err(ApiError::forbidden("Invalid Kubernetes route"));
        }
        let path = req.uri().path();
        if !req.headers().contains_key(header::UPGRADE)
            && ((req.method() == Method::GET && path == "/api/v1/kubernetes")
                || (req.method() == Method::POST
                    && path
                        .strip_prefix("/api/v1/kubernetes/")
                        .is_some_and(bootstrap::valid_cluster)))
        {
            return Ok(());
        }
        if req.method() == Method::GET
            && let Some((cluster, id)) = path
                .strip_prefix("/api/v1/kubernetes/")
                .and_then(|s| s.split_once("/terminal/"))
            && bootstrap::valid_cluster(cluster)
            && id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            // The shared WebSocket handler requires a same-origin check.
            // Supply only the configured authority for an Origin-less CLI.
            // Its route still requires the JWT on admission and thereafter.
            if let Some(origin) = cli_origin {
                req.headers_mut().insert(header::ORIGIN, origin.clone());
            }
            return Ok(());
        }
        Err(ApiError::forbidden("Bearer access denied on this route"))
    }
}

async fn check_authority(State(gate): State<Gate>, mut req: Request, next: Next) -> Response {
    let bearer = gate.auth.oauth.is_some()
        && req.extensions().get::<tls::Peer>() == Some(&tls::Peer::NoCertificate);
    let web = req.headers().contains_key(oauth::WEB_MARKER);
    let mut response = if let Err(error) = gate.admit(&mut req).await {
        let mut response = error.into_response();
        gate.guard.secure(req.uri().path(), response.headers_mut());
        response
    } else {
        req.headers_mut().remove("x-request-id");
        next.run(req).await
    };
    if web {
        // Never let a shared cache bypass the proxy or the asset JWT gate.
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
    }
    if bearer && response.status() == StatusCode::UNAUTHORIZED {
        tracing::warn!(event = "cluster.bearer.refused");
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

fn probes() -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(|| async {
                if Cluster.ready().await {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        )
}
