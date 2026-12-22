//! Server-sent event streams: live stats, the command monitor, the network
//! log and a sandbox's logs. Each event's data is one proto3 JSON message.
//! A failure is sent as an `error` event, after which the stream ends and
//! the browser's `EventSource` reconnects by itself.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Extension;
use axum::extract::{Path, Query};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::{Stream, StreamExt, stream};
use http::{HeaderMap, Method, Uri, header};
use sbx_proto::v1::{
    ListRequest, LogRequest, SandboxActivityRequest, SandboxLogsRequest, SandboxStatsRequest,
};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::auth::Principal;
use crate::error::ApiError;
use crate::kubernetes::network::Network;

type Events = Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>>;

/// How long the browser waits before reconnecting after a stream ends.
const RETRY: Duration = Duration::from_secs(3);
/// Comment lines keep idle connections (and proxies) from timing out.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// How often `stats` sends a snapshot.
const STATS_EVERY: Duration = Duration::from_secs(1);

fn json_event<T: Serialize>(name: &'static str, m: &T) -> Result<Event, Infallible> {
    Ok(match serde_json::to_string(m) {
        Ok(data) => Event::default().event(name).data(data),
        Err(e) => error_event(&ApiError::internal(format!("encoding an event: {e}")))?,
    })
}

fn error_event(e: &ApiError) -> Result<Event, Infallible> {
    Ok(Event::default()
        .event("error")
        .retry(RETRY)
        .data(e.body_json()))
}

/// A gRPC server stream as events named `name`, ending after an error.
fn grpc_events<T>(name: &'static str, s: tonic::Streaming<T>) -> Events
where
    T: Serialize + Send + 'static,
{
    stream::unfold(Some(s), move |state| async move {
        let mut s = state?;
        match s.message().await {
            Ok(Some(m)) => Some((json_event(name, &m), Some(s))),
            Ok(None) => None,
            Err(status) => Some((error_event(&ApiError::from(status)), None)),
        }
    })
    .boxed()
}

/// One error event, then the end.
fn failed(e: ApiError) -> Events {
    stream::once(async move { error_event(&e) }).boxed()
}

/// Wraps `events` so it ends when the server shuts down, holding one of
/// `p`'s stream slots while it lasts.
fn respond(app: &AppState, p: &Principal, events: Events) -> Response {
    let slot = match app.backend.stream_permit(p) {
        Ok(slot) => slot,
        Err(e) => return e.into_response(),
    };
    let mut down = app.shutdown.clone();
    let events = events
        .take_until(async move {
            let _ = down.wait_for(|stop| *stop).await;
        })
        .map(move |e| {
            let _held = &slot;
            e
        })
        .boxed();
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct Filter {
    #[serde(default)]
    sandbox: String,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Tail {
    #[serde(default)]
    tail: Option<u32>,
}

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    sandbox: String,
}

pub(crate) async fn history(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Query(query): Query<HistoryQuery>,
) -> Response {
    if query.sandbox.trim().is_empty() {
        return ApiError::bad_request("sandbox is required").into_response();
    }
    let backend = app.backend.clone();
    let who = p.clone();
    let mut tick = tokio::time::interval(STATS_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let events = stream::try_unfold(
        (tick, None, query.sandbox),
        move |(mut tick, window, sandbox)| {
            let backend = backend.clone();
            let p = who.clone();
            async move {
                tick.tick().await;
                let mut client = backend.client(&p).await?;
                let mut window = match window {
                    Some(window) => window,
                    None => crate::history::History::open(&mut client, sandbox.clone()).await?,
                };
                window.poll(&mut client).await?;
                Ok::<_, ApiError>(Some((
                    json_event("snapshot", &window),
                    (tick, Some(window), sandbox),
                )))
            }
        },
    )
    .map(|result| result.unwrap_or_else(|e| error_event(&e)))
    .boxed();
    respond(&app, &p, events)
}

/// `GET /api/v1/stream/stats`: every second, every sandbox and the live
/// counters of the running ones, as `snapshot` events.
pub(crate) async fn stats(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
) -> Response {
    #[derive(Serialize)]
    struct Snapshot {
        sandboxes: Vec<sbx_proto::v1::Sandbox>,
        stats: sbx_proto::v1::SandboxStatsResponse,
    }
    let backend = app.backend.clone();
    let tick = tokio::time::interval(STATS_EVERY);
    let who = p.clone();
    let events = stream::unfold(tick, move |mut tick| {
        let backend = backend.clone();
        let p = who.clone();
        async move {
            tick.tick().await;
            let snap = async {
                let mut c = backend.client(&p).await?;
                let sandboxes = c
                    .sandboxes
                    .list(ListRequest::default())
                    .await?
                    .into_inner()
                    .sandboxes;
                let stats = c
                    .sandboxes
                    .stats(SandboxStatsRequest {})
                    .await?
                    .into_inner();
                Ok::<_, ApiError>(Snapshot { sandboxes, stats })
            }
            .await;
            // A failed poll is reported and the next one tried: sbxd may be
            // restarting.
            let ev = match snap {
                Ok(s) => json_event("snapshot", &s),
                Err(e) => error_event(&e),
            };
            Some((ev, tick))
        }
    })
    .boxed();
    respond(&app, &p, events)
}

/// `GET /api/v1/stream/activity`: programs the sandboxes ran, held ones
/// first, then live.
pub(crate) async fn activity(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Query(f): Query<Filter>,
) -> Response {
    let req = SandboxActivityRequest {
        sandbox: f.sandbox,
        limit: f.limit.unwrap_or(2000).min(10_000),
        follow: true,
    };
    let events = match app.backend.client(&p).await {
        Ok(mut c) => match c.sandboxes.activity(req).await {
            Ok(s) => grpc_events("event", s.into_inner()),
            Err(s) => failed(s.into()),
        },
        Err(e) => failed(e),
    };
    respond(&app, &p, events)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkQuery {
    cluster: Option<String>,
    sandbox: Option<String>,
    limit: Option<u32>,
}

impl NetworkQuery {
    fn parse(uri: &Uri) -> Result<(Option<String>, LogRequest), ApiError> {
        let invalid = || ApiError::bad_request("Invalid network log query");
        // None of the accepted fields require escaping. Reject ambiguous
        // encodings and malformed pairs before form decoding.
        if let Some(raw) = uri.query()
            && (raw.contains(['%', '+']) || raw.split('&').any(|pair| !pair.contains('=')))
        {
            return Err(invalid());
        }
        let Query(query) = Query::<Self>::try_from_uri(uri).map_err(|_| invalid())?;
        let mut limit = query.limit.unwrap_or(200);
        if query.cluster.is_some() {
            // Only omission requests every guest. Network::open validates
            // the exact broker ID and range before accessing profiles.
            if query.sandbox.as_deref() == Some("") {
                return Err(invalid());
            }
        } else {
            // Keep daemon names, empty all-sandbox filters and zero (all
            // entries) working on both local and fleet routes.
            if let Some(name) = query.sandbox.as_deref()
                && !name.is_empty()
                && (name.len() > 63
                    || !name.as_bytes()[0].is_ascii_alphanumeric()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
            {
                return Err(invalid());
            }
            limit = limit.min(5000);
        }
        Ok((
            query.cluster,
            LogRequest {
                sandbox: query.sandbox.unwrap_or_default(),
                limit,
            },
        ))
    }
}

fn lifetime(expiry: Option<SystemTime>) -> Duration {
    // Leave headroom under standalone's 45s HTTP deadline. EventSource
    // reconnects on EOF. Cancel in-flight SSH even if the broker stalls.
    let max = Duration::from_secs(30);
    expiry.map_or(max, |at| {
        at.duration_since(SystemTime::now())
            .unwrap_or_default()
            .saturating_sub(Duration::from_secs(1))
            .min(max)
    })
}

/// Cluster streams replace the whole log every five seconds. Local streams
/// retain the daemon's initial snapshot and incremental entry events.
pub(crate) async fn network<const STANDALONE: bool>(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if method != Method::GET || headers.contains_key(header::UPGRADE) {
        return Err(ApiError::bad_request("Expected a network log GET"));
    }
    let (cluster, request) = NetworkQuery::parse(&uri)?;
    if let Some(cluster) = cluster {
        let duration = lifetime(app.auth.stream_expiry(&headers));
        if duration.is_zero() {
            return Err(ApiError::unauthenticated("Access token expiring"));
        }
        let deadline = tokio::time::sleep(duration);
        let log = Network::open(
            app.clone(),
            p.clone(),
            headers,
            &cluster,
            request.sandbox,
            request.limit,
        )
        .await?;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let events = stream::try_unfold((tick, log), |(mut tick, log)| async move {
            tick.tick().await;
            let snapshot = log.snapshot().await?;
            Ok::<_, ApiError>(Some((json_event("snapshot", &snapshot), (tick, log))))
        })
        .map(|event| event.unwrap_or_else(|e| error_event(&e)))
        .take_until(deadline)
        .boxed();
        return Ok(respond(&app, &p, events));
    }
    if STANDALONE {
        return Err(ApiError::bad_request("A cluster is required"));
    }
    let events = async {
        let mut c = app.backend.client(&p).await?;
        // Follow first, so nothing logged between the two calls is lost.
        let follow = c
            .policies
            .follow_log(LogRequest {
                sandbox: request.sandbox.clone(),
                limit: 0,
            })
            .await?
            .into_inner();
        let snapshot = c.policies.log(request).await?.into_inner();
        Ok::<_, ApiError>(
            stream::once(async move { json_event("snapshot", &snapshot) })
                .chain(grpc_events("entry", follow))
                .boxed(),
        )
    }
    .await
    .unwrap_or_else(failed);
    Ok(respond(&app, &p, events))
}

/// `GET /api/v1/stream/logs/{sandbox}`: what a sandbox logged, then live.
pub(crate) async fn logs(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path(crate::SandboxPath { sandbox }): Path<crate::SandboxPath>,
    Query(t): Query<Tail>,
) -> Response {
    let req = SandboxLogsRequest {
        sandbox,
        follow: true,
        since_unix_ms: 0,
        tail: t.tail.unwrap_or(2000).min(20_000),
    };
    let events = match app.backend.client(&p).await {
        Ok(mut c) => match c.sandboxes.logs(req).await {
            Ok(s) => grpc_events("entry", s.into_inner()),
            Err(s) => failed(s.into()),
        },
        Err(e) => failed(e),
    };
    respond(&app, &p, events)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn network_local_filters_and_stream_expiry() {
        for (query, name, limit) in [
            ("", "", 200),
            ("?sandbox=&limit=0", "", 0),
            ("?sandbox=Dev.box_2&limit=5001", "Dev.box_2", 5000),
            ("?sandbox=a-b&limit=4294967295", "a-b", 5000),
        ] {
            let uri = format!("/api/v1/stream/network{query}").parse().unwrap();
            let (cluster, request) = NetworkQuery::parse(&uri).unwrap();
            assert_eq!(cluster, None);
            assert_eq!(request.sandbox, name);
            assert_eq!(request.limit, limit);
        }
        assert_eq!(lifetime(None), Duration::from_secs(30));
        assert_eq!(lifetime(Some(SystemTime::now())), Duration::ZERO);
        let remaining = lifetime(Some(SystemTime::now() + Duration::from_secs(10)));
        assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(9));
    }
}
