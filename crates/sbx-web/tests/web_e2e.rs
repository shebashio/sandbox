//! The web API end to end: HTTP -> sbx-web -> sbxd (real API, unix socket)
//! -> fake driver and guest. Covers sign-in, the guards, unary calls,
//! a server-sent event stream and the terminal WebSocket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use futures::{SinkExt, StreamExt};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use sbx_driver::fake::FakeDriver;
use sbx_web::{ApiError, Backend, Fleet, Guard, LocalBackend, LocalToken, Mode, Principal, Server};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};
use tower::ServiceExt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Templates for tests: `base` is one prebuilt disk file; nothing is pulled.
#[derive(Debug)]
struct OneDisk(std::path::PathBuf);

#[async_trait::async_trait]
impl sbxd::templates::Templates for OneDisk {
    fn validate(&self, template: &str) -> sbxd::daemon::Result<()> {
        if template == "base" {
            Ok(())
        } else {
            Err(sbxd::daemon::Error::Invalid(format!(
                "unknown template {template:?}"
            )))
        }
    }

    async fn disk(&self, _: &str) -> sbxd::daemon::Result<sbxd::templates::TemplateDisk> {
        Ok(sbxd::templates::TemplateDisk {
            path: self.0.clone(),
            image: "sha256:test".into(),
        })
    }

    async fn state_disk(&self) -> sbxd::daemon::Result<std::path::PathBuf> {
        let state = self.0.with_file_name("state.img");
        std::fs::write(&state, b"state").unwrap();
        Ok(state)
    }
}

struct Harness {
    router: axum::Router,
    host: String,
    workspace: tempfile::TempDir,
    _home: tempfile::TempDir,
    stop_sbxd: Option<oneshot::Sender<()>>,
    sbxd: tokio::task::JoinHandle<anyhow::Result<()>>,
    listener: Option<tokio::net::TcpListener>,
    server: Option<Server>,
}

async fn harness() -> Harness {
    let home = tempfile::tempdir().unwrap();
    let paths = sbxd::paths::Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
        std::fs::write(asset, b"asset").unwrap();
    }
    let disk = paths.guest.join("base.img");
    std::fs::write(&disk, b"disk").unwrap();
    let secrets = Arc::new(sbxd::secrets::FileStore::new(paths.secrets_file.clone()));
    let daemon = Arc::new(
        sbxd::daemon::Daemon::new(
            paths.clone(),
            Arc::new(FakeDriver::new()),
            Arc::new(OneDisk(disk)),
        )
        .unwrap()
        .with_secret_store(secrets),
    );
    daemon.restore().await.unwrap();
    let sock = sbxd::bind_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let sbxd = tokio::spawn(sbxd::serve(daemon, sock, async {
        let _ = rx.await;
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Server::new(
        Arc::new(LocalToken::with_token(TOKEN.into())),
        Arc::new(LocalBackend::new(paths.socket.clone())),
        Guard::loopback(port),
        "test",
    );
    Harness {
        router: server.router(),
        host: format!("127.0.0.1:{port}"),
        workspace: tempfile::tempdir().unwrap(),
        _home: home,
        stop_sbxd: Some(tx),
        sbxd,
        listener: Some(listener),
        server: Some(server),
    }
}

impl Harness {
    async fn send(&self, req: Request<Body>) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    fn req(&self, method: &str, path: &str) -> http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &self.host)
    }

    async fn sign_in(&self) -> String {
        let (status, headers, _) = self
            .send(
                self.req("POST", "/api/v1/session")
                    .header("x-sbx-request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "token": TOKEN }).to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let set = headers[header::SET_COOKIE].to_str().unwrap();
        assert!(
            set.contains("HttpOnly") && set.contains("SameSite=Strict"),
            "{set}"
        );
        set.split(';').next().unwrap().to_owned()
    }

    async fn rpc(&self, cookie: &str, call: &str, body: Value) -> (StatusCode, Value) {
        self.rpc_at(cookie, "/api/v1", call, body).await
    }

    async fn rpc_at(
        &self,
        cookie: &str,
        prefix: &str,
        call: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, _, body) = self
            .send(
                self.req("POST", &format!("{prefix}/rpc/{call}"))
                    .header(header::COOKIE, cookie)
                    .header("x-sbx-request", "1")
                    .header(header::ORIGIN, format!("http://{}", self.host))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn shutdown(mut self) {
        let _ = self.stop_sbxd.take().unwrap().send(());
        self.sbxd.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn only_the_launch_token_signs_in() {
    let h = harness().await;
    let (status, _, _) = h
        .send(h.req("GET", "/api/v1/me").body(Body::empty()).unwrap())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, headers, _) = h
        .send(
            h.req("POST", "/api/v1/session")
                .header("x-sbx-request", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"wrong"}"#))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get(header::SET_COOKIE).is_none());

    let cookie = h.sign_in().await;
    let (status, headers, body) = h
        .send(
            h.req("GET", "/api/v1/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        me,
        json!({"mode": "local", "admin": false, "version": "test"})
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
    assert!(headers.contains_key("x-request-id"));
    h.shutdown().await;
}

#[tokio::test]
async fn the_guards_refuse_cross_site_requests() {
    let h = harness().await;
    let cookie = h.sign_in().await;
    // No CSRF header.
    let (status, _, _) = h
        .send(
            h.req("POST", "/api/v1/rpc/Sandboxes/List")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Another site's origin.
    let (status, _, _) = h
        .send(
            h.req("POST", "/api/v1/rpc/Sandboxes/List")
                .header(header::COOKIE, &cookie)
                .header("x-sbx-request", "1")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A rebound DNS name.
    let (status, _, _) = h
        .send(
            Request::builder()
                .uri("/api/v1/me")
                .header(header::HOST, "evil.example")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    h.shutdown().await;
}

#[tokio::test]
async fn sandboxes_and_secrets_over_json() {
    let h = harness().await;
    let cookie = h.sign_in().await;
    let ws = h.workspace.path().to_string_lossy().into_owned();

    let (status, s) = h
        .rpc(
            &cookie,
            "Sandboxes/Create",
            json!({"workspace": ws, "template": "base", "name": "demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(s["name"], "demo");
    assert_eq!(s["state"], "STATE_STOPPED");
    assert_eq!(s["cpus"], 2);

    let (status, list) = h.rpc(&cookie, "Sandboxes/List", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["sandboxes"].as_array().unwrap().len(), 1);

    let (status, matches) = h
        .rpc(
            &cookie,
            "Sandboxes/List",
            json!({"state":"STATE_STOPPED", "template":"base", "search":"DEM"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(matches["sandboxes"][0]["name"], "demo");
    for filter in [
        json!({"state":"STATE_RUNNING"}),
        json!({"policy":"no-such-policy"}),
        json!({"template":"claude"}),
    ] {
        let (status, empty) = h.rpc(&cookie, "Sandboxes/List", filter).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(empty, json!({}));
    }
    let (status, _) = h.rpc(&cookie, "Sandboxes/List", json!({"state":999})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, s) = h
        .rpc(&cookie, "Sandboxes/Start", json!({"sandbox": "demo"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(s["state"], "STATE_RUNNING");

    let (status, err) = h
        .rpc(&cookie, "Sandboxes/Get", json!({"sandbox": "nope"}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(err["code"], "NOT_FOUND");

    let (status, err) = h.rpc(&cookie, "Sandboxes/Get", json!({"sandbox": 5})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    let (status, _) = h.rpc(&cookie, "Sandboxes/Exec", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, r) = h
        .rpc(
            &cookie,
            "Secrets/Set",
            json!({"service": "anthropic", "value": "sk-ant-web-test"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, list) = h.rpc(&cookie, "Secrets/List", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list.to_string().contains("anthropic"));
    assert!(!list.to_string().contains("sk-ant-web-test"));

    let (status, info) = h.rpc(&cookie, "System/Info", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["driver"], "fake");

    let (status, s) = h
        .rpc(&cookie, "Sandboxes/Stop", json!({"sandbox": "demo"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    let (status, _) = h
        .rpc(&cookie, "Sandboxes/Remove", json!({"sandbox": "demo"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    h.shutdown().await;
}

#[tokio::test]
async fn stats_stream_sends_snapshots() {
    let h = harness().await;
    let cookie = h.sign_in().await;
    let resp = h
        .router
        .clone()
        .oneshot(
            h.req("GET", "/api/v1/stream/stats")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
    let mut body = resp.into_body();
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
    assert!(text.starts_with("event: snapshot\ndata: {"), "{text}");
    drop(body);
    h.shutdown().await;
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The next WebSocket message, or a failure after five seconds.
async fn next(sock: &mut Socket) -> tungstenite::Message {
    tokio::time::timeout(Duration::from_secs(5), sock.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_terminal_over_websocket() {
    let mut h = harness().await;
    let cookie = h.sign_in().await;
    let ws = h.workspace.path().to_string_lossy().into_owned();
    let (status, _) = h
        .rpc(
            &cookie,
            "Sandboxes/Create",
            json!({"workspace": ws, "template": "base", "name": "demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    check_terminal(&mut h, &cookie, "/api/v1").await;
    h.shutdown().await;
}

async fn check_terminal(h: &mut Harness, cookie: &str, prefix: &str) {
    let listener = h.listener.take().unwrap();
    let server = h.server.take().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let web = tokio::spawn(server.serve(listener, async {
        let _ = stopped.await;
    }));

    let url = format!(
        "ws://{}{prefix}/terminal/demo?mode=shell&cols=100&rows=30",
        h.host
    );
    // Without our Origin the upgrade is refused.
    let mut bad = url.as_str().into_client_request().unwrap();
    bad.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let err = tokio_tungstenite::connect_async(bad).await.unwrap_err();
    assert!(matches!(err, tungstenite::Error::Http(r) if r.status() == StatusCode::FORBIDDEN));

    let mut req = url.as_str().into_client_request().unwrap();
    req.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    req.headers_mut().insert(
        header::ORIGIN,
        format!("http://{}", h.host).parse().unwrap(),
    );
    let (mut sock, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    let started = next(&mut sock).await;
    assert_eq!(
        started.into_text().unwrap().as_str(),
        r#"{"type":"started","pid":1}"#
    );
    // The fake guest's banner: started as the agent user in a terminal.
    let banner = next(&mut sock).await.into_data();
    assert!(
        String::from_utf8_lossy(&banner).starts_with("fake-exec["),
        "{banner:?}"
    );

    sock.send(tungstenite::Message::Binary(b"hello".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next(&mut sock).await.into_data().as_ref(), b"hello");

    sock.send(tungstenite::Message::Text(r#"{"type":"eof"}"#.into()))
        .await
        .unwrap();
    let exit = next(&mut sock).await;
    assert_eq!(
        exit.into_text().unwrap().as_str(),
        r#"{"type":"exit","code":0,"signal":0}"#
    );

    let _ = stop.send(());
    web.await.unwrap().unwrap();
}

#[tokio::test]
async fn bulk_checks_selection_and_continues_after_failure() {
    let h = harness().await;
    let cookie = h.sign_in().await;
    let (status, s) = h
        .rpc(
            &cookie,
            "Sandboxes/Create",
            json!({"workspace": h.workspace.path(), "template": "base", "name": "demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    let id = &s["id"];
    let (status, _) = h
        .rpc(
            &cookie,
            "Sandboxes/Bulk",
            json!({"action":"start","ids":[id,id]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, result) = h
        .rpc(
            &cookie,
            "Sandboxes/Bulk",
            json!({"action":"start","ids":["000000000000",id]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["results"][0]["code"], "NOT_FOUND");
    assert_eq!(result["results"][1], json!({"id":id,"ok":true}));
    for action in ["stop", "checkpoint"] {
        let (status, result) = h
            .rpc(
                &cookie,
                "Sandboxes/Bulk",
                json!({"action":action,"ids":[id]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["results"][0], json!({"id":id,"ok":true}), "{action}");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn method_catalog_is_authenticated_and_matches_dispatch() {
    let h = harness().await;
    let request = || h.req("GET", "/api/v1/methods");
    let (status, _, _) = h.send(request().body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let cookie = h.sign_in().await;
    let (status, _, body) = h
        .send(
            request()
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let methods: Vec<Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(methods.len(), sbx_web::METHODS.len() + 1);
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "Bulk" && m["mutates"] == true)
    );
    for &(service, method, writes) in sbx_web::METHODS {
        assert!(
            methods.iter().any(|m| m["service"] == service
                && m["method"] == method
                && m["mutates"] == writes)
        );
    }
    let list = methods
        .iter()
        .find(|m| m["service"] == "Sandboxes" && m["method"] == "List")
        .unwrap();
    assert!(
        list["schema"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f[0] == "search" && f[1] == "string")
    );
    let error = sbx_web::query_local(Default::default(), "Sandboxes", "Remove", b"{}")
        .await
        .unwrap_err();
    assert_eq!(error.status, StatusCode::FORBIDDEN);
    h.shutdown().await;
}

#[tokio::test]
async fn history_stream_samples_one_sandbox() {
    let h = harness().await;
    let cookie = h.sign_in().await;
    let (status, sandbox) = h
        .rpc(
            &cookie,
            "Sandboxes/Create",
            json!({"workspace": h.workspace.path(), "template": "base", "name": "demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let response = h
        .router
        .clone()
        .oneshot(
            h.req("GET", "/api/v1/stream/history?sandbox=demo")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    for size in 1..=2 {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let text = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
        let data = text.strip_prefix("event: snapshot\ndata: ").unwrap();
        let window: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(window["sandboxId"], sandbox["id"]);
        assert_eq!(window["samples"].as_array().unwrap().len(), size);
        assert!(window["samples"][0]["network"].is_null());
    }
    drop(body);
    h.shutdown().await;
}

#[tokio::test]
async fn session_exchange_rejects_malformed_or_ambiguous_headers() {
    let h = harness().await;
    for (include_origin, name, value) in [
        (false, "origin", &b"\xff"[..]),
        (true, "origin", &b"https://other.example"[..]),
        (true, "x-sbx-request", &b"0"[..]),
    ] {
        let mut req = h
            .req("POST", "/api/v1/session")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-sbx-request", "1");
        if include_origin {
            req = req.header(header::ORIGIN, format!("http://{}", h.host));
        }
        let (status, headers, _) = h
            .send(
                req.header(name, value)
                    .body(Body::from(json!({"token": TOKEN}).to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!headers.contains_key(header::SET_COOKIE));
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn sessions_and_daemon_state_are_local_to_each_server() {
    let a = harness().await;
    let b = harness().await;
    let first = a.sign_in().await;
    let second = b.sign_in().await;
    let create = json!({"workspace": b.workspace.path(), "template": "base", "name": "private"});
    for invalid in [&first, &format!("sbx_session={TOKEN}")] {
        let (status, _) = b.rpc(invalid, "Sandboxes/Create", create.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        b.rpc(&second, "Sandboxes/List", json!({})).await,
        (StatusCode::OK, json!({}))
    );
    assert_eq!(
        b.rpc(&second, "Sandboxes/Create", create).await.0,
        StatusCode::OK
    );
    assert_eq!(
        a.rpc(&first, "Sandboxes/Get", json!({"sandbox":"private"}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[test]
fn local_auth_debug_omits_credentials() {
    use sbx_web::auth::Authenticator;
    let auth = LocalToken::with_token(TOKEN.into());
    let session = auth.exchange(TOKEN).unwrap();
    let debug = format!("{auth:?}");
    assert!(!debug.contains(TOKEN));
    assert!(!debug.contains(&session));
}

const SCOPE: &str = "/api/v1/hosts/lab/g2";

#[derive(Debug)]
struct TestFleet {
    lab: Arc<dyn Backend>,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl Fleet for TestFleet {
    async fn backend(&self, name: &str, generation: &str) -> Result<Arc<dyn Backend>, ApiError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match (name, generation) {
            ("lab", "g2") => Ok(self.lab.clone()),
            ("hosted", "g2") => Ok(Arc::new(Hosted)),
            _ => Err(ApiError::not_found("unknown registration")),
        }
    }
}

#[derive(Debug)]
struct Hosted;

#[async_trait::async_trait]
impl Backend for Hosted {
    fn mode(&self) -> Mode {
        Mode::Hosted
    }
    async fn client(&self, _: &Principal) -> Result<sbx_proto::local::Client, ApiError> {
        panic!("hosted client must never be used for scoped requests")
    }
    async fn ready(&self) -> bool {
        true
    }
}

fn attach_fleet(h: &mut Harness, lab: Arc<dyn Backend>) -> Arc<TestFleet> {
    let fleet = Arc::new(TestFleet {
        lab,
        calls: Default::default(),
    });
    let server = h.server.take().unwrap().with_fleet(fleet.clone());
    h.router = server.router();
    h.server = Some(server);
    fleet
}

#[tokio::test]
async fn fleet_requires_auth_and_local_mode_before_lookup() {
    let mut h = harness().await;
    let backend = h.server.as_ref().unwrap().state().backend.clone();
    let fleet = attach_fleet(&mut h, backend);
    let cookie = h.sign_in().await;
    for (method, suffix) in [
        ("POST", "rpc/Sandboxes/List"),
        ("GET", "stream/stats"),
        ("GET", "stream/logs/demo"),
        ("GET", "terminal/demo"),
    ] {
        let req = h
            .req(method, &format!("{SCOPE}/{suffix}"))
            .header("x-sbx-request", "1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(h.send(req).await.0, StatusCode::UNAUTHORIZED);
    }
    let req = h
        .req("POST", &format!("{SCOPE}/rpc/Sandboxes/List"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req).await.0, StatusCode::FORBIDDEN);
    let app = h.server.as_ref().unwrap().state();
    let hosted = Server::new(
        app.auth.clone(),
        Arc::new(Hosted),
        (*app.guard).clone(),
        "test",
    )
    .with_fleet(fleet.clone());
    let req = h
        .req("GET", &format!("{SCOPE}/stream/stats"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        hosted.router().oneshot(req).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(fleet.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    for (scope, expected) in [
        ("/api/v1/hosts/lab/g1", StatusCode::NOT_FOUND),
        ("/api/v1/hosts/missing/g2", StatusCode::NOT_FOUND),
        ("/api/v1/hosts/hosted/g2", StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            h.rpc_at(&cookie, scope, "Sandboxes/List", json!({}))
                .await
                .0,
            expected
        );
    }
    h.shutdown().await;
}

#[tokio::test]
async fn scoped_rpc_stream_and_terminal_use_only_the_selected_daemon() {
    let mut h = harness().await;
    let lab = harness().await;
    attach_fleet(&mut h, lab.server.as_ref().unwrap().state().backend.clone());
    let cookie = h.sign_in().await;
    for call in ["Secrets/Set", "Secrets/SetCustom", "Secrets/Remove"] {
        assert_eq!(
            h.rpc_at(&cookie, SCOPE, call, json!({})).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        h.rpc_at(&cookie, SCOPE, "Secrets/List", json!({})).await.0,
        StatusCode::OK
    );
    let (status, created) = h
        .rpc_at(
            &cookie,
            SCOPE,
            "Sandboxes/Create",
            json!({"workspace":lab.workspace.path(),"template":"base","name":"demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.rpc(&cookie, "Sandboxes/List", json!({})).await,
        (StatusCode::OK, json!({}))
    );
    let req = h
        .req("GET", &format!("{SCOPE}/stream/stats"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let response = h.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let snapshot: Value =
        serde_json::from_slice(frame.strip_prefix(b"event: snapshot\ndata: ").unwrap()).unwrap();
    assert_eq!(snapshot["sandboxes"][0]["id"], created["id"]);
    drop(body);
    check_terminal(&mut h, &cookie, SCOPE).await;
    h.shutdown().await;
    lab.shutdown().await;
}

impl Harness {
    async fn creation_request(
        &self,
        cookie: &str,
        path: &str,
        submit: Option<Value>,
    ) -> (StatusCode, Value) {
        let method = if submit.is_some() { "POST" } else { "GET" };
        let (status, _, bytes) = self
            .send(
                self.req(method, path)
                    .header(header::COOKIE, cookie)
                    .header("x-sbx-request", "1")
                    .header(header::ORIGIN, format!("http://{}", self.host))
                    .body(submit.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                    .unwrap(),
            )
            .await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn finished_creation(&self, cookie: &str, url: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (status, job) = self.creation_request(cookie, url, None).await;
                assert_eq!(status, StatusCode::OK);
                if job["stage"] == "Done" || job["stage"] == "Failed" {
                    return job;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn creation_outlives_submission_and_is_bound_to_the_selected_host() {
    let mut h = harness().await;
    let lab = harness().await;
    attach_fleet(&mut h, lab.server.as_ref().unwrap().state().backend.clone());
    let cookie = h.sign_in().await;
    let url = format!("{SCOPE}/creations");
    let req = json!({"workspace":lab.workspace.path(),"template":"base","name":"demo"});
    let (status, accepted) = h.creation_request(&cookie, &url, Some(req.clone())).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = accepted["id"].as_str().unwrap();
    // No request or progress subscriber owns the job. Check the daemon directly.
    let lab_cookie = lab.sign_in().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, vm) = lab
                .rpc(&lab_cookie, "Sandboxes/Get", json!({"sandbox":"demo"}))
                .await;
            if vm["state"] == "STATE_RUNNING" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let done = h.finished_creation(&cookie, &format!("{url}/{id}")).await;
    assert_eq!(done["stage"], "Done");
    assert_eq!(done["sandbox"]["state"], "STATE_RUNNING");
    assert_eq!(done["totalBytes"], 0);
    assert!(done["sandbox"].get("workspace").is_none());
    assert_eq!(h.creation_request(&cookie, &url, None).await.1["job"], done);
    assert_eq!(
        h.creation_request(&cookie, &format!("/api/v1/creations/{id}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.rpc_at(&cookie, SCOPE, "Sandboxes/Stop", json!({"sandbox":"demo"}))
            .await
            .0,
        StatusCode::OK
    );
    let (_, reuse) = h.creation_request(&cookie, &url, Some(req)).await;
    let done = h
        .finished_creation(&cookie, &format!("{url}/{}", reuse["id"].as_str().unwrap()))
        .await;
    assert_eq!(done["sandbox"]["reused"], true);
    assert_eq!(done["sandbox"]["state"], "STATE_STOPPED");
    h.shutdown().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn creation_enforces_browser_guards_and_retains_failures() {
    let h = harness().await;
    let url = "/api/v1/creations";
    assert_eq!(
        h.send(h.req("GET", url).body(Body::empty()).unwrap())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let cookie = h.sign_in().await;
    assert_eq!(
        h.send(
            h.req("POST", url)
                .header(header::COOKIE, &cookie)
                .body(Body::from("{}"))
                .unwrap()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.creation_request(&cookie, url, Some(json!({"unknown":true})))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (code, job) = h
        .creation_request(
            &cookie,
            url,
            Some(json!({"template":"invalid","workspace":h.workspace.path()})),
        )
        .await;
    assert_eq!(code, StatusCode::ACCEPTED);
    let failed = h
        .finished_creation(&cookie, &format!("{url}/{}", job["id"].as_str().unwrap()))
        .await;
    assert_eq!(failed["stage"], "Failed");
    assert!(failed["error"].as_str().unwrap().contains("template"));
    assert!(failed.get("sandbox").is_none());
    h.shutdown().await;
}

#[tokio::test]
async fn policy_rpcs_keep_daemon_and_fleet_scope_without_cluster() {
    let mut h = harness().await;
    let lab = harness().await;
    attach_fleet(&mut h, lab.server.as_ref().unwrap().state().backend.clone());
    let cookie = h.sign_in().await;
    for (scope, workspace) in [
        ("/api/v1", h.workspace.path()),
        (SCOPE, lab.workspace.path()),
    ] {
        let (status, _) = h
            .rpc_at(
                &cookie,
                scope,
                "Policies/Init",
                json!({"preset":"balanced"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, sandbox) = h
            .rpc_at(
                &cookie,
                scope,
                "Sandboxes/Create",
                json!({"workspace":workspace, "template":"base", "name":"demo"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let body = json!({
            "sandbox":"demo", "decision":"DECISION_DENY",
            "resources":["example.com:443", "*.example.org"]
        });
        let (status, _) = h
            .rpc_at(
                &cookie,
                scope,
                "Policies/AddRules?cluster=workbench",
                body.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, reply) = h.rpc_at(&cookie, scope, "Policies/AddRules", body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let reply: sbx_proto::v1::AddRulesResponse = serde_json::from_value(reply).unwrap();
        assert_eq!(reply.rules.len(), 2);
        assert!(
            reply
                .rules
                .iter()
                .all(|rule| rule.sandbox_id == sandbox["id"])
        );
        let target = json!({"sandbox":"demo"});
        let by_id = json!({"id":reply.rules[0].id});
        for (method, req) in [("Get", &target), ("RemoveRules", &by_id)] {
            let bad = format!("Policies/{method}?cluster=workbench");
            assert_eq!(
                h.rpc_at(&cookie, scope, &bad, req.clone()).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let (status, policy) = h.rpc_at(&cookie, scope, "Policies/Get", target).await;
        assert_eq!(status, StatusCode::OK);
        let policy: sbx_proto::v1::Policy = serde_json::from_value(policy).unwrap();
        assert!(reply.rules.iter().all(|rule| policy.rules.contains(rule)));
        let (status, removed) = h
            .rpc_at(&cookie, scope, "Policies/RemoveRules", by_id)
            .await;
        assert_eq!(status, StatusCode::OK, "{removed}");
        let removed: sbx_proto::v1::RemoveRulesResponse = serde_json::from_value(removed).unwrap();
        assert_eq!(removed.removed, reply.rules[..1]);
    }
    h.shutdown().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn network_local_snapshot_matches_log_and_fleet_refuses_cluster() {
    let mut h = harness().await;
    let lab = harness().await;
    attach_fleet(&mut h, lab.server.as_ref().unwrap().state().backend.clone());
    let cookie = h.sign_in().await;
    let (status, sandbox) = h
        .rpc_at(
            &cookie,
            SCOPE,
            "Sandboxes/Create",
            json!({"workspace":lab.workspace.path(), "template":"base", "name":"demo"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let id = sandbox["id"].as_str().unwrap();
    assert_eq!(
        h.rpc(&cookie, "Policies/Log", json!({"sandbox":id}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for (scope, selector, limit) in [
        ("/api/v1", "", 0),
        (SCOPE, id, 200),
        (SCOPE, "demo", 5001),
        (SCOPE, id, 0),
    ] {
        let (status, log) = h
            .rpc_at(
                &cookie,
                scope,
                "Policies/Log",
                json!({
                    "sandbox":selector, "limit":0
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let mut path = format!("{scope}/stream/network?limit={limit}");
        if !selector.is_empty() {
            path.push_str(&format!("&sandbox={selector}"));
        }
        let req = h
            .req("GET", &path)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let resp = h.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
        let mut body = resp.into_body();
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&frame).unwrap(),
            format!("event: snapshot\ndata: {log}\n\n")
        );
    }
    let req = h
        .req("GET", &format!("{SCOPE}/stream/network?cluster=workbench"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req).await.0, StatusCode::FORBIDDEN);
    h.shutdown().await;
    lab.shutdown().await;
}
