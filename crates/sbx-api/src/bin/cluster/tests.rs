//! In-memory certificates, TLS and HTTP. No listener, SSH or profile writes.
#![allow(clippy::unwrap_used)]

use super::*;
use axum::body::Body;
use http_body_util::BodyExt;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_rustls::TlsConnector;
use tower::ServiceExt;

const WS_NONCE: &str = "dGhlIHNhbXBsZSBub25jZQ=="; // RFC 6455 handshake example
const HOST: &str = "localhost:8443";
const ME: &str = "/api/v1/me";
const KUBE: &str = "/api/v1/kubernetes";
const TERMINAL: &str = "/api/v1/kubernetes/workbench/terminal/0123456789abcdef0123456789abcdef";

fn ca() -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let der = params.self_signed(&key).unwrap().der().clone();
    (der, Issuer::new(params, key))
}

fn client_cert(
    issuer: &Issuer<'_, KeyPair>,
    key: &KeyPair,
    serial: u64,
) -> CertificateDer<'static> {
    let mut params = CertificateParams::default();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.serial_number = Some(serial.into());
    params.signed_by(key, issuer).unwrap().der().clone()
}

fn connector(
    server: CertificateDer<'static>,
    identity: Option<(CertificateDer<'static>, &KeyPair)>,
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(server).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let config = match identity {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![cert],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn only_the_exact_verified_leaf_reaches_http() {
    let (root, issuer) = ca();
    let (_, foreign) = ca();
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap()
        .der()
        .clone();
    let key = KeyPair::generate().unwrap();
    let leaf = client_cert(&issuer, &key, 1);
    // Same issuer, subject and public key. Even a reissue must be re-pinned.
    let sibling = client_cert(&issuer, &key, 2);
    let untrusted = client_cert(&foreign, &key, 3);
    let pin = |cert| {
        tls::Pinned::new(
            server.clone(),
            server_key.serialize_der(),
            root.clone(),
            cert,
            None,
            false,
        )
    };
    assert!(pin(untrusted.clone()).is_err());
    assert!(
        tls::Pinned::new(
            server.clone(),
            key.serialize_der(),
            root.clone(),
            leaf.clone(),
            None,
            false,
        )
        .is_err()
    );
    let tls = pin(leaf.clone()).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    for identity in [None, Some((sibling, &key)), Some((untrusted, &key))] {
        let conn = connector(server.clone(), identity);
        let (a, b) = duplex(65536);
        let (accepted, _) = tokio::join!(tls.accept(a), conn.connect(name.clone(), b));
        assert!(accepted.is_err());
    }

    let conn = connector(server, Some((leaf, &key)));
    let (a, b) = duplex(65536);
    let (_server, app) = application(HOST, tls.identity.clone(), None).unwrap();
    let task = tokio::spawn(https(a, tls, app));
    let mut client = conn.connect(name, b).await.unwrap();
    client.write_all(b"GET /api/v1/me HTTP/1.1\r\nHost: localhost:8443\r\nX-Forwarded-User: admin\r\nCf-Access-Jwt-Assertion: invalid\r\nCookie: sbx_session=invalid\r\n\r\n").await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    task.await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "));
    let body: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        body,
        json!({"mode":"hosted","tenant":"t1","standalone":true,"admin":false,"version":env!("CARGO_PKG_VERSION")})
    );
}

fn test_tls() -> tls::Pinned {
    let (root, issuer) = ca();
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    tls::Pinned::new(
        server.der().clone(),
        server_key.serialize_der(),
        root,
        client_cert(&issuer, &KeyPair::generate().unwrap(), 1),
        None,
        false,
    )
    .unwrap()
}

fn request(method: &str, path: &str) -> http::request::Builder {
    http::Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST)
}

async fn send(app: &Router, request: http::request::Builder, body: &'static str) -> Response {
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn hosted_guard_and_allowlist() {
    let (_server, app) = application(HOST, test_tls().identity, None).unwrap();
    for path in ["/", ME, KUBE, TERMINAL, "/healthz"] {
        let spoof = request("GET", path)
            .header("x-forwarded-client-cert", "spoof")
            .header("cf-access-jwt-assertion", "spoof");
        assert_eq!(
            send(&app, spoof, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let app = app.layer(Extension(tls::Peer::Pinned));
    for path in ["/", ME, "/healthz"] {
        let r = send(&app, request("GET", path), "").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers().contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert!(r.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    }
    if std::env::var_os("SBX_KUBE_PROFILES").is_none() {
        let r = send(&app, request("GET", KUBE), "").await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"clusters":[]})
        );
    }
    let post = || request("POST", "/api/v1/kubernetes/workbench");
    for bad in [
        http::Request::get(ME).header(header::HOST, "other.example"),
        request("GET", ME).header(header::HOST, HOST),
        request("GET", TERMINAL),
        request("GET", TERMINAL).header(header::ORIGIN, "http://localhost:8443"),
        request("GET", "/healthz").header(header::ORIGIN, "https://other.example"),
        request("GET", "https://other.example/api/v1/me"),
        request("GET", ME).header(header::ORIGIN, "http://localhost:8443"),
        post(),
        post()
            .header("x-sbx-request", "1")
            .header(header::ORIGIN, "https://other.example"),
    ] {
        let r = send(&app, bad, "{}").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(r.headers().contains_key(header::STRICT_TRANSPORT_SECURITY));
    }
    for body in [
        r#"{"action":"list","tenant":"t2"}"#,
        r#"{"action":"list","available":2}"#,
        r#"{"action":"create","name":"box","requestId":"0123456789abcdef0123456789abcdef","policy":"agent-https"}"#,
        r#"{"action":"save","id":"0123456789abcdef0123456789abcdef","requestId":"0123456789abcdef0123456789abcdef","saveMode":"disk"}"#,
    ] {
        let valid_origin = post()
            .header("x-sbx-request", "1")
            .header(header::ORIGIN, "https://localhost:8443");
        assert_eq!(
            send(&app, valid_origin, body).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    for (method, path) in [
        ("POST", "/api/v1/rpc/Sandboxes/List"),
        ("POST", "/api/v1/session"),
        ("GET", "/api/v1/stream/stats"),
        ("GET", "/api/v1/terminal/x"),
        ("GET", "/api/v1/creations"),
        ("GET", "/api/v1/methods"),
        ("GET", "/api/v1/admin/tenants"),
        ("POST", "/api/v1/hosts/foo/gen/kubernetes/workbench"),
    ] {
        let r = send(
            &app,
            request(method, path).header("x-sbx-request", "1"),
            "{}",
        )
        .await;
        assert!(
            matches!(
                r.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{path}"
        );
    }
}

#[test]
fn authority_is_one_host() {
    let identity = test_tls().identity;
    for bad in [
        "",
        "*",
        "https://localhost",
        "host/path",
        "user@host",
        "a,b",
        "host:0",
        "host:65536",
    ] {
        assert!(application(bad, identity.clone(), None).is_err(), "{bad}");
    }
    assert!(application("workbench.example", identity, None).is_ok());
}

#[tokio::test]
async fn readiness_requires_a_successful_tenant_list() {
    let ready = list_ready("lab", async |p, cluster, body| {
        assert_eq!(p.tenant.as_deref(), Some("t1"));
        assert!(!p.admin);
        assert_eq!(cluster, "lab");
        assert_eq!(body, json!({"action":"list"}));
        Ok(json!({"sandboxes":[], "capacity":2, "policy":"deny-all",
            "template":"ubuntu-24.04", "retention":"workspace", "operations":[]}))
    })
    .await;
    assert!(ready);
    // Exhausting compute must not take the API out of service.
    let full = list_ready("lab", async |_, _, _| {
        let guests = ["a", "b"].map(|name| {
            json!({
                "id": name.repeat(32),
                "name":name, "template":"base", "state":"running",
                "createdAt":1, "policy":"deny-all", "saveMode":"disk"
            })
        });
        Ok(json!({
            "sandboxes":guests, "capacity":3, "available":0, "policy":"agent-https",
            "saveMode":"disk", "template":"ubuntu-24.04", "templates":["base"],
            "retention":"workspace", "operations":[]
        }))
    })
    .await;
    assert!(full);
    assert!(
        !list_ready("lab", async |_, _, _| Err(ApiError::unavailable(
            "SSH failed"
        )))
        .await
    );
    assert!(
        !list_ready("lab", async |_, _, _| Ok(
            json!({"clusters":[{"name":"lab"}]})
        ))
        .await
    );
}

#[tokio::test]
async fn readiness_cancels_a_stalled_list() {
    let stalled = list_ready("lab", async |_, _, _| std::future::pending().await);
    assert!(!timeout(Duration::from_secs(3), stalled).await.unwrap());
}

#[tokio::test]
async fn probes_never_serve_the_application() {
    let app = probes();
    for path in [
        "/",
        ME,
        KUBE,
        TERMINAL,
        "/api/v1/kubernetes/workbench",
        "/assets/main.js",
    ] {
        let r = send(
            &app,
            request("GET", path).header("X-Forwarded-Client-Cert", "spoof"),
            "",
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(
        send(&app, http::Request::get("/healthz"), "")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&app, http::Request::post("/readyz"), "")
            .await
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    if std::env::var_os("SBX_KUBE_PROFILES").is_none() {
        let r = send(&app, http::Request::get("/readyz"), "").await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    }
}

#[tokio::test]
async fn upgraded_socket_outlives_http_and_the_request_deadline() {
    use axum::extract::ws::{Message, WebSocketUpgrade};

    // Isolate the actual HTTP/1 transport from the broker. A 101 response
    // alone isn't proof that Hyper handed the socket to the handler.
    let (release, wait) = tokio::sync::watch::channel(false);
    let app = Router::new().route(
        TERMINAL,
        get(move |ws: WebSocketUpgrade| async move {
            ws.on_upgrade(move |mut socket| async move {
                let mut wait = wait;
                wait.changed().await.unwrap();
                socket.send(Message::Text("ready".into())).await.unwrap();
            })
        }),
    );
    let (a, mut b) = duplex(8192);
    let task = tokio::spawn(http(a, app, Duration::from_secs(2)));
    let request = format!(
        "GET {TERMINAL} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_NONCE}\r\n\r\n"
    );
    b.write_all(request.as_bytes()).await.unwrap();
    task.await.unwrap();
    release.send(true).unwrap();
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(2), b.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 101 "));
    assert!(bytes.ends_with(b"\x81\x05ready"));
}

#[tokio::test]
async fn rotating_the_projected_pin_revokes_access() {
    let dir = tempfile::tempdir().unwrap();
    let (root, issuer) = ca();
    let key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let client = KeyPair::generate().unwrap();
    let leaf = client_cert(&issuer, &client, 1);
    std::fs::write(dir.path().join("client.der"), &leaf).unwrap();
    std::fs::write(dir.path().join("client-ca.der"), &root).unwrap();
    let tls = tls::Pinned::new(
        server.der().clone(),
        key.serialize_der(),
        root,
        leaf,
        Some(dir.path().to_owned()),
        false,
    )
    .unwrap();
    assert!(tls.identity.still_valid().await);
    std::fs::write(
        dir.path().join("client.der"),
        client_cert(&issuer, &client, 2),
    )
    .unwrap();
    assert!(!tls.identity.still_valid().await);
}

#[path = "oauth_tests.rs"]
mod bearer;
