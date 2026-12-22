//! Loopback only. The ephemeral root is trusted by the test client alone.
//! No login keychain, Secret Service, SSH, daemon or Kubernetes access.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::kube::{Backend, Standard, terminal};
use axum::{
    Json, Router,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
    response::Redirect,
    routing::{get, post},
};
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer},
    server::TlsStream,
};

const ID: &str = "0123456789abcdef0123456789abcdef";

struct Https(TcpListener, TlsAcceptor);

impl axum::serve::Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = self.0.accept().await.unwrap();
            if let Ok(tls) = self.1.accept(stream).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

async fn serve(routes: impl FnOnce(String) -> Router) -> Result<(Client, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("https://{}", listener.local_addr()?);
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])?
        .self_signed(&key)?
        .der()
        .clone();
    let http = client()
        .tls_certs_only([reqwest::Certificate::from_der(&cert)?])
        .timeout(Duration::from_secs(5))
        .build()?;
    let tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    let app = routes(origin.clone());
    tokio::spawn(async move {
        axum::serve(Https(listener, TlsAcceptor::from(Arc::new(tls))), app)
            .await
            .unwrap();
    });
    Ok((http, origin))
}

fn login(origin: &str) -> Login {
    Login {
        origin: origin.into(),
        issuer: format!("{origin}/tenant"),
        client_id: "cli+public".into(),
        audience: "https://api.example/sbx".into(),
    }
}

fn check_headers(headers: &HeaderMap) {
    assert!(
        headers
            .get_all("authorization")
            .iter()
            .eq(["Bearer test.access.token"])
    );
    assert!(headers.get_all("x-sbx-request").iter().eq(["1"]));
    assert!(!headers.contains_key("origin") && !headers.contains_key("cookie"));
}

async fn manage(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    check_headers(&headers);
    match body["action"].as_str().unwrap() {
        "list" => Json(json!({"sandboxes":[{"id":ID, "name":"box", "state":"running"}]})),
        "stop" => {
            assert_eq!(body["id"], ID);
            assert!(super::super::valid_id(body["requestId"].as_str().unwrap()));
            Json(json!({"id":ID,"sandboxId":ID,"action":"stop","state":"succeeded"}))
        }
        _ => panic!("unexpected action"),
    }
}

#[tokio::test]
async fn device_grant_to_cluster_and_terminal_over_verified_tls() -> Result<()> {
    let polls = Arc::new(Mutex::new(Vec::new()));
    let calls = polls.clone();
    let (http, base) = serve(|base| {
        let issuer = format!("{base}/tenant");
        Router::new()
            .route("/.well-known/oauth-authorization-server/tenant", get(async move || Json(json!({
                "issuer":issuer, "device_authorization_endpoint":format!("{base}/device"),
                "token_endpoint":format!("{base}/token")
            }))))
            .route("/device", post(async |headers: HeaderMap, body: String| {
                assert!(!headers.contains_key("authorization"));
                assert_eq!(headers["content-type"], "application/x-www-form-urlencoded");
                assert_eq!(body, "client_id=cli%2Bpublic&audience=https%3A%2F%2Fapi.example%2Fsbx&scope=sbx%3Amanage");
                Json(json!({"device_code":"a&b", "user_code":"TEST-CODE",
                    "verification_uri":"https://example.invalid/verify", "interval":1,"expires_in":30}))
            }))
            .route("/token", post(move |headers: HeaderMap, body: String| {
                let calls = calls.clone();
                async move {
                    assert!(!headers.contains_key("authorization"));
                    assert_eq!(body, "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=a%26b&client_id=cli%2Bpublic");
                    let mut times = calls.lock().unwrap();
                    times.push(Instant::now());
                    match times.len() {
                        1 => (StatusCode::BAD_REQUEST, Json(json!({"error":"authorization_pending"}))),
                        2 => (StatusCode::BAD_REQUEST, Json(json!({"error":"slow_down"}))),
                        3 => (StatusCode::OK, Json(json!({"token_type":"Bearer","expires_in":300,
                            "access_token":"test.access.token","scope":"sbx:manage","refresh_token":"discard"}))),
                        _ => panic!("unexpected retry"),
                    }
                }
            }))
            .route(INDEX, get(async |headers: HeaderMap| {
                check_headers(&headers);
                Json(json!({"clusters":[{"name":"lab","role":"operator"}]}))
            }))
            .route("/api/v1/kubernetes/lab", post(manage))
            .route(&format!("{INDEX}/lab/terminal/{ID}"), get(async |headers: HeaderMap, ws: WebSocketUpgrade| {
                check_headers(&headers);
                ws.on_upgrade(async |mut socket| {
                    socket.send(Message::Text(r#"{"ready":true}"#.into())).await.unwrap();
                    let resize = socket.recv().await.unwrap().unwrap().into_text().unwrap();
                    assert!(serde_json::from_str::<Value>(&resize).unwrap()["cols"].is_number());
                    let input = socket.recv().await.unwrap().unwrap().into_text().unwrap();
                    assert_eq!(input, r#"{"data":"aWQK"}"#);
                    for text in [r#"{"data":"b2sK"}"#, r#"{"exit":31}"#] {
                        socket.send(Message::Text(text.into())).await.unwrap();
                    }
                })
            }))
    }).await?;
    let session = login(&base)
        .authenticate(http.clone(), "lab".into())
        .await?;
    {
        let times = polls.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(times[1].duration_since(times[0]) >= Duration::from_secs(1));
        assert!(times[2].duration_since(times[1]) >= Duration::from_secs(6));
    }
    let bytes = serde_json::to_vec(&session.credential)?;
    assert!(!String::from_utf8_lossy(&bytes).contains("discard"));
    let session = Session::new(http, serde_json::from_slice(&bytes)?)?;
    assert!(!format!("{session:?}").contains("test.access.token"));
    assert!(session.invoke("other", json!({})).await.is_err());
    assert!(session.terminal("lab", "../bad").await.is_err());
    let socket = session.terminal("lab", ID).await?;
    let mut stdout = Vec::new();
    let exit = tokio::time::timeout(
        Duration::from_secs(5),
        terminal::websocket(socket, || Ok(&b"id\n"[..]), &mut stdout, false, None),
    )
    .await??;
    assert_eq!(exit, 31);
    assert_eq!(stdout, b"ok\n");
    let backend = Backend::OAuth(session);
    assert!(backend.select(Some("other".into())).is_err());
    let cluster = backend.select(None)?;
    assert_eq!(cluster, "lab");
    assert_eq!(
        Standard::Stop("box".into()).run(cluster, &backend).await?,
        0
    );
    Ok(())
}

fn credential(origin: String) -> Credential {
    Credential {
        origin,
        cluster: "lab".into(),
        access_token: "test.access.token".into(),
        expires_at: crate::unix_now() + 60,
    }
}

#[tokio::test]
async fn rejects_redirects_issuer_mismatch_and_server_diagnostics() -> Result<()> {
    let (http, base) = serve(|_| Router::new()
        .route("/.well-known/oauth-authorization-server/tenant", get(async || Json(json!({
            "issuer":"https://different.invalid", "device_authorization_endpoint":"https://example.invalid/device",
            "token_endpoint":"https://example.invalid/token"
        }))))
        .route(INDEX, get(async || Redirect::temporary("/trap")))
        .route("/trap", get(async || Json(json!({"clusters":[]}))))
        .route("/api/v1/kubernetes/lab", post(async || (StatusCode::UNAUTHORIZED, "test.access.token"))))
        .await?;
    assert!(
        login(&base)
            .discover(&http)
            .await
            .unwrap_err()
            .to_string()
            .contains("mismatch")
    );
    let session = Session::new(http, credential(base))?;
    assert_eq!(
        session.clusters().await.unwrap_err().status,
        StatusCode::TEMPORARY_REDIRECT
    );
    let error = session
        .invoke("lab", json!({"action":"list"}))
        .await
        .unwrap_err();
    assert_eq!(error.status, StatusCode::UNAUTHORIZED);
    assert!(!error.message.contains("test.access.token"));
    Ok(())
}

#[test]
fn rejects_untrusted_targets_malformed_or_expired_credentials() -> Result<()> {
    for bad in [
        "http://sbx",
        "https:///sbx",
        "https://user@sbx",
        "https://sbx?x",
        "https://sbx/#",
        "https://sbx/path",
        "https://sbx/..",
        "https://sbx\\other",
        "https://sbx\n",
        "https://sbx:0",
        "https://sbx%2Einvalid",
    ] {
        assert!(origin(bad).is_err(), "{bad:?}");
    }
    let base = origin("https://SBX.example:8443/")?;
    assert_eq!(base, "https://sbx.example:8443");
    let http = client().build()?;
    let mut expired = credential(base.clone());
    expired.expires_at = crate::unix_now();
    assert!(Session::new(http.clone(), expired).is_err());
    let mut excessive = credential(base.clone());
    excessive.expires_at = crate::unix_now() + 3600;
    assert!(Session::new(http.clone(), excessive).is_err());
    let mut invalid = credential(base);
    invalid.access_token = "secret\r\nKey: header".into();
    assert!(Session::new(http, invalid).is_err());
    Ok(())
}

#[tokio::test]
async fn denied_expired_or_wrong_scope_grants_never_reach_the_api() -> Result<()> {
    let (http, base) = serve(|_| {
        Router::new()
            .route(
                "/denied",
                post(async || {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error":"access_denied","error_description":"private"})),
                    )
                }),
            )
            .route(
                "/expired",
                post(async || {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error":"expired_token"})),
                    )
                }),
            )
            .route(
                "/scope",
                post(async || {
                    Json(json!({"token_type":"Bearer",
                "access_token":"private","scope":"wrong","expires_in":60}))
                }),
            )
    })
    .await?;
    for (path, reason) in [
        ("denied", "denied"),
        ("expired", "expired"),
        ("scope", "sbx:manage"),
    ] {
        let device = Device {
            device_code: "private".into(),
            user_code: "TEST".into(),
            verification_uri: base.clone(),
            expires_in: 60,
            interval: Some(1),
        };
        let attempt = login(&base);
        let url = https(&format!("{base}/{path}"))?;
        let result =
            tokio::time::timeout(Duration::from_secs(4), attempt.poll(&http, url, device)).await?;
        let message = result.err().context("unexpected token")?.to_string();
        assert!(message.contains(reason) && !message.contains("private"));
    }
    Ok(())
}

async fn run_policy(backend: &Backend, args: &[&str]) -> Result<String> {
    use clap::Parser;
    #[derive(Parser)]
    struct Args {
        #[command(subcommand)]
        cmd: crate::policy::PolicyCmd,
    }
    let args = Args::try_parse_from(std::iter::once("policy").chain(args.iter().copied()))?;
    args.cmd
        .cluster_output(&backend.select(None)?, backend)
        .await
}

#[tokio::test]
async fn policy_uses_authenticated_rpc_and_single_atomic_replacement() -> Result<()> {
    const RULE: &str = "abcdabcdabcdabcdabcdabcdabcdabcd";
    const EDITED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let inherited = json!({"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","origin":"default",
        "policy":"agent-https","resource":"example.com:443","decision":"DECISION_ALLOW"});
    let deny = json!({"id":RULE, "sandboxId":ID, "sandboxName":"box", "origin":"added",
        "decision":"DECISION_DENY","resource":"example.com"});
    let allow = json!({"id":EDITED, "sandboxId":ID, "sandboxName":"box", "origin":"added",
        "decision":"DECISION_ALLOW","resource":"new.example.com"});
    let snapshot = json!({"name":"agent-https","builtin":true,"rules":[inherited,deny]});
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from([
        json!({"rules":[deny]}),
        snapshot.clone(),
        snapshot,
        json!({"rules":[allow]}),
        json!({"removed":[allow]}),
        json!({"removed":[deny]}),
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    let (http, base) = serve(|_| {
        Router::new()
            .route("/api/v1/kubernetes/lab", post(manage))
            .route(
                "/api/v1/rpc/Policies/{method}",
                post(
                    move |headers: HeaderMap, uri: axum::http::Uri, Json(body): Json<Value>| {
                        check_headers(&headers);
                        seen.lock().unwrap().push((uri.to_string(), body));
                        let reply = replies.lock().unwrap().pop_front().unwrap();
                        async move { Json(reply) }
                    },
                ),
            )
    })
    .await?;
    let session = Session::new(http, credential(base))?;
    assert!(
        session
            .policy("other", "Get", json!({}), None)
            .await
            .is_err()
    );
    let backend = Backend::OAuth(session);
    let qualified = format!("kube:lab:{ID}");
    let blocked = run_policy(
        &backend,
        &["deny", "network", "--sandbox", "box", "example.com:443"],
    )
    .await?;
    assert!(blocked.contains(&format!("{RULE} deny example.com")));
    let table = run_policy(&backend, &["ls", &qualified]).await?;
    assert!(table.contains("policy agent-https (overridden)") && table.contains("sandbox box"));
    let doc: Value = serde_json::from_str(&run_policy(&backend, &["ls", ID, "--json"]).await?)?;
    assert_eq!(doc["policy"], "agent-https");
    assert_eq!(doc["rules"][0]["origin"], "default");
    assert_eq!(doc["rules"][1]["sandbox_id"], ID);
    assert_eq!(doc["rules"][1]["decision"], "deny");
    let changed = run_policy(
        &backend,
        &[
            "allow",
            "network",
            "--sandbox",
            "box",
            "new.example.com",
            "--replace-id",
            RULE,
        ],
    )
    .await?;
    assert!(changed.contains(&format!("{EDITED} allow new.example.com")));
    let removed = run_policy(
        &backend,
        &["rm", "network", "--sandbox", "box", "--id", EDITED],
    )
    .await?;
    assert!(removed.starts_with(&format!("removed {EDITED}")));
    run_policy(
        &backend,
        &[
            "rm",
            "network",
            "--sandbox",
            "box",
            "--resource",
            "example.com",
        ],
    )
    .await?;
    let rpc = |m: &str| format!("/api/v1/rpc/Policies/{m}?cluster=lab");
    assert_eq!(
        *calls.lock().unwrap(),
        [
            (
                rpc("AddRules"),
                json!({"sandbox":ID, "decision":"DECISION_DENY","resources":["example.com"]})
            ),
            (rpc("Get"), json!({"sandbox":ID})),
            (rpc("Get"), json!({"sandbox":ID})),
            (
                format!("{}&replaceId={RULE}", rpc("AddRules")),
                json!({"sandbox":ID, "decision":"DECISION_ALLOW","resources":["new.example.com"]})
            ),
            (rpc("RemoveRules"), json!({"sandbox":ID, "id":EDITED})),
            (
                rpc("RemoveRules"),
                json!({"sandbox":ID, "resource":"example.com"})
            ),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn policy_rejects_cross_sandbox_data_and_never_retries_denied_or_stale_writes() -> Result<()>
{
    let writes = Arc::new(Mutex::new(0));
    let seen = writes.clone();
    let (http, base) = serve(|_| {
        let other = json!({
            "name":"deny-all", "builtin":true, "rules":[{"id":ID,"resource":"example.com",
            "origin":"added","decision":"DECISION_ALLOW","sandboxName":"box",
            "sandboxId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
        });
        Router::new()
            .route("/api/v1/kubernetes/lab", post(manage))
            .route("/api/v1/rpc/Policies/Get", post(async move || Json(other)))
            .route(
                "/api/v1/rpc/Policies/AddRules",
                post(move || {
                    let mut n = seen.lock().unwrap();
                    let status = [
                        StatusCode::FORBIDDEN,
                        StatusCode::NOT_FOUND,
                        StatusCode::CONFLICT,
                        StatusCode::PRECONDITION_FAILED,
                        StatusCode::SERVICE_UNAVAILABLE,
                    ][*n];
                    *n += 1;
                    async move { (status, "private diagnostic") }
                }),
            )
    })
    .await?;
    let backend = Backend::OAuth(Session::new(http, credential(base))?);
    let error = run_policy(&backend, &["ls", "box", "--json"])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("invalid response"));
    let mut args = vec!["allow", "network", "--sandbox", "box", "example.com"];
    let denied = run_policy(&backend, &args).await.unwrap_err().to_string();
    assert!(denied.contains("PERMISSION_DENIED") && !denied.contains("private"));
    args.extend(["--replace-id", ID]);
    for expected in [
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "FAILED_PRECONDITION",
        "Could not confirm",
    ] {
        let error = run_policy(&backend, &args).await.unwrap_err().to_string();
        assert!(
            error.contains(expected) && !error.contains("private"),
            "{error}"
        );
    }
    assert_eq!(*writes.lock().unwrap(), 5);
    Ok(())
}
