//! Opt-in, per-home lifecycle observer. Delivery never runs inside sbxd.
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{Json, Router, extract::State, http::StatusCode, middleware, routing::get};
use serde_json::{Value, json};
use tokio::{
    io::AsyncWriteExt,
    process::Command,
    time::{sleep, timeout},
};

#[derive(Debug, clap::Subcommand)]
pub enum HooksCmd {
    /// Read one HTTPS endpoint from stdin and enable delivery.
    Enable,
    /// Forget the endpoint.
    Disable,
    /// Show configuration without the secret path.
    Status,
    /// Observe sbxd in the foreground until interrupted.
    Run,
}

const LIMIT: u64 = 2048;
const INVALID: &str =
    "Use https://public.dns.name/path without credentials, port, query or fragment";

fn host(url: &str) -> Result<&str> {
    let (name, path) = url
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .context(INVALID)?;
    ensure!(
        url.len() <= LIMIT as usize
            && name.len() <= 253
            && name.contains('.')
            && name.split('.').all(|part| !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
            && name
                .rsplit('.')
                .next()
                .is_some_and(|t| t.len() >= 2 && t.bytes().all(|b| b.is_ascii_lowercase()))
            && ![".local", ".localhost", ".internal", ".home.arpa"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
            && !path.is_empty()
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b)),
        INVALID
    );
    Ok(name)
}

fn load(file: &Path) -> Result<Option<String>> {
    let input = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = input.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "hooks file must be private and owned by you"
    );
    let mut url = String::new();
    input.take(LIMIT + 1).read_to_string(&mut url)?;
    host(&url)?;
    Ok(Some(url))
}

fn save(file: &Path, url: Option<&str>) -> Result<()> {
    let Some(url) = url else {
        return match fs::remove_file(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => Ok(result?),
        };
    };
    host(url)?;
    let dir = file.parent().context("missing hooks directory")?;
    fs::DirBuilder::new().recursive(true).create(dir)?;
    let tmp = dir.join(format!(".hooks-{}", sbx_web::auth::random_hex(16)?));
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = out
        .write_all(url.as_bytes())
        .and_then(|_| out.sync_all())
        .and_then(|_| fs::rename(&tmp, file));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    Ok(result?)
}

fn status(file: &Path) -> Result<Value> {
    let url = load(file)?;
    Ok(json!({"enabled":url.is_some(), "host":url.as_deref().map(host).transpose()?}))
}

type Response = Result<Json<Value>, (StatusCode, Json<Value>)>;

async fn show(State(file): State<PathBuf>) -> Response {
    status(&file).map(Json).map_err(|_| storage_error())
}

fn storage_error() -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"message":"Check hooks configuration and file permissions"})),
    )
}

async fn configure(State(file): State<PathBuf>, Json(body): Json<Value>) -> Response {
    let url = match (body["enabled"].as_bool(), body["url"].as_str()) {
        (Some(true), Some(url)) if host(url).is_ok() => Some(url),
        (Some(false), None) => None,
        _ => return Err((StatusCode::BAD_REQUEST, Json(json!({"message":INVALID})))),
    };
    save(&file, url).map_err(|_| storage_error())?;
    show(State(file)).await
}

pub fn mount(server: sbx_web::Server, socket: &Path) -> sbx_web::Server {
    let routes = Router::new()
        .route("/api/v1/hooks", get(show).put(configure))
        .with_state(socket.with_file_name("hooks.url"))
        .route_layer(middleware::from_fn_with_state(
            server.state().clone(),
            sbx_web::require_principal,
        ));
    server.with_routes(routes)
}

pub async fn run(socket: PathBuf, cmd: HooksCmd) -> Result<i32> {
    let file = socket.with_file_name("hooks.url");
    match cmd {
        HooksCmd::Enable => {
            let mut input = String::new();
            std::io::stdin()
                .take(LIMIT + 3)
                .read_to_string(&mut input)?;
            ensure!(input.len() <= LIMIT as usize + 2, INVALID);
            save(&file, Some(input.trim_end_matches(['\r', '\n'])))?;
        }
        HooksCmd::Disable => save(&file, None)?,
        HooksCmd::Status => {}
        HooksCmd::Run => return observe(&socket, &file).await,
    }
    println!("{}", status(&file)?);
    Ok(0)
}

// Only route to public IPv4. Pin the validated answer through TLS negotiation.
fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
                | [168, 63, 129, 16]
        )
}

async fn post(url: &str, event: &Value) -> Result<()> {
    let name = host(url)?;
    let ip = tokio::net::lookup_host((name, 443))
        .await?
        .filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            _ => None,
        })
        .find(|ip| public(*ip))
        .context("no public IPv4 address")?;
    // Keep both path and payload out of argv. Disable curlrc, proxies and redirects.
    let mut child = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "--silent",
            "--proto",
            "=https",
            "--globoff",
            "--max-time",
            "5",
            "--connect-timeout",
            "2",
            "--resolve",
            &format!("{name}:443:{ip}"),
            "--header",
            "Content-Type: application/json",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let config = format!("url = \"{url}\"\ndata-raw = {}\n", json!(event.to_string()));
    child
        .stdin
        .take()
        .context("missing curl stdin")?
        .write_all(config.as_bytes())
        .await?;
    let output = child.wait_with_output().await?;
    check_response(output.status.success(), &output.stdout)
}

fn check_response(success: bool, code: &[u8]) -> Result<()> {
    ensure!(success, "HTTPS request failed");
    ensure!(
        matches!(code, [b'2', b'0'..=b'9', b'0'..=b'9']),
        "receiver rejected delivery"
    );
    Ok(())
}

type Snapshot = BTreeMap<String, i32>;

async fn snapshot(socket: &Path) -> Result<Snapshot> {
    let mut client = crate::connect(socket).await?;
    let list = client
        .sandboxes
        .list(sbx_proto::v1::ListRequest::default())
        .await?
        .into_inner();
    Ok(list
        .sandboxes
        .into_iter()
        .map(|s| (s.id, s.state))
        .collect())
}

fn changes(old: &Snapshot, new: &Snapshot) -> Vec<Value> {
    let mut events = Vec::new();
    for (id, state) in new {
        let current = crate::state_name(*state);
        if !old.contains_key(id) {
            events.push(json!({"event":"sandbox.created","id":id,"state":current}));
        }
        if old.get(id) != Some(state) && current != "created" && current != "unknown" {
            events.push(json!({"event":format!("sandbox.{current}"),"id":id,"state":current}));
        }
    }
    for id in old.keys().filter(|id| !new.contains_key(*id)) {
        events.push(json!({"event":"sandbox.removed","id":id}));
    }
    events
}

async fn deliver(limit: Duration, request: impl Future<Output = Result<()>>) -> Result<()> {
    timeout(limit, request)
        .await
        .context("delivery timed out")?
}

async fn observe(socket: &Path, file: &Path) -> Result<i32> {
    let mut previous = None;
    let mut endpoint = None;
    loop {
        let next = load(file)?;
        if next != endpoint {
            previous = None;
            endpoint = next;
        }
        if let Some(url) = &endpoint {
            match timeout(Duration::from_secs(4), snapshot(socket)).await {
                Ok(Ok(now)) => {
                    if let Some(old) = &previous {
                        for event in changes(old, &now) {
                            if load(file)? != endpoint {
                                break;
                            }
                            if let Err(error) =
                                deliver(Duration::from_secs(7), post(url, &event)).await
                            {
                                eprintln!("hooks: delivery failed: {error}");
                            }
                        }
                    }
                    previous = Some(now);
                }
                _ => eprintln!("hooks: cannot read sbxd snapshot"),
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sbx_proto::v1::State as Lifecycle;

    #[tokio::test]
    async fn route_requires_session_and_csrf() {
        use axum::{body::Body, http::Request};
        use sbx_web::{Authenticator, Guard, LocalBackend, LocalToken, Server};
        use std::sync::Arc;
        use tonic::codegen::Service;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sbxd.sock");
        let auth = Arc::new(LocalToken::generate().unwrap());
        let session = auth.exchange(auth.token()).unwrap();
        let server = Server::new(
            auth,
            Arc::new(LocalBackend::new(socket.clone())),
            Guard::new(["localhost".to_string()], false),
            "test",
        );
        let mut router = mount(server, &socket).router();
        for (authenticated, csrf, expected) in [
            (false, true, StatusCode::UNAUTHORIZED),
            (true, false, StatusCode::FORBIDDEN),
            (true, true, StatusCode::OK),
        ] {
            let mut request = Request::put("/api/v1/hooks")
                .header("host", "localhost")
                .header("content-type", "application/json");
            if authenticated {
                request = request.header("cookie", format!("sbx_session={session}"));
            }
            if csrf {
                request = request.header("x-sbx-request", "1");
            }
            let body = Body::from(r#"{"enabled":true,"url":"https://hooks.example.org/path"}"#);
            let response = router.call(request.body(body).unwrap()).await.unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(dir.path().join("hooks.url").exists(), expected.is_success());
        }
    }

    #[test]
    fn restrict_destinations_and_curl_syntax() {
        assert_eq!(
            host("https://hooks.example.org/a_b/c-1").unwrap(),
            "hooks.example.org"
        );
        for bad in [
            "http://example.org/a",
            "https://localhost/a",
            "https://127.1/a",
            "https://[::1]/a",
            "https://a.local/x",
            "https://a.org:443/x",
            "https://user@a.org/x",
            "https://a.org/x?token",
            "https://a.org/a#b",
            "https://a.org/a\nurl=x",
            "https://a.org/{a,b}",
            "https://a.org/a\\b",
            "https://a.org/a\"",
        ] {
            assert!(host(bad).is_err());
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "100.100.100.200",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.19.1.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(ip.parse().unwrap()));
        }
        assert!(public(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[tokio::test]
    async fn settings_are_opt_in_private_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hooks.url");
        assert_eq!(status(&file).unwrap()["enabled"], false);
        let put = |body| configure(State(file.clone()), Json(body));
        let result = put(json!({"enabled":true,"url":"https://hooks.example.org/private"}))
            .await
            .unwrap();
        assert_eq!(result.0, json!({"enabled":true,"host":"hooks.example.org"}));
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            put(json!({"enabled":true,"url":"http://localhost/"}))
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            load(&file).unwrap().unwrap(),
            "https://hooks.example.org/private"
        );
        let _ = put(json!({"enabled":false})).await.unwrap();
        assert!(!file.exists());
        std::os::unix::fs::symlink(dir.path(), &file).unwrap();
        assert!(load(&file).is_err());
    }

    #[test]
    fn diff_emits_only_observed_changes() {
        let first = Snapshot::from([("id".into(), Lifecycle::Running as i32)]);
        let second = Snapshot::from([("id".into(), Lifecycle::Stopped as i32)]);
        assert!(changes(&first, &first).is_empty());
        let added = changes(&Snapshot::new(), &first);
        assert_eq!(added[0]["event"], "sandbox.created");
        assert_eq!(added[1]["event"], "sandbox.running");
        assert_eq!(
            changes(&first, &second),
            vec![json!({"event":"sandbox.stopped","id":"id","state":"stopped"})]
        );
        assert_eq!(
            changes(&second, &Snapshot::new()),
            vec![json!({"event":"sandbox.removed","id":"id"})]
        );
    }

    #[tokio::test]
    async fn bounds_stalled_delivery_without_network() {
        let error = deliver(Duration::from_millis(1), std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "delivery timed out");
    }

    #[test]
    fn rejects_transport_failure_redirect_and_server_error() {
        assert!(check_response(true, b"204").is_ok());
        assert!(check_response(false, b"200").is_err());
        assert!(check_response(true, b"302").is_err());
        assert!(check_response(true, b"503").is_err());
    }
}
