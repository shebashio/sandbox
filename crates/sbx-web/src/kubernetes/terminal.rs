//! Interactive sessions are separate from the one-shot JSON API. No terminal
//! bytes, relay diagnostics or authentication headers go to logs or audit.
use std::{future::Future, sync::Arc, time::Duration};

use axum::{
    Extension,
    extract::{
        Path, State,
        ws::{Message, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    response::Response,
};
use futures::{Sink, SinkExt, Stream, StreamExt};
use http::{HeaderMap, Uri, header};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    process::Child,
    time::{sleep, timeout},
};

use super::{Profile, authorize, check_http, invalid, profiles, transport, wire};
use crate::{ApiError, AppState, Call, Params, Principal, rpc};

const CALL: Call = Call {
    service: "Kubernetes",
    method: "terminal",
    mutates: true,
};
const MAX_LINE: usize = 8192;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const RECHECK: Duration = Duration::from_secs(5);
// The broker limits a PTY to 30 minutes. Allow setup and teardown, but
// never let a black-holed SSH connection hold a slot indefinitely.
const MAX_SESSION: Duration = Duration::from_secs(31 * 60);
const FAILED: &str = r#"{"error":"Kubernetes terminal unavailable"}"#;

async fn operator(p: &Principal, cluster: &str, id: &str) -> Result<Profile, ApiError> {
    if !profiles::valid_cluster(cluster) || !wire::valid_id(id) {
        return Err(invalid());
    }
    let visible = profiles::load(p).await?;
    authorize(&visible, cluster, CALL).cloned()
}

fn handshake(id: &str) -> String {
    // The ID is validated as exactly 32 lowercase hex digits before use.
    format!("{{\"action\":\"terminal\",\"id\":\"{id}\"}}\n")
}

/// Open a restricted terminal for an authenticated CLI principal. The first
/// request line is already written. The caller owns both pipes and must end
/// and reap the child when the terminal closes. Dropping it also kills it.
pub async fn terminal(p: &Principal, cluster: &str, id: &str) -> Result<Child, ApiError> {
    let profile = operator(p, cluster, id).await?;
    start(&profile, id).await
}

async fn start(profile: &Profile, id: &str) -> Result<Child, ApiError> {
    transport::start(transport::ssh(profile), handshake(id).as_bytes()).await
}

// The shared guard checks the allowlist. Also bind Origin to this exact
// authority and scheme, even when several loopback names are allowed.
fn same_origin(https: bool, headers: &HeaderMap) -> bool {
    let one = |key| {
        let mut values = headers.get_all(key).iter();
        let first = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(first)
    };
    let scheme = if https { "https://" } else { "http://" };
    matches!((one(header::HOST), one(header::ORIGIN)), (Some(host), Some(origin))
        if origin.strip_prefix(scheme).is_some_and(|v| host.eq_ignore_ascii_case(v)))
}

pub(crate) async fn open(
    State(app): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path((cluster, id)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    check_http(&app, &p, uri.query())?;
    if uri.authority().is_some() || !same_origin(app.guard.https(), &headers) {
        return Err(ApiError::forbidden(
            "Terminal requires a same-origin request",
        ));
    }
    if !profiles::valid_cluster(&cluster) || !wire::valid_id(&id) {
        return Err(invalid());
    }
    let ws = ws.map_err(|_| ApiError::bad_request("Expected a WebSocket upgrade"))?;
    let admission = async {
        let hold = app
            .backend
            .prepare(&p, CALL, &Params::new(), &mut ())
            .await?;
        let permit = app.backend.terminal_permit(&p)?;
        let global = app
            .terminals
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::exhausted("Too many terminals are open"))?;
        let profile = operator(&p, &cluster, &id).await?;
        Ok::<_, ApiError>((profile, (hold, permit, global)))
    }
    .await;
    rpc::audit(&app, &p, CALL, &cluster, admission.as_ref().map(|_| ()));
    let (profile, guards) = admission?;
    Ok(ws
        .max_message_size(MAX_LINE)
        .max_frame_size(MAX_LINE)
        .read_buffer_size(MAX_LINE)
        .write_buffer_size(MAX_LINE)
        .max_write_buffer_size(3 * MAX_LINE)
        .on_upgrade(move |socket| async move {
            let (mut sink, stream) = socket.split();
            let session = Session {
                app,
                p,
                headers,
                profile,
                id,
            };
            if session.run(stream, &mut sink).await.is_err() {
                let _ = timeout(
                    Duration::from_secs(1),
                    sink.send(Message::Text(FAILED.into())),
                )
                .await;
            }
            let _ = timeout(Duration::from_secs(1), sink.close()).await;
            drop(guards);
        }))
}

struct Session {
    app: Arc<AppState>,
    p: Principal,
    headers: HeaderMap,
    profile: Profile,
    id: String,
}

impl Session {
    async fn authorized(&self) -> bool {
        let check = async {
            let current = self.app.auth.authenticate(&self.headers).await?;
            Ok::<_, ApiError>(
                current == self.p
                    && operator(&current, &self.profile.name, &self.id).await? == self.profile,
            )
        };
        matches!(timeout(RECHECK, check).await, Ok(Ok(true)))
    }

    async fn revoked(&self) {
        loop {
            sleep(RECHECK).await;
            if !self.authorized().await {
                return;
            }
        }
    }

    async fn run(
        &self,
        stream: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
        sink: &mut (impl Sink<Message> + Unpin),
    ) -> Result<(), ()> {
        let mut shutdown = self.app.shutdown.clone();
        // Only spawn after a successful upgrade. A slow handshake must not
        // carry an old authorization into a new session.
        let mut child = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            child = async {
                if !self.authorized().await {
                    return Err(());
                }
                start(&self.profile, &self.id).await.map_err(|_| ())
            } => child?,
        };
        let stop = async {
            tokio::select! {
                _ = shutdown.wait_for(|stop| *stop) => Ok(()),
                _ = self.revoked() => Err(()),
                _ = sleep(MAX_SESSION) => Err(()),
            }
        };
        bridge(&mut child, stream, sink, stop).await
    }
}

// Independent pumps let revocation, shutdown and disconnect interrupt
// even a blocked write. No detached tasks can retain either pipe.
async fn bridge(
    child: &mut Child,
    stream: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    sink: &mut (impl Sink<Message> + Unpin),
    stop: impl Future<Output = Result<(), ()>>,
) -> Result<(), ()> {
    let stdin = child.stdin.take().ok_or(())?;
    let stdout = child.stdout.take().ok_or(())?;
    let result = tokio::select! {
        result = stop => result,
        result = input(stream, stdin) => result,
        result = output(stdout, sink) => result,
    };
    let _ = timeout(Duration::from_secs(2), child.kill()).await;
    result
}

// Validate standard padded base64 without ever materializing the raw PTY
// bytes. With padding the unused low bits of the final sextet must be zero.
fn valid_data(data: &str) -> bool {
    let payload = data.trim_end_matches('=');
    let padding = data.len() - payload.len();
    data.len().is_multiple_of(4)
        && padding <= 2
        && data.len() / 4 * 3 - padding <= 4096
        && payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && match padding {
            2 => payload.ends_with(['A', 'Q', 'g', 'w']),
            1 => payload.ends_with(|c| "AEIMQUYcgkosw048".contains(c)),
            _ => true,
        }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Input {
    Data { data: String },
    Resize { cols: u16, rows: u16 },
}

fn client_line(text: &str) -> Result<Vec<u8>, ()> {
    if text.len() > MAX_LINE || !text.trim_start().starts_with('{') {
        return Err(());
    }
    let frame: Input = serde_json::from_str(text).map_err(|_| ())?;
    match &frame {
        Input::Data { data } if valid_data(data) => {}
        Input::Resize {
            cols: 2..=500,
            rows: 2..=500,
        } => {}
        _ => return Err(()),
    }
    // Canonicalize first so whitespace in a frame cannot inject relay lines.
    let mut line = serde_json::to_vec(&frame).map_err(|_| ())?;
    line.push(b'\n');
    Ok(line)
}

async fn input(
    mut stream: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    mut stdin: impl AsyncWrite + Unpin,
) -> Result<(), ()> {
    loop {
        match timeout(Duration::from_secs(90), stream.next())
            .await
            .map_err(|_| ())?
        {
            Some(Ok(Message::Text(t))) => {
                let line = client_line(&t)?;
                timeout(WRITE_TIMEOUT, stdin.write_all(&line))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => return Ok(()),
            _ => return Err(()),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Output {
    Ready { ready: bool },
    Data { data: String },
    Exit { exit: i32 },
    Error { error: String },
}

async fn relay_line(reader: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> Result<Output, ()> {
    let mut line = Vec::new();
    reader
        .take(MAX_LINE as u64)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| ())?;
    if line.pop() != Some(b'\n') || line.contains(&b'\r') {
        return Err(());
    }
    let text = std::str::from_utf8(&line).map_err(|_| ())?;
    if !text.trim_start().starts_with('{') {
        return Err(());
    }
    serde_json::from_str(text).map_err(|_| ())
}

async fn send(sink: &mut (impl Sink<Message> + Unpin), frame: Message) -> Result<(), ()> {
    timeout(WRITE_TIMEOUT, sink.send(frame))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn output(
    stdout: impl AsyncRead + Unpin,
    sink: &mut (impl Sink<Message> + Unpin),
) -> Result<(), ()> {
    let mut reader = BufReader::new(stdout);
    let mut ready = false;
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.reset();
    loop {
        let frame = if !ready {
            timeout(Duration::from_secs(35), relay_line(&mut reader))
                .await
                .map_err(|_| ())??
        } else {
            let next = relay_line(&mut reader);
            tokio::pin!(next);
            loop {
                tokio::select! {
                    line = &mut next => break line?,
                    _ = ping.tick() => send(sink, Message::Ping(Default::default())).await?,
                }
            }
        };
        let done = match &frame {
            Output::Ready { ready: true } if !ready => {
                ready = true;
                false
            }
            Output::Data { data } if ready && valid_data(data) => false,
            Output::Exit { .. } if ready => true,
            // Never forward a broker diagnostic, even if it looks printable.
            _ => return Err(()),
        };
        send(
            sink,
            Message::Text(serde_json::to_string(&frame).map_err(|_| ())?.into()),
        )
        .await?;
        if done {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use futures::{future, stream};
    use serde_json::json;
    use tokio::process::Command;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn exact_client_frames() {
        assert_eq!(
            client_line(" {\n\"rows\":500,\"cols\":2}\n").unwrap(),
            b"{\"cols\":2,\"rows\":500}\n"
        );
        for data in ["", "AA==", "AP8=", "+/8A"] {
            let frame = json!({"data":data}).to_string();
            assert_eq!(
                client_line(&frame).unwrap(),
                format!("{frame}\n").as_bytes()
            );
        }
        let data =
            |suffix: &str| json!({"data":format!("{}{suffix}", "A".repeat(5460))}).to_string();
        assert!(client_line(&data("AA==")).is_ok()); // 4096 bytes
        assert!(client_line(&data("AAA=")).is_err()); // 4097, same encoded length
        for bad in [
            r#"{"data":"AB=="}"#,
            r#"{"data":"ABC="}"#,
            r#"{"data":"===="}"#,
            r#"{"data":"AA"}"#,
            r#"{"data":"____"}"#,
            r#"{"data":"AA==","data":"AA=="}"#,
            r#"{"cols":1,"rows":24}"#,
            r#"{"rows":501,"cols":80}"#,
            r#"{"rows":5}"#,
            r#"{"cols":80,"rows":24,"data":"AA=="}"#,
            r#"{"action":"terminal"}"#,
            r#"{"exit":1}"#,
            r#"["AA=="]"#,
            "[80,24]",
            "{}\n{}",
        ] {
            assert!(client_line(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn invalid_frames_are_never_forwarded() {
        let mut stdin = Vec::new();
        let binary = stream::iter([Ok(Message::Binary(b"raw".to_vec().into()))]);
        assert!(input(binary, &mut stdin).await.is_err());
        assert!(stdin.is_empty());
        for bad in [
            "{\"ready\":false}\n",
            "{\"ready\":true}",
            "{\"exit\":2}\n",
            "{\"data\":\"AA==\"}\n",
            "{\"error\":\"private diagnostic\"}\n",
            "{\"ready\":true,\"private\":true}\n",
            "[true]\n",
            &format!("{}{{\"ready\":true}}\n", " ".repeat(MAX_LINE)),
        ] {
            let mut sent = Vec::new();
            assert!(output(bad.as_bytes(), &mut sent).await.is_err());
            assert!(sent.is_empty());
        }
        for bad in [
            r#"{"data":"AB=="}"#,
            r#"{"exit":1.5}"#,
            r#"{"exit":1,"exit":2}"#,
            r#"{"ready":true}"#,
            r#"{"data":"AA==","exit":0}"#,
            &json!({"data":format!("{}AAA=", "A".repeat(5460))}).to_string(),
        ] {
            let mut sent = Vec::new();
            let line = format!("{{\"ready\":true}}\n{bad}\n");
            assert!(output(line.as_bytes(), &mut sent).await.is_err());
            assert_eq!(sent, [Message::Text(r#"{"ready":true}"#.into())]);
        }
    }

    #[tokio::test]
    async fn interactive_pipes_and_exit_without_ssh() {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear().args(["-c", r#"
            read -r first && [ "$first" = '{"action":"terminal","id":"0123456789abcdef0123456789abcdef"}' ] || exit 1
            printf '%s\n' '{"ready":true}'
            read -r size && [ "$size" = '{"cols":80,"rows":24}' ] || exit 1
            read -r bytes && printf '%s\n' "$bytes" '{"exit":7}'
        "#]);
        let mut child = transport::start(cmd, handshake(ID).as_bytes())
            .await
            .unwrap();
        let frames = stream::iter([
            Ok(Message::Text(r#"{"rows":24,"cols":80}"#.into())),
            Ok(Message::Text(r#"{"data":"AP8="}"#.into())),
        ])
        .chain(stream::pending());
        let mut sent = Vec::new();
        timeout(
            Duration::from_secs(3),
            bridge(&mut child, frames, &mut sent, future::pending()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            sent,
            [
                Message::Text(r#"{"ready":true}"#.into()),
                Message::Text(r#"{"data":"AP8="}"#.into()),
                Message::Text(r#"{"exit":7}"#.into()),
            ]
        );
        assert!(child.id().is_none());
    }

    #[tokio::test]
    async fn disconnect_and_revocation_reap_a_stalled_child() {
        for revoke in [true, false] {
            let mut cmd = Command::new("/bin/sleep");
            cmd.env_clear().arg("30");
            let mut child = transport::start(cmd, handshake(ID).as_bytes())
                .await
                .unwrap();
            let frames = stream::iter((!revoke).then_some(Ok(Message::Close(None))))
                .chain(stream::pending());
            let stop = async {
                if !revoke {
                    future::pending::<()>().await;
                }
                Err(())
            };
            let result = timeout(
                Duration::from_secs(3),
                bridge(&mut child, frames, &mut Vec::new(), stop),
            )
            .await
            .unwrap();
            assert_eq!(result.is_err(), revoke);
            assert!(child.id().is_none());
        }
    }

    #[tokio::test]
    async fn evicted_cookie_stops_an_existing_session() {
        use crate::{Authenticator, Guard, LocalBackend, LocalToken, Server};
        let auth = Arc::new(LocalToken::generate().unwrap());
        let cookie = auth.exchange(auth.token()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("sbx_session={cookie}").parse().unwrap(),
        );
        let server = Server::new(
            auth.clone(),
            Arc::new(LocalBackend::new("/unused".into())),
            Guard::loopback(8080),
            "test",
        );
        let session = Session {
            app: server.state().clone(),
            p: auth.authenticate(&headers).await.unwrap(),
            headers,
            profile: serde_json::from_value(json!({"name":"workbench","tenant":"local",
                "role":"operator","alias":"test","sshConfig":"/config"}))
            .unwrap(),
            id: ID.into(),
        };
        for _ in 0..64 {
            auth.exchange(auth.token()).unwrap();
        }
        assert!(auth.authenticate(&session.headers).await.is_err());
        assert!(!session.authorized().await);
    }

    #[test]
    fn viewer_cannot_open_a_terminal() {
        let viewer: Profile = serde_json::from_value(json!({"name":"workbench","tenant":"local",
            "role":"viewer","alias":"test","sshConfig":"/config"}))
        .unwrap();
        assert!(
            matches!(authorize(&[viewer], "workbench", CALL), Err(e) if e.status == http::StatusCode::FORBIDDEN)
        );
    }
}
