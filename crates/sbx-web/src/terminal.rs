//! `GET /api/v1/terminal/{sandbox}` (WebSocket): a terminal in a sandbox,
//! bridged to sbxd's `Exec`. Binary frames are the terminal's bytes both
//! ways; text frames are small JSON control messages (see docs/web-api.md).
//! Closing the socket hangs the process up, as closing a terminal would.

use std::sync::Arc;

use axum::Extension;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query};
use axum::response::{IntoResponse, Response};
use futures::{SinkExt, StreamExt};
use sbx_proto::local::Client;
use sbx_proto::v1::exec_input::Input;
use sbx_proto::v1::exec_output::Output;
use sbx_proto::v1::{
    ExecInput, ExecStart, GetRequest, StartRequest, State as SbxState, WindowSize,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tracing::info;

use crate::AppState;
use crate::auth::Principal;
use crate::backend::{self, Call};
use crate::error::ApiError;

/// Largest frame accepted from the browser (a big paste).
const MAX_FRAME: usize = 1 << 20;
/// Terminal size bounds; anything outside is clamped.
const MAX_DIM: u32 = 1000;

#[derive(Debug, Deserialize)]
pub(crate) struct Params {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    cols: Option<u32>,
    #[serde(default)]
    rows: Option<u32>,
}

/// A control message from the browser.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Control {
    Resize { cols: u32, rows: u32 },
    Signal { signal: i32 },
    // A struct variant: serde checks unknown fields only on those.
    Eof {},
}

/// A control message to the browser.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Notice<'a> {
    Started { pid: u32 },
    Exit { code: i32, signal: i32 },
    Error { message: &'a str },
}

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols: cols.clamp(1, MAX_DIM),
        rows: rows.clamp(1, MAX_DIM),
    }
}

/// The exec input for one browser frame, or `None` to ignore it.
fn input_for(frame: Message) -> Option<Input> {
    match frame {
        Message::Binary(b) => Some(Input::Stdin(b.to_vec())),
        Message::Text(t) => match serde_json::from_str::<Control>(t.as_str()).ok()? {
            Control::Resize { cols, rows } => Some(Input::Resize(size(cols, rows))),
            // Only real signal numbers reach the process.
            Control::Signal { signal } if (1..=31).contains(&signal) => Some(Input::Signal(signal)),
            Control::Signal { .. } => None,
            Control::Eof {} => Some(Input::StdinEof(true)),
        },
        Message::Ping(_) | Message::Pong(_) | Message::Close(_) => None,
    }
}

fn notice(n: &Notice<'_>) -> Message {
    Message::Text(serde_json::to_string(n).unwrap_or_default().into())
}

pub(crate) async fn open(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path(crate::SandboxPath { sandbox }): Path<crate::SandboxPath>,
    Query(q): Query<Params>,
    ws: WebSocketUpgrade,
) -> Response {
    let attach = match q.mode.as_deref() {
        None | Some("attach") => true,
        Some("shell") => false,
        Some(other) => {
            return ApiError::bad_request(format!("mode must be attach or shell, not {other:?}"))
                .into_response();
        }
    };
    let call = Call {
        service: "Sandboxes",
        method: "Exec",
        mutates: true,
    };
    // Everything that can fail does so before the upgrade, as an HTTP error
    // the browser can show.
    let ready = async {
        let permit = app.backend.terminal_permit(&p)?;
        let global = app
            .terminals
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::exhausted("too many terminals are open; close one first"))?;
        let mut c = app.backend.client(&p).await?;
        let s = c.sandboxes.get(GetRequest { sandbox }).await?.into_inner();
        let s = if s.state() == SbxState::Running {
            s
        } else {
            // The same checks as a Start from the API (quotas, when hosted).
            let start = Call {
                service: "Sandboxes",
                method: "Start",
                mutates: true,
            };
            let mut req = StartRequest {
                sandbox: s.id.clone(),
            };
            let hold = app
                .backend
                .prepare(&p, start, &backend::Params::new(), &mut req)
                .await?;
            let started = c.sandboxes.start(req).await?.into_inner();
            drop(hold);
            started
        };
        Ok::<_, ApiError>((c, s.id, (permit, global)))
    }
    .await;
    let (c, id, guards) = match ready {
        Ok(r) => r,
        Err(e) => {
            app.backend.audit(&p, call, "", Err(&e));
            return e.into_response();
        }
    };
    app.backend.audit(&p, call, &id, Ok(()));
    info!(event = "web.terminal", principal = %p.id, sandbox = %id, attach);
    let start = ExecStart {
        sandbox: id,
        argv: Vec::new(),
        env: [("TERM".to_owned(), "xterm-256color".to_owned())].into(),
        cwd: String::new(),
        tty: true,
        size: Some(size(q.cols.unwrap_or(80), q.rows.unwrap_or(24))),
        user: String::new(),
        agent: attach,
        // sbxd names the session; it ignores what a client says.
        session: String::new(),
    };
    let shutdown = app.shutdown.clone();
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| async move {
            bridge(socket, c, start, shutdown).await;
            drop(guards);
        })
}

async fn bridge(
    socket: WebSocket,
    mut c: Client,
    start: ExecStart,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let (mut to_browser, mut from_browser) = socket.split();
    let (tx, rx) = mpsc::channel::<ExecInput>(64);
    let first = ExecInput {
        input: Some(Input::Start(start)),
    };
    if tx.send(first).await.is_err() {
        return;
    }
    let mut out = match c.sandboxes.exec(ReceiverStream::new(rx)).await {
        Ok(r) => r.into_inner(),
        Err(s) => {
            let e = ApiError::from(s);
            let _ = to_browser
                .send(notice(&Notice::Error {
                    message: &e.message,
                }))
                .await;
            let _ = to_browser.close().await;
            return;
        }
    };
    // Browser to process, until the browser goes away.
    let mut reader = tokio::spawn(async move {
        while let Some(Ok(frame)) = from_browser.next().await {
            if matches!(frame, Message::Close(_)) {
                break;
            }
            if let Some(input) = input_for(frame)
                && tx.send(ExecInput { input: Some(input) }).await.is_err()
            {
                break;
            }
        }
    });
    // Process to browser, until it exits, the browser leaves or we stop.
    loop {
        tokio::select! {
            m = out.message() => match m {
                Ok(Some(m)) => {
                    let frame = match m.output {
                        Some(Output::Stdout(b) | Output::Stderr(b)) => Message::Binary(b.into()),
                        Some(Output::Started(s)) => notice(&Notice::Started { pid: s.pid }),
                        Some(Output::Exited(e)) => {
                            let _ = to_browser
                                .send(notice(&Notice::Exit { code: e.code, signal: e.signal }))
                                .await;
                            break;
                        }
                        None => continue,
                    };
                    if to_browser.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(s) => {
                    let e = ApiError::from(s);
                    let _ = to_browser.send(notice(&Notice::Error { message: &e.message })).await;
                    break;
                }
            },
            _ = &mut reader => break,
            _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => break,
        }
    }
    reader.abort();
    // Dropping the exec stream is the hang-up: sbxd ends the session and
    // the guest sends the process group SIGHUP.
    drop(out);
    let _ = to_browser.close().await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn control_frames_become_exec_inputs() {
        assert_eq!(
            input_for(Message::Text(
                r#"{"type":"resize","cols":120,"rows":40}"#.into()
            )),
            Some(Input::Resize(WindowSize {
                cols: 120,
                rows: 40
            }))
        );
        assert_eq!(
            input_for(Message::Text(r#"{"type":"signal","signal":2}"#.into())),
            Some(Input::Signal(2))
        );
        assert_eq!(
            input_for(Message::Text(r#"{"type":"eof"}"#.into())),
            Some(Input::StdinEof(true))
        );
        assert_eq!(
            input_for(Message::Binary(b"ls\r".to_vec().into())),
            Some(Input::Stdin(b"ls\r".to_vec()))
        );
    }

    #[test]
    fn bad_control_frames_are_ignored() {
        for t in [
            r#"{"type":"signal","signal":0}"#,
            r#"{"type":"signal","signal":64}"#,
            r#"{"type":"resize","cols":1}"#,
            r#"{"type":"exec","argv":["sh"]}"#,
            r#"{"type":"eof","extra":1}"#,
            "not json",
        ] {
            assert_eq!(input_for(Message::Text(t.into())), None, "{t}");
        }
    }

    #[test]
    fn sizes_are_clamped() {
        assert_eq!(
            size(0, 99_999),
            WindowSize {
                cols: 1,
                rows: MAX_DIM
            }
        );
    }
}
