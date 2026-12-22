//! The authenticated transport has already sent the terminal request. Everything
//! after that is a JSON frame per relay line or authenticated WebSocket message.
use std::io::{self, IsTerminal};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use futures::{SinkExt, StreamExt};
use sbx_proto::v1::{ExecInput, ExecOutput, exec_input::Input, exec_output::Output};
use sbx_web::Principal;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    signal::unix::{SignalKind, signal},
    time::timeout,
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use crate::exec::RawMode;

const MAX_DATA: usize = 4096;
const INVALID: &str = "invalid Kubernetes terminal response";

pub(super) fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

// Reuse the existing SBX exec protobuf JSON codec for standard padded base64.
// Only the field names differ between the two terminal protocols.
fn data_frame(bytes: &[u8]) -> Result<Value> {
    ensure!(
        (1..=MAX_DATA).contains(&bytes.len()),
        "invalid terminal input length"
    );
    let msg = ExecInput {
        input: Some(Input::Stdin(bytes.to_vec())),
    };
    let mut encoded = serde_json::to_value(msg)?;
    Ok(json!({"data": encoded["stdin"].take()}))
}

fn decode(data: String) -> Result<Vec<u8>> {
    ensure!(
        !data.is_empty()
            && data.len().is_multiple_of(4)
            && data.len() <= MAX_DATA.div_ceil(3) * 4
            && !data.contains(['-', '_']),
        INVALID
    );
    let msg: ExecOutput =
        serde_json::from_value(json!({"stdout":data})).map_err(|_| anyhow::anyhow!(INVALID))?;
    match msg.output {
        Some(Output::Stdout(bytes)) if bytes.len() <= MAX_DATA => Ok(bytes),
        _ => bail!(INVALID),
    }
}

fn resize((cols, rows): (u16, u16)) -> Value {
    json!({"cols":cols.clamp(2, 500), "rows":rows.clamp(2, 500)})
}

async fn send(writer: &mut (impl AsyncWrite + Unpin), frame: Value) -> Result<()> {
    let mut line = serde_json::to_vec(&frame)?;
    line.push(b'\n');
    timeout(Duration::from_secs(10), writer.write_all(&line))
        .await
        .context("terminal write timed out")??;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Frame {
    Ready(bool),
    Data(String),
    Exit(i32),
    Error(String),
}

async fn receive(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Frame> {
    let mut line = Vec::new();
    reader.take(8192).read_until(b'\n', &mut line).await?;
    ensure!(
        !line.is_empty(),
        "terminal disconnected without an exit status"
    );
    ensure!(line.pop() == Some(b'\n') && !line.contains(&b'\r'), INVALID);
    parse_frame(&line)
}

fn parse_frame(bytes: &[u8]) -> Result<Frame> {
    match serde_json::from_slice(bytes) {
        Ok(Frame::Error(message)) => bail!("Kubernetes terminal: {}", super::safe(&message, false)),
        Ok(frame) => Ok(frame),
        Err(_) => bail!(INVALID),
    }
}

async fn output(
    mut next: impl AsyncFnMut() -> Result<Frame>,
    mut local: impl AsyncWrite + Unpin,
) -> Result<i32> {
    loop {
        match next().await? {
            Frame::Data(data) => {
                local.write_all(&decode(data)?).await?;
                local.flush().await?;
            }
            Frame::Exit(code) => return Ok(i32::from(u8::try_from(code).unwrap_or(1))),
            _ => bail!(INVALID),
        }
    }
}

async fn input(
    mut write: impl AsyncFnMut(Value) -> Result<()>,
    mut local: impl AsyncRead + Unpin,
    agent: Option<&str>,
) -> Result<i32> {
    let mut winch = signal(SignalKind::window_change())?;
    write(resize(crossterm::terminal::size().unwrap_or((80, 24)))).await?;
    // Only fixed, explicit run templates can inject a command into the shell.
    if let Some(name) = agent {
        let command: &[u8] = match name {
            "claude" => b"exec claude\r",
            "codex" => b"exec codex\r",
            "gemini" => b"exec gemini\r",
            _ => bail!("unsupported agent"),
        };
        write(data_frame(command)?).await?;
    }
    let mut buf = [0; MAX_DATA];
    let mut eof = false;
    loop {
        tokio::select! {
            Some(()) = winch.recv() => {
                if let Ok(size) = crossterm::terminal::size() {
                    write(resize(size)).await?;
                }
            }
            count = local.read(&mut buf), if !eof => {
                let count = count?;
                if count == 0 {
                    // EOF on a pipe is the equivalent of Ctrl-D at the PTY.
                    write(data_frame(b"\x04")?).await?;
                    eof = true;
                } else {
                    write(data_frame(&buf[..count])?).await?;
                }
            }
            else => bail!("terminal input closed"),
        }
    }
}

// As in local exec, keep blocking stdin off Tokio's worker pool. Otherwise
// the runtime waits for another keystroke after the remote shell has exited.
fn stdin_stream() -> io::Result<tokio::net::UnixStream> {
    let (read, mut write) = std::os::unix::net::UnixStream::pair()?;
    read.set_nonblocking(true)?;
    let stream = tokio::net::UnixStream::from_std(read)?;
    std::thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut write);
    })?;
    Ok(stream)
}

async fn session<R: AsyncRead + Unpin>(
    reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin,
    stdin: impl FnOnce() -> io::Result<R>,
    stdout: impl AsyncWrite + Unpin,
    raw: bool,
    agent: Option<&str>,
) -> Result<i32> {
    let mut reader = BufReader::new(reader);
    let mut writer = writer;
    drive(
        async || receive(&mut reader).await,
        async |frame| send(&mut writer, frame).await,
        stdin,
        stdout,
        raw,
        agent,
    )
    .await
}

async fn drive<R: AsyncRead + Unpin>(
    mut next: impl AsyncFnMut() -> Result<Frame>,
    write: impl AsyncFnMut(Value) -> Result<()>,
    stdin: impl FnOnce() -> io::Result<R>,
    stdout: impl AsyncWrite + Unpin,
    raw: bool,
    agent: Option<&str>,
) -> Result<i32> {
    let first = timeout(Duration::from_secs(35), next())
        .await
        .context("terminal readiness timed out")??;
    ensure!(matches!(first, Frame::Ready(true)), INVALID);
    let _raw = raw.then(RawMode::enable).transpose()?;
    let stdin = stdin()?;
    // Keep reads live even if the remote PTY stops accepting input.
    tokio::select! {
        result = output(next, stdout) => result,
        result = input(write, stdin, agent) => result,
    }
}

pub(super) async fn websocket<R: AsyncRead + Unpin>(
    socket: WebSocketStream<reqwest::Upgraded>,
    stdin: impl FnOnce() -> io::Result<R>,
    stdout: impl AsyncWrite + Unpin,
    raw: bool,
    agent: Option<&str>,
) -> Result<i32> {
    let (mut sink, mut stream) = socket.split();
    let next = async || loop {
        match stream.next().await {
            Some(Ok(Message::Text(text))) => return parse_frame(text.as_bytes()),
            // Tungstenite handles pong replies while reading.
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => bail!("terminal disconnected without an exit status"),
        }
    };
    let write = async |frame: Value| {
        timeout(
            Duration::from_secs(10),
            sink.send(Message::Text(frame.to_string().into())),
        )
        .await
        .context("terminal write timed out")?
        .map_err(|_| anyhow::anyhow!("terminal write failed"))
    };
    drive(next, write, stdin, stdout, raw, agent).await
}

pub(super) async fn remote(
    session: &super::oauth::Session,
    cluster: &str,
    id: &str,
    agent: Option<&str>,
) -> Result<i32> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let work = async {
        let socket = session.terminal(cluster, id).await?;
        websocket(
            socket,
            stdin_stream,
            tokio::io::stdout(),
            io::stdin().is_terminal(),
            agent,
        )
        .await
    };
    tokio::select! {
        result = timeout(session.remaining(), work) => result.context("OAuth login expired. Run `sbx login` again")?,
        _ = interrupt.recv() => Ok(130),
        _ = terminate.recv() => Ok(143),
        _ = hangup.recv() => Ok(129),
    }
}

pub(super) async fn open(cluster: &str, id: &str, agent: Option<&str>) -> Result<i32> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut child = sbx_web::kubernetes::terminal(&Principal::local(), cluster, id)
        .await
        .map_err(super::api_error)?;
    let work = async {
        let reader = child.stdout.take().context("missing terminal output")?;
        let writer = child.stdin.take().context("missing terminal input")?;
        session(
            reader,
            writer,
            stdin_stream,
            tokio::io::stdout(),
            io::stdin().is_terminal(),
            agent,
        )
        .await
    };
    let result = tokio::select! {
        result = work => result,
        _ = interrupt.recv() => Ok(130),
        _ = terminate.recv() => Ok(143),
        _ = hangup.recv() => Ok(129),
    };
    // Both pipes and the raw-mode guard are dropped before reaping the relay.
    let _ = timeout(Duration::from_secs(2), child.kill()).await;
    result
}

#[cfg(test)]
mod tests;
