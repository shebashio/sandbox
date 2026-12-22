//! Interactive and non-interactive exec sessions.

use std::io::{Read, Write};

use anyhow::Result;
use sbx_proto::v1::{
    ExecInput, ExecStart, WindowSize, exec_input::Input, exec_output::Output,
    sandboxes_client::SandboxesClient,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::status_error;

/// Puts the local terminal in raw mode and restores it when dropped, so
/// keystrokes (Ctrl-C included) go to the process in the sandbox.
#[derive(Debug)]
pub(crate) struct RawMode;

impl RawMode {
    pub(crate) fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

fn window_size() -> Option<WindowSize> {
    crossterm::terminal::size()
        .ok()
        .map(|(cols, rows)| WindowSize {
            rows: rows.into(),
            cols: cols.into(),
        })
}

/// Environment forwarded to the sandbox. Only the terminal type: the host's
/// environment can hold secrets and never crosses into the guest.
fn session_env(tty: bool) -> std::collections::HashMap<String, String> {
    let mut env = std::collections::HashMap::new();
    if tty && let Ok(term) = std::env::var("TERM") {
        env.insert("TERM".to_owned(), term);
    }
    env
}

fn msg(input: Input) -> ExecInput {
    ExecInput { input: Some(input) }
}

/// What a finished session reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
}

/// What to run in a sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// Command and arguments; empty runs a login shell.
    pub argv: Vec<String>,
    /// Allocate a terminal.
    pub tty: bool,
    /// `agent` or `root`; empty means the agent user.
    pub user: String,
    /// Working directory; empty means the primary workspace.
    pub cwd: String,
    /// Start the template's agent (`sbx run claude`), `argv` being its
    /// arguments; ignored for templates that are not agents.
    pub agent: bool,
}

/// Runs `session` in `sandbox`, wiring local stdio to it. Returns the
/// process's exit status, `128 + signal` when it was killed.
pub async fn run(
    client: &mut SandboxesClient<Channel>,
    sandbox: &str,
    session: Session,
) -> Result<Exit> {
    let Session {
        argv,
        tty,
        user,
        cwd,
        agent,
    } = session;
    let (tx, rx) = mpsc::channel::<ExecInput>(64);
    tx.send(msg(Input::Start(ExecStart {
        sandbox: sandbox.to_owned(),
        argv,
        env: session_env(tty),
        cwd,
        tty,
        size: if tty { window_size() } else { None },
        user,
        agent,
        // sbxd names the session; it ignores what a client says.
        session: String::new(),
    })))
    .await?;

    let raw = if tty { Some(RawMode::enable()?) } else { None };

    // stdin is read on a plain thread: blocking reads cannot be cancelled,
    // and the process exits when the session ends.
    let stdin_tx = tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut stdin = std::io::stdin().lock();
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(msg(Input::StdinEof(true)));
                    break;
                }
                Ok(n) => {
                    if stdin_tx
                        .blocking_send(msg(Input::Stdin(buf[..n].to_vec())))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });

    use tokio::signal::unix::{SignalKind, signal};
    if tty {
        let winch_tx = tx.clone();
        let mut winch = signal(SignalKind::window_change())?;
        tokio::spawn(async move {
            while winch.recv().await.is_some() {
                if let Some(size) = window_size()
                    && winch_tx.send(msg(Input::Resize(size))).await.is_err()
                {
                    break;
                }
            }
        });
    } else {
        // Without a tty, forward interrupt and terminate to the process.
        for (kind, num) in [(SignalKind::interrupt(), 2), (SignalKind::terminate(), 15)] {
            let sig_tx = tx.clone();
            let mut s = signal(kind)?;
            tokio::spawn(async move {
                while s.recv().await.is_some() {
                    if sig_tx.send(msg(Input::Signal(num))).await.is_err() {
                        break;
                    }
                }
            });
        }
    }
    drop(tx);

    let mut output = client
        .exec(ReceiverStream::new(rx))
        .await
        .map_err(status_error)?
        .into_inner();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut exit = None;
    while let Some(m) = output.message().await.map_err(status_error)? {
        match m.output {
            Some(Output::Stdout(b)) => {
                stdout.write_all(&b)?;
                stdout.flush()?;
            }
            Some(Output::Stderr(b)) => {
                stderr.write_all(&b)?;
                stderr.flush()?;
            }
            Some(Output::Exited(e)) => {
                exit = Some(Exit {
                    code: if e.signal != 0 {
                        128 + e.signal
                    } else {
                        e.code
                    },
                });
                break;
            }
            Some(Output::Started(_)) | None => {}
        }
    }
    drop(raw);
    exit.ok_or_else(|| anyhow::anyhow!("the session ended without an exit status"))
}
