//! Starting and supervising one exec'd process: PTY or pipes, stdin, resize,
//! signals, output and exit status.

#![allow(unsafe_code)] // pre_exec, setsid/TIOCSCTTY and TIOCSWINSZ; each block has a SAFETY note.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use sbx_proto::v1::{ExecExited, ExecOutput, exec_output::Output};
use tokio::sync::{mpsc, oneshot};
use tonic::Status;
use tracing::warn;

use sbx_proto::workspace::AGENT_USER;

use super::reaper::{ExitInfo, Registration};

/// What to run.
#[derive(Debug, Clone)]
pub struct Spec {
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: String,
    /// `agent` or `root` (empty means root).
    pub user: String,
    pub tty: bool,
    pub rows: u16,
    pub cols: u16,
    /// What the command monitor calls the session this starts ("agent",
    /// "exec", "shell"; empty means "exec").
    pub session: String,
}

/// Input from the client, already decoded.
#[derive(Debug)]
pub enum Control {
    Stdin(Vec<u8>),
    StdinEof,
    Resize { rows: u16, cols: u16 },
    Signal(i32),
}

pub type OutTx = mpsc::Sender<Result<ExecOutput, Status>>;

/// A started process and the handles to drive it.
#[derive(Debug)]
pub struct Process {
    pub pid: i32,
    tty: bool,
    /// PTY master, kept for resizes.
    master: Option<OwnedFd>,
    stdin: std::sync::mpsc::Sender<Option<Vec<u8>>>,
    exit: oneshot::Receiver<ExitInfo>,
    readers_done: Vec<oneshot::Receiver<()>>,
}

pub(crate) const DEFAULT_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const ROOT_HOME: &str = "/root";

/// Login shell when no argv is given: bash if the template has it, else sh.
fn default_argv() -> Vec<String> {
    let shell = if Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    vec![shell.to_owned(), "-l".to_owned()]
}

/// Who a process runs as.
struct RunAs {
    name: String,
    /// `None` for root: stay as we are.
    ids: Option<(u32, u32)>,
    home: String,
}

/// Resolves `user` to ids from `/etc/passwd`. Only root and the agent user
/// exist for exec; anything else is refused rather than guessed.
fn run_as(user: &str) -> std::io::Result<RunAs> {
    match user {
        "" | "root" => Ok(RunAs {
            name: "root".into(),
            ids: None,
            home: ROOT_HOME.into(),
        }),
        AGENT_USER => {
            let passwd = std::fs::read_to_string("/etc/passwd")?;
            let u = crate::accounts::find_user(&passwd, AGENT_USER).ok_or_else(|| {
                std::io::Error::other("the agent user is not set up (no PrepareWorkspaces yet)")
            })?;
            Ok(RunAs {
                name: u.name,
                ids: Some((u.uid, u.gid)),
                home: u.home,
            })
        }
        other => Err(std::io::Error::other(format!(
            "user {other:?} is not available; use {AGENT_USER:?} or \"root\""
        ))),
    }
}

fn base_env(tty: bool, who: &RunAs) -> HashMap<String, String> {
    let mut env = HashMap::from([
        // Per-user installs (npm --prefix ~/.local, agent CLIs) come first.
        (
            "PATH".to_owned(),
            format!("{}/.local/bin:{DEFAULT_PATH}", who.home),
        ),
        ("HOME".to_owned(), who.home.clone()),
        ("USER".to_owned(), who.name.clone()),
        ("LOGNAME".to_owned(), who.name.clone()),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
    ]);
    if tty {
        env.insert("TERM".to_owned(), "xterm-256color".to_owned());
    }
    env
}

fn winsize(rows: u16, cols: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Reads `r` until EOF (or EIO, which a PTY master returns on hangup),
/// sending each chunk as an output message.
fn pump_reader(mut r: File, out: OutTx, wrap: fn(Vec<u8>) -> Output) -> oneshot::Receiver<()> {
    let (done_tx, done_rx) = oneshot::channel();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let msg = ExecOutput {
                        output: Some(wrap(buf[..n].to_vec())),
                    };
                    if out.blocking_send(Ok(msg)).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
    done_rx
}

/// Writes stdin chunks; `None` closes the write end.
fn pump_writer(mut w: File) -> std::sync::mpsc::Sender<Option<Vec<u8>>> {
    let (tx, rx) = std::sync::mpsc::channel::<Option<Vec<u8>>>();
    std::thread::spawn(move || {
        while let Ok(Some(chunk)) = rx.recv() {
            if w.write_all(&chunk).is_err() {
                break;
            }
        }
    });
    tx
}

/// Starts `spec`. The process leads its own process group (and, with a
/// tty, its own session), so signals reach everything it starts.
pub fn spawn(spec: &Spec, out: &OutTx) -> std::io::Result<Process> {
    let argv = if spec.argv.is_empty() {
        default_argv()
    } else {
        spec.argv.clone()
    };
    let who = run_as(&spec.user)?;
    let mut env = base_env(spec.tty, &who);
    env.extend(spec.env.clone());
    let cwd = if spec.cwd.is_empty() {
        who.home.as_str()
    } else {
        spec.cwd.as_str()
    };

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).env_clear().envs(&env).current_dir(cwd);
    if let Some((uid, gid)) = who.ids {
        // std sets the gid, drops supplementary groups (we are root) and sets
        // the uid in the child before exec and before pre_exec closures.
        cmd.uid(uid).gid(gid);
    }

    if spec.tty {
        let ws = winsize(spec.rows, spec.cols);
        let pty = nix::pty::openpty(Some(&ws), None).map_err(std::io::Error::from)?;
        cmd.stdin(Stdio::from(pty.slave.try_clone()?))
            .stdout(Stdio::from(pty.slave.try_clone()?))
            .stderr(Stdio::from(pty.slave));
        // SAFETY: the closure runs in the forked child before exec and only
        // calls async-signal-safe functions (setsid, ioctl) on fds the child
        // owns; it allocates nothing and touches no locks.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let reg = Registration::lock();
        let child = cmd.spawn()?;
        let pid = i32::try_from(child.id()).map_err(std::io::Error::other)?;
        let exit = reg.register(pid);
        super::monitor::register_root(child.id(), &spec.session);
        // Drop our copies of the slave so the master sees EOF on hangup.
        drop(cmd);
        let reader = File::from(pty.master.try_clone()?);
        let writer = File::from(pty.master.try_clone()?);
        Ok(Process {
            pid,
            tty: true,
            readers_done: vec![pump_reader(reader, out.clone(), Output::Stdout)],
            stdin: pump_writer(writer),
            master: Some(pty.master),
            exit,
        })
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let reg = Registration::lock();
        let mut child = cmd.spawn()?;
        let pid = i32::try_from(child.id()).map_err(std::io::Error::other)?;
        let exit = reg.register(pid);
        super::monitor::register_root(child.id(), &spec.session);
        let missing = || std::io::Error::other("child stdio not captured");
        let stdin = File::from(OwnedFd::from(child.stdin.take().ok_or_else(missing)?));
        let stdout = File::from(OwnedFd::from(child.stdout.take().ok_or_else(missing)?));
        let stderr = File::from(OwnedFd::from(child.stderr.take().ok_or_else(missing)?));
        Ok(Process {
            pid,
            tty: false,
            readers_done: vec![
                pump_reader(stdout, out.clone(), Output::Stdout),
                pump_reader(stderr, out.clone(), Output::Stderr),
            ],
            stdin: pump_writer(stdin),
            master: None,
            exit,
        })
    }
}

fn signal_group(pid: i32, sig: Signal) {
    if let Err(e) = kill(Pid::from_raw(-pid), sig)
        && e != nix::errno::Errno::ESRCH
    {
        warn!(pid, signal = ?sig, error = %e, "signal failed");
    }
}

fn resize(master: Option<&OwnedFd>, rows: u16, cols: u16) {
    if let Some(m) = master {
        let ws = winsize(rows, cols);
        // SAFETY: TIOCSWINSZ reads one `winsize` from the pointer, which
        // points at a live stack value; the fd is our open PTY master.
        let rc = unsafe { libc::ioctl(m.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
        if rc < 0 {
            warn!(error = %std::io::Error::last_os_error(), "resize failed");
        }
    }
}

impl Process {
    /// Drives the process to completion: forwards input, then reports its
    /// output and exit status. If the client goes away, the process group
    /// gets SIGHUP, as a terminal hangup would deliver.
    pub async fn supervise(self, mut input: mpsc::Receiver<Control>, out: OutTx) {
        let Process {
            pid,
            tty,
            master,
            stdin,
            mut exit,
            readers_done,
        } = self;
        let mut input_open = true;
        let mut hung_up = false;
        let status = loop {
            tokio::select! {
                status = &mut exit => break status.ok(),
                ctl = input.recv(), if input_open => match ctl {
                    Some(Control::Stdin(b)) => { let _ = stdin.send(Some(b)); }
                    // On a tty, EOF is the VEOF character (Ctrl-D).
                    Some(Control::StdinEof) => { let _ = stdin.send(if tty { Some(vec![0x04]) } else { None }); }
                    Some(Control::Resize { rows, cols }) => resize(master.as_ref(), rows, cols),
                    Some(Control::Signal(n)) => match Signal::try_from(n) {
                        Ok(sig) => signal_group(pid, sig),
                        Err(_) => warn!(signal = n, "ignoring invalid signal number"),
                    },
                    None => input_open = false,
                },
                _ = out.closed(), if !hung_up => {
                    hung_up = true;
                    signal_group(pid, Signal::SIGHUP);
                }
            }
        };
        drop(stdin);
        // Let the output pumps drain, but don't wait on stray background
        // processes that still hold the terminal.
        for done in readers_done {
            let _ = tokio::time::timeout(Duration::from_secs(1), done).await;
        }
        let exited = match status {
            Some(s) => ExecExited {
                code: s.code,
                signal: s.signal,
            },
            None => ExecExited {
                code: 255,
                signal: 0,
            },
        };
        let _ = out
            .send(Ok(ExecOutput {
                output: Some(Output::Exited(exited)),
            }))
            .await;
    }
}
