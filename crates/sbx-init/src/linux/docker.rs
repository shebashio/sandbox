//! The sandbox's private Docker engine. Templates that ship `dockerd` get it
//! started once per boot, after the workspaces are ready (so the agent's
//! group exists and the state disk holds `/var/lib/docker`), and restarted
//! with backoff if it dies. Its socket belongs to the agent's group, so the
//! agent uses `docker` without sudo; nothing on the host can reach it.

use std::fs::OpenOptions;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tracing::{info, warn};

use super::process::DEFAULT_PATH;
use super::reaper::Registration;

const DOCKERD: &str = "/usr/bin/dockerd";
const LOG: &str = "/var/log/dockerd.log";
pub const SOCKET: &str = "/var/run/docker.sock";
/// Containers get this long to stop when the sandbox stops; the host waits
/// 10 s for the guest to power off.
const CONTAINER_STOP_SECS: u32 = 5;
const STOP_WAIT: Duration = Duration::from_secs(7);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A run this long counts as healthy and resets the backoff.
const HEALTHY_RUN: Duration = Duration::from_secs(60);

static STARTED: AtomicBool = AtomicBool::new(false);
static STOPPING: AtomicBool = AtomicBool::new(false);
static PID: Mutex<Option<i32>> = Mutex::new(None);

/// Whether this template has a Docker engine.
pub fn present() -> bool {
    Path::new(DOCKERD).exists()
}

/// dockerd's arguments: its socket owned by `gid`, no IPv6 rules (the
/// sandbox has no IPv6), and a short container stop timeout.
pub fn args(gid: u32) -> Vec<String> {
    vec![
        format!("--host=unix://{SOCKET}"),
        format!("--group={gid}"),
        "--ip6tables=false".to_owned(),
        format!("--shutdown-timeout={CONTAINER_STOP_SECS}"),
    ]
}

/// The next wait after a run of `ran`, given the last wait.
pub fn next_backoff(last: Duration, ran: Duration) -> Duration {
    if ran >= HEALTHY_RUN {
        Duration::from_secs(1)
    } else {
        (last * 2).clamp(Duration::from_secs(1), MAX_BACKOFF)
    }
}

/// Starts and supervises dockerd, once per boot. Call inside the runtime.
pub fn start(gid: u32) {
    if !present() || STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        let mut backoff = Duration::ZERO;
        loop {
            let began = Instant::now();
            match spawn(gid) {
                Ok(exit) => {
                    let ended = exit.await;
                    *PID.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    if STOPPING.load(Ordering::SeqCst) {
                        return;
                    }
                    match ended {
                        Ok(e) => warn!(
                            code = e.code,
                            signal = e.signal,
                            log = LOG,
                            "dockerd exited"
                        ),
                        Err(_) => warn!("dockerd exit status lost"),
                    }
                }
                Err(e) => warn!(error = %e, "cannot start dockerd"),
            }
            backoff = next_backoff(backoff, began.elapsed());
            tokio::time::sleep(backoff).await;
        }
    });
}

fn spawn(gid: u32) -> std::io::Result<tokio::sync::oneshot::Receiver<super::reaper::ExitInfo>> {
    let log = OpenOptions::new().create(true).append(true).open(LOG)?;
    let mut cmd = Command::new(DOCKERD);
    cmd.args(args(gid))
        .env_clear()
        .env("PATH", DEFAULT_PATH)
        .env("HOME", "/root")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .process_group(0);
    let reg = Registration::lock();
    let child = cmd.spawn()?;
    let pid = i32::try_from(child.id()).map_err(std::io::Error::other)?;
    let exit = reg.register(pid);
    *PID.lock().unwrap_or_else(|p| p.into_inner()) = Some(pid);
    info!(pid, gid, "dockerd started");
    Ok(exit)
}

/// Stops dockerd before the VM powers off, so containers stop cleanly and
/// its data is flushed; gives up after a few seconds.
pub async fn stop() {
    STOPPING.store(true, Ordering::SeqCst);
    let Some(pid) = *PID.lock().unwrap_or_else(|p| p.into_inner()) else {
        return;
    };
    if kill(Pid::from_raw(pid), Signal::SIGTERM).is_err() {
        return;
    }
    let deadline = Instant::now() + STOP_WAIT;
    while Instant::now() < deadline {
        if PID.lock().unwrap_or_else(|p| p.into_inner()).is_none() {
            info!("dockerd stopped");
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    warn!("dockerd did not stop in time");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_belongs_to_the_agent_group() {
        let a = args(501);
        assert!(a.contains(&"--group=501".to_owned()));
        assert!(a.contains(&"--host=unix:///var/run/docker.sock".to_owned()));
        assert!(a.contains(&"--ip6tables=false".to_owned()));
    }

    #[test]
    fn backoff_doubles_to_a_cap_and_resets_after_a_healthy_run() {
        let s = Duration::from_secs;
        assert_eq!(next_backoff(Duration::ZERO, s(0)), s(1));
        assert_eq!(next_backoff(s(1), s(2)), s(2));
        assert_eq!(next_backoff(s(16), s(2)), s(30));
        assert_eq!(next_backoff(s(30), s(2)), s(30));
        assert_eq!(next_backoff(s(30), s(61)), s(1));
    }
}
