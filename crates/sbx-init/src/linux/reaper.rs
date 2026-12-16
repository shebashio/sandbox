//! Child reaping. As PID 1, every orphan in the guest is ours to wait for.
//!
//! Processes we start register their pid while the registry lock is held
//! across the spawn, so an instant exit cannot be reaped before it is
//! registered: the reaper blocks on the same lock before dispatching.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitInfo {
    pub code: i32,
    pub signal: i32,
}

type Registry = HashMap<i32, oneshot::Sender<ExitInfo>>;

fn registry() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// Holds the registry lock. Spawn while holding it, then [`Registration::register`].
pub struct Registration(MutexGuard<'static, Registry>);

impl Registration {
    pub fn lock() -> Self {
        Self(registry().lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn register(mut self, pid: i32) -> oneshot::Receiver<ExitInfo> {
        let (tx, rx) = oneshot::channel();
        self.0.insert(pid, tx);
        rx
    }
}

fn reap_all() {
    loop {
        let (pid, info) = match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, code)) => (pid, ExitInfo { code, signal: 0 }),
            Ok(WaitStatus::Signaled(pid, sig, _)) => (
                pid,
                ExitInfo {
                    code: 0,
                    signal: sig as i32,
                },
            ),
            Ok(WaitStatus::StillAlive) | Err(_) => return,
            Ok(_) => continue,
        };
        let waiter = registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&pid.as_raw());
        if let Some(tx) = waiter {
            let _ = tx.send(info);
        }
    }
}

/// Starts reaping on SIGCHLD. Call once, inside the runtime.
pub fn start() -> std::io::Result<()> {
    let mut sigchld = signal(SignalKind::child())?;
    tokio::spawn(async move {
        reap_all();
        while sigchld.recv().await.is_some() {
            reap_all();
        }
    });
    Ok(())
}
