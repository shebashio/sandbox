//! The command monitor's host side: what programs ran in each sandbox.
//!
//! While a sandbox runs, a collector follows its guest's `Activity` stream
//! (sbx-init reads exec, fork and exit events from the guest kernel). Each
//! event is written to the daemon's structured log as `guest.exec`,
//! `guest.exit` or `guest.activity_lost`, which the audit log keeps
//! (hash-chained, and exported over OTLP when configured), and kept in
//! memory for `sbx activity` and the dashboard. The in-memory view starts
//! empty each time the daemon starts; the audit log has everything.
//!
//! Live events also go to a broadcast channel for `sbx activity -f`, closed
//! when the daemon shuts down so that followers end and the API server can
//! stop.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{Stream, StreamExt, future, stream};
use sbx_driver::Driver;
use sbx_proto::v1::{ActivityRequest, ProcessEvent, process_event::Kind};
use tokio::sync::broadcast;
use tonic::{Code, Status};
use tracing::{debug, info, warn};

/// How many events are kept, across every sandbox, before the oldest go.
pub const DEFAULT_CAPACITY: usize = 4096;

/// How many live events a slow follower may fall behind before it skips.
const FOLLOW_BACKLOG: usize = 1024;

/// Waits between attempts to reach a guest's monitor.
const RETRY_MIN: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(10);

/// Whether a running sandbox's commands are being recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Monitor {
    /// Its guest streams activity.
    On,
    /// Its guest predates the monitor; `sbx upgrade` gives it one.
    Unsupported,
    /// Its guest has the monitor, but it could not start (an old kernel).
    Unavailable,
}

impl Monitor {
    pub fn as_str(self) -> &'static str {
        match self {
            Monitor::On => "on",
            Monitor::Unsupported => "unsupported",
            Monitor::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    events: VecDeque<ProcessEvent>,
    monitor: HashMap<String, Monitor>,
}

/// Recent activity of every sandbox, and who is being monitored.
#[derive(Debug)]
pub struct ActivityLog {
    inner: Mutex<Inner>,
    capacity: usize,
    live: Mutex<Option<broadcast::Sender<ProcessEvent>>>,
}

impl Default for ActivityLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl ActivityLog {
    pub fn with_capacity(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(FOLLOW_BACKLOG);
        Self {
            inner: Mutex::default(),
            capacity: capacity.max(1),
            live: Mutex::new(Some(tx)),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keeps `event` (its `sandbox` set) and sends it to followers.
    pub fn record(&self, event: ProcessEvent) {
        {
            let mut inner = self.inner();
            if inner.events.len() == self.capacity {
                inner.events.pop_front();
            }
            inner.events.push_back(event.clone());
        }
        let live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = live.as_ref() {
            // No followers is not an error.
            let _ = tx.send(event);
        }
    }

    /// The most recent `limit` events (0: all), oldest first, of one
    /// sandbox (by id) or of all.
    pub fn query(&self, sandbox: Option<&str>, limit: usize) -> Vec<ProcessEvent> {
        let inner = self.inner();
        let mut out: Vec<ProcessEvent> = inner
            .events
            .iter()
            .rev()
            .filter(|e| sandbox.is_none_or(|s| e.sandbox == s))
            .take(if limit == 0 { usize::MAX } else { limit })
            .cloned()
            .collect();
        out.reverse();
        out
    }

    /// The most recent `limit` held events (0: all) of one sandbox (by id)
    /// or of all, oldest first, then with `follow` live ones as they come.
    /// No event is sent twice.
    pub fn events(
        &self,
        sandbox: Option<String>,
        limit: usize,
        follow: bool,
    ) -> impl Stream<Item = ProcessEvent> + Send + 'static {
        // Subscribe first, so nothing falls between the two.
        let live = follow.then(|| self.subscribe());
        let held = self.query(sandbox.as_deref(), limit);
        let mut sent: HashMap<(String, String), u64> = HashMap::new();
        for e in &held {
            let last = sent
                .entry((e.sandbox.clone(), e.boot_id.clone()))
                .or_default();
            *last = (*last).max(e.seq);
        }
        let live = stream::unfold(live, |live| async move {
            let mut rx = live?;
            loop {
                match rx.recv().await {
                    Ok(e) => return Some((e, Some(rx))),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        info!(event = "guest.activity_lagged", skipped = n);
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        })
        .filter(move |e| {
            let new = sandbox.as_deref().is_none_or(|s| e.sandbox == s)
                && sent
                    .get(&(e.sandbox.clone(), e.boot_id.clone()))
                    .is_none_or(|&last| e.seq > last);
            future::ready(new)
        });
        stream::iter(held).chain(live)
    }

    /// Live events from now on. After [`ActivityLog::close`], a receiver
    /// that ends at once.
    pub fn subscribe(&self) -> broadcast::Receiver<ProcessEvent> {
        let live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        match live.as_ref() {
            Some(tx) => tx.subscribe(),
            None => broadcast::channel(1).1,
        }
    }

    /// Ends every follower; called when the daemon shuts down.
    pub fn close(&self) {
        self.live.lock().unwrap_or_else(|p| p.into_inner()).take();
    }

    /// Forgets a removed sandbox.
    pub fn remove_sandbox(&self, id: &str) {
        let mut inner = self.inner();
        inner.events.retain(|e| e.sandbox != id);
        inner.monitor.remove(id);
    }

    pub fn set_monitor(&self, id: &str, state: Option<Monitor>) {
        let mut inner = self.inner();
        match state {
            Some(s) => inner.monitor.insert(id.to_owned(), s),
            None => inner.monitor.remove(id),
        };
    }

    pub fn monitor(&self, id: &str) -> Option<Monitor> {
        self.inner().monitor.get(id).copied()
    }
}

/// Where a collector is in a guest's stream.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Cursor {
    boot_id: String,
    seq: u64,
}

impl Cursor {
    /// Whether `event` is new, moving past it if so. A new boot starts the
    /// numbering again; a reconnect may replay what was already had.
    fn advance(&mut self, event: &ProcessEvent) -> bool {
        if event.boot_id != self.boot_id {
            self.boot_id = event.boot_id.clone();
            self.seq = 0;
        }
        if event.seq <= self.seq {
            return false;
        }
        self.seq = event.seq;
        true
    }
}

/// Follows a running sandbox's guest activity into `log` until the task is
/// aborted (the sandbox stops) or the guest cannot have a monitor.
pub async fn collect(driver: Arc<dyn Driver>, id: String, log: Arc<ActivityLog>) {
    let mut cursor = Cursor::default();
    let mut wait = RETRY_MIN;
    loop {
        let had = cursor.clone();
        match follow(&driver, &id, &log, &mut cursor).await {
            Ok(()) => debug!(sandbox = %id, "guest activity stream ended"),
            Err(s) if s.code() == Code::Unimplemented => {
                log.set_monitor(&id, Some(Monitor::Unsupported));
                info!(event = "guest.activity_unsupported", sandbox = %id, "guest predates the command monitor; `sbx upgrade` it");
                return;
            }
            Err(s) if s.code() == Code::FailedPrecondition => {
                log.set_monitor(&id, Some(Monitor::Unavailable));
                warn!(event = "guest.activity_unavailable", sandbox = %id, reason = %s.message());
                return;
            }
            Err(s) => debug!(sandbox = %id, error = %s, "guest activity stream failed"),
        }
        // Start over quickly after a stream that delivered something.
        wait = if cursor == had {
            (wait * 2).min(RETRY_MAX)
        } else {
            RETRY_MIN
        };
        tokio::time::sleep(wait).await;
    }
}

async fn follow(
    driver: &Arc<dyn Driver>,
    id: &str,
    log: &ActivityLog,
    cursor: &mut Cursor,
) -> Result<(), Status> {
    let mut guest = crate::guest::client(driver, id)
        .await
        .map_err(|e| Status::unavailable(e.to_string()))?;
    let mut stream = guest
        .activity(ActivityRequest {
            after_seq: cursor.seq,
            boot_id: cursor.boot_id.clone(),
        })
        .await?
        .into_inner();
    log.set_monitor(id, Some(Monitor::On));
    while let Some(mut event) = stream.message().await? {
        if !cursor.advance(&event) {
            continue;
        }
        event.sandbox = id.to_owned();
        audit(&event);
        log.record(event);
    }
    Ok(())
}

/// Writes `event` to the daemon's structured log, and so the audit log.
fn audit(event: &ProcessEvent) {
    let (sandbox, seq, boot) = (&event.sandbox, event.seq, &event.boot_id);
    match &event.kind {
        Some(Kind::Exec(e)) => info!(
            event = "guest.exec",
            sandbox = %sandbox,
            boot = %boot,
            seq,
            pid = e.pid,
            ppid = e.ppid,
            uid = e.uid,
            session = %e.session,
            session_pid = e.session_pid,
            exe = %e.exe,
            command = %sbx_proto::shell::join(&e.argv),
            cwd = %e.cwd,
            omitted_args = e.omitted_args,
        ),
        Some(Kind::Exit(e)) => info!(
            event = "guest.exit",
            sandbox = %sandbox,
            boot = %boot,
            seq,
            pid = e.pid,
            exec_seq = e.exec_seq,
            code = e.code,
            signal = e.signal,
            duration_ms = e.duration_ms,
        ),
        Some(Kind::Lost(e)) => warn!(
            event = "guest.activity_lost",
            sandbox = %sandbox,
            boot = %boot,
            seq,
            count = e.count,
            reason = %e.reason,
        ),
        None => {}
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use sbx_proto::v1::ProcessExec;

    fn exec(sandbox: &str, boot: &str, seq: u64, argv: &[&str]) -> ProcessEvent {
        ProcessEvent {
            seq,
            boot_id: boot.into(),
            unix_nanos: 1,
            kind: Some(Kind::Exec(ProcessExec {
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                ..ProcessExec::default()
            })),
            sandbox: sandbox.into(),
        }
    }

    #[test]
    fn keeps_the_most_recent_and_queries_oldest_first() {
        let log = ActivityLog::with_capacity(3);
        for seq in 1..=4 {
            log.record(exec(
                if seq % 2 == 0 { "b" } else { "a" },
                "x",
                seq,
                &["ls"],
            ));
        }
        let seqs = |v: Vec<ProcessEvent>| v.iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(log.query(None, 0)), [2, 3, 4]);
        assert_eq!(seqs(log.query(None, 2)), [3, 4]);
        assert_eq!(seqs(log.query(Some("b"), 0)), [2, 4]);
        log.remove_sandbox("b");
        assert_eq!(seqs(log.query(None, 0)), [3]);
    }

    #[tokio::test]
    async fn followers_get_live_events_and_end_on_close() {
        let log = ActivityLog::default();
        let mut rx = log.subscribe();
        log.record(exec("a", "x", 1, &["make"]));
        assert_eq!(rx.recv().await.unwrap().seq, 1);
        log.close();
        assert!(rx.recv().await.is_err());
        assert!(log.subscribe().recv().await.is_err());
    }

    #[test]
    fn cursor_skips_replays_and_restarts_on_a_new_boot() {
        let mut c = Cursor::default();
        assert!(c.advance(&exec("a", "b1", 1, &[])));
        assert!(c.advance(&exec("a", "b1", 2, &[])));
        assert!(!c.advance(&exec("a", "b1", 2, &[])));
        assert!(!c.advance(&exec("a", "b1", 1, &[])));
        assert!(c.advance(&exec("a", "b2", 1, &[])));
        assert_eq!(
            c,
            Cursor {
                boot_id: "b2".into(),
                seq: 1
            }
        );
    }

    #[test]
    fn monitor_state_is_per_sandbox() {
        let log = ActivityLog::default();
        log.set_monitor("a", Some(Monitor::On));
        log.set_monitor("b", Some(Monitor::Unsupported));
        assert_eq!(log.monitor("a").map(Monitor::as_str), Some("on"));
        log.set_monitor("a", None);
        assert_eq!(log.monitor("a"), None);
        log.remove_sandbox("b");
        assert_eq!(log.monitor("b"), None);
    }
}
