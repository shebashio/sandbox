//! The command monitor in the guest: two netlink readers feeding
//! [`sbx_monitor::Core`], and the stream the host reads it from.
//!
//! - Audit (`NETLINK_AUDIT`): sbx-init registers as the audit daemon, adds
//!   one rule (`always,exit arch=<guest> -S execve,execveat`) and then locks
//!   the audit configuration until reboot, so root in the guest cannot take
//!   the rule away or turn audit off. sbx-init is PID 1 and cannot be
//!   killed, so its registration cannot be taken over either.
//! - The process connector (`NETLINK_CONNECTOR`): forks and exits.
//!
//! Every event is kept in a numbered ring and sent to followers while the
//! ring's lock is held, so a follower that replays and then subscribes
//! under that lock sees each event once.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::Stream;
use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv, sendto,
    setsockopt, sockopt,
};
use nix::sys::time::{TimeVal, TimeValLike};
use nix::time::{ClockId, clock_gettime};
use sbx_monitor::netlink::{self as nl, AuditStatus};
use sbx_monitor::{Core, Event, Kind, audit, connector};
use sbx_proto::v1::{ActivityLost, ProcessEvent, ProcessExec, ProcessExit, process_event};
use tokio::sync::broadcast;
use tonic::Status;
use tracing::{debug, error, info, warn};

/// Followers further behind than this re-read from the ring.
const FOLLOW_BACKLOG: usize = 1024;
/// The kernel's audit queue: records waiting for sbx-init to read them.
const BACKLOG_LIMIT: u32 = 8192;
/// Socket receive buffers, so bursts (a build forking thousands of
/// processes) are absorbed while the reader catches up.
const RCVBUF: usize = 4 << 20;
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);
/// How often the audit reader wakes with nothing to read, to finish stale
/// events and release held ones.
const TICK: Duration = Duration::from_millis(100);
const STATUS_EVERY: Duration = Duration::from_secs(1);
const PRUNE_EVERY: Duration = Duration::from_secs(30);

/// Records the kernel sends at most per message, with room to spare.
const RECV_BUF: usize = 64 << 10;

pub type ActivityStream = Pin<Box<dyn Stream<Item = Result<ProcessEvent, Status>> + Send>>;

static MONITOR: OnceLock<Result<Arc<Monitor>, String>> = OnceLock::new();

#[derive(Debug)]
struct Monitor {
    core: Mutex<Core>,
    tx: broadcast::Sender<Event>,
    boot_id: String,
    started: Instant,
}

impl Monitor {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Runs `f` on the core and sends what it produced, under the lock.
    fn update(&self, f: impl FnOnce(&mut Core, u64) -> Vec<Event>) {
        let now = self.now_ms();
        let mut core = self.lock();
        for ev in f(&mut core, now) {
            let _ = self.tx.send(ev);
        }
    }
}

/// Starts the monitor. Called once, as PID 1, before anything else is
/// spawned, so every later process is audited. On failure the guest runs
/// on unmonitored and the host is told why when it asks.
pub fn start() {
    let result = setup().map_err(|e| {
        error!(error = %e, "command monitor unavailable");
        e
    });
    if result.is_ok() {
        info!("command monitor on");
    }
    let _ = MONITOR.set(result);
}

/// Marks the monitor unavailable (sbx-init outside a VM, in tests).
pub fn unavailable(why: &str) {
    let _ = MONITOR.set(Err(why.to_owned()));
}

fn get() -> Result<&'static Arc<Monitor>, String> {
    match MONITOR.get() {
        Some(Ok(m)) => Ok(m),
        Some(Err(why)) => Err(why.clone()),
        None => Err("not started".to_owned()),
    }
}

/// `pid`, just spawned for the host, starts a session called `label`.
pub fn register_root(pid: u32, label: &str) {
    let label = session_label(label);
    if let Ok(m) = get() {
        m.update(|core, _| core.register_root(pid, label));
    }
}

/// A short lowercase label, or "exec".
fn session_label(label: &str) -> &str {
    let ok = !label.is_empty()
        && label.len() <= 32
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok { label } else { "exec" }
}

/// The events after `after_seq` (or all held, when `boot_id` is not this
/// boot's), then live ones.
pub fn subscribe(after_seq: u64, boot_id: &str) -> Result<ActivityStream, Status> {
    let m = get().map_err(|why| {
        Status::failed_precondition(format!("command monitor unavailable: {why}"))
    })?;
    let after = if boot_id == m.boot_id { after_seq } else { 0 };
    let (backlog, rx) = {
        let core = m.lock();
        (replay(&core, after), m.tx.subscribe())
    };
    let last = backlog.last().map_or(after, |e| e.seq);
    let state = Follow {
        monitor: Arc::clone(m),
        queue: backlog.into(),
        rx,
        last,
    };
    Ok(Box::pin(futures::stream::unfold(state, Follow::next)))
}

/// What the ring holds after `after`, led by a `lost` event when some of
/// it is gone. The lost event takes the number of the last one it covers.
fn replay(core: &Core, after: u64) -> Vec<Event> {
    let (lost, events) = core.since(after);
    let mut out = Vec::with_capacity(events.len() + 1);
    if lost > 0 {
        let first = events.first().map_or(after + lost + 1, |e| e.seq);
        out.push(Event {
            seq: first - 1,
            unix_nanos: wall_nanos(),
            kind: Kind::Lost {
                count: lost,
                reason: "buffer",
            },
        });
    }
    out.extend(events);
    out
}

struct Follow {
    monitor: Arc<Monitor>,
    queue: std::collections::VecDeque<Event>,
    rx: broadcast::Receiver<Event>,
    last: u64,
}

impl Follow {
    async fn next(mut self) -> Option<(Result<ProcessEvent, Status>, Self)> {
        loop {
            if let Some(ev) = self.queue.pop_front() {
                // A replayed `lost` notice may share its number with the last event
                // sent; it is still news.
                let notice = matches!(
                    ev.kind,
                    Kind::Lost {
                        reason: "buffer",
                        ..
                    }
                );
                if ev.seq <= self.last && !notice {
                    continue;
                }
                self.last = self.last.max(ev.seq);
                let out = to_proto(&ev, &self.monitor.boot_id);
                return Some((Ok(out), self));
            }
            match self.rx.recv().await {
                Ok(ev) => self.queue.push_back(ev),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Fell behind the live channel: catch up from the ring.
                    let core = self.monitor.lock();
                    self.queue.extend(replay(&core, self.last));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

fn to_proto(ev: &Event, boot_id: &str) -> ProcessEvent {
    let kind = match &ev.kind {
        Kind::Exec(e) => process_event::Kind::Exec(ProcessExec {
            pid: e.pid,
            ppid: e.ppid,
            uid: e.uid,
            session: e.session.to_string(),
            session_pid: e.session_pid,
            exe: e.exe.clone(),
            argv: e.argv.clone(),
            cwd: e.cwd.clone(),
            omitted_args: e.omitted_args,
        }),
        Kind::Exit(e) => process_event::Kind::Exit(ProcessExit {
            pid: e.pid,
            exec_seq: e.exec_seq,
            code: e.code,
            signal: e.signal,
            duration_ms: e.duration_ms,
        }),
        Kind::Lost { count, reason } => process_event::Kind::Lost(ActivityLost {
            count: *count,
            reason: (*reason).to_owned(),
        }),
    };
    ProcessEvent {
        seq: ev.seq,
        boot_id: boot_id.to_owned(),
        unix_nanos: ev.unix_nanos,
        kind: Some(kind),
        sandbox: String::new(),
    }
}

fn wall_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Wall-clock time of a kernel monotonic timestamp (`ktime_get_ns`).
fn wall_of_monotonic(ns: u64) -> i64 {
    let now_mono = clock_gettime(ClockId::CLOCK_MONOTONIC)
        .map(|t| {
            u64::try_from(t.tv_sec()).unwrap_or(0) * 1_000_000_000
                + u64::try_from(t.tv_nsec()).unwrap_or(0)
        })
        .unwrap_or(ns);
    let ago = i64::try_from(now_mono.saturating_sub(ns)).unwrap_or(0);
    wall_nanos() - ago
}

/// A netlink socket.
#[derive(Debug)]
struct Socket(OwnedFd);

impl Socket {
    fn audit() -> io::Result<Self> {
        let fd = nix::sys::socket::socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkAudit,
        )?;
        Ok(Self(fd))
    }

    /// nix has no protocol constant for the connector, so this one is made
    /// with libc.
    #[allow(unsafe_code)]
    fn connector() -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments; the result is checked
        // and, when valid, owned by exactly one OwnedFd.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::NETLINK_CONNECTOR,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh, valid descriptor nothing else owns.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn bind(&self, groups: u32) -> io::Result<()> {
        bind(self.0.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
        if let Err(e) = setsockopt(&self.0.as_fd(), sockopt::RcvBufForce, &RCVBUF) {
            debug!(error = %e, "cannot enlarge the netlink receive buffer");
        }
        Ok(())
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        sendto(
            self.0.as_raw_fd(),
            msg,
            &NetlinkAddr::new(0, 0),
            MsgFlags::empty(),
        )?;
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> nix::Result<usize> {
        recv(self.0.as_raw_fd(), buf, MsgFlags::empty())
    }

    fn timeout(&self, d: Duration) -> io::Result<()> {
        setsockopt(
            &self.0.as_fd(),
            sockopt::ReceiveTimeout,
            &TimeVal::milliseconds(i64::try_from(d.as_millis()).unwrap_or(1_000)),
        )?;
        Ok(())
    }

    /// Sends an audit request and waits for its acknowledgement.
    fn request(&self, kind: u16, seq: u32, payload: &[u8]) -> io::Result<()> {
        self.send(&nl::message(
            kind,
            nl::NLM_F_REQUEST | nl::NLM_F_ACK,
            seq,
            payload,
        ))?;
        let deadline = Instant::now() + SETUP_TIMEOUT;
        let mut buf = vec![0u8; RECV_BUF];
        while Instant::now() < deadline {
            let n = match self.recv(&mut buf) {
                Ok(n) => n,
                Err(Errno::EAGAIN | Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
            };
            for (kind, body) in nl::messages(&buf[..n]) {
                if kind == nl::NLMSG_ERROR {
                    return match nl::error_code(body) {
                        Some(0) => Ok(()),
                        Some(e) => Err(io::Error::from_raw_os_error(-e)),
                        None => Err(io::Error::other("malformed netlink error")),
                    };
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no answer from the kernel",
        ))
    }
}

fn setup() -> Result<Arc<Monitor>, String> {
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .map_err(|e| format!("cannot read the boot id: {e}"))?;
    let self_pid = std::process::id();

    // Forks and exits first, so the trees of the first processes are known.
    let conn = Socket::connector()
        .and_then(|s| {
            s.bind(connector::CN_IDX_PROC)?;
            s.send(&nl::message(
                nl::NLMSG_DONE,
                0,
                0,
                &connector::listen_message(),
            ))?;
            Ok(s)
        })
        .map_err(|e| {
            // Without it the monitor still records every exec, but cannot
            // follow sessions past a fork or tell how processes ended.
            warn!(error = %e, "no process events: sessions and exit status unavailable");
        })
        .ok();

    let audit = Socket::audit().map_err(|e| format!("no audit socket: {e}"))?;
    audit
        .bind(0)
        .and_then(|()| audit.timeout(SETUP_TIMEOUT))
        .map_err(|e| format!("cannot bind the audit socket: {e}"))?;
    let set = |seq, status: AuditStatus| audit.request(nl::AUDIT_SET, seq, &status.to_bytes());
    set(
        1,
        AuditStatus {
            mask: nl::AUDIT_STATUS_PID,
            pid: self_pid,
            ..AuditStatus::default()
        },
    )
    .map_err(|e| format!("cannot become the audit daemon: {e}"))?;
    for (seq, status, what) in [
        (
            2,
            AuditStatus {
                mask: nl::AUDIT_STATUS_FAILURE,
                failure: nl::AUDIT_FAIL_PRINTK,
                ..AuditStatus::default()
            },
            "failure mode",
        ),
        (
            3,
            AuditStatus {
                mask: nl::AUDIT_STATUS_BACKLOG_LIMIT,
                backlog_limit: BACKLOG_LIMIT,
                ..AuditStatus::default()
            },
            "backlog limit",
        ),
        (
            // Never make a process wait for the queue: drop and count instead.
            4,
            AuditStatus {
                mask: nl::AUDIT_STATUS_BACKLOG_WAIT_TIME,
                backlog_wait_time: 0,
                ..AuditStatus::default()
            },
            "backlog wait time",
        ),
    ] {
        if let Err(e) = set(seq, status) {
            warn!(error = %e, "cannot set the audit {what}");
        }
    }
    audit
        .request(
            nl::AUDIT_ADD_RULE,
            5,
            &nl::exit_rule(&[audit::SYS_EXECVE, audit::SYS_EXECVEAT]),
        )
        .map_err(|e| format!("cannot add the exec rule: {e}"))?;
    // Enable and lock: from here the rule stays until reboot.
    if let Err(e) = set(
        6,
        AuditStatus {
            mask: nl::AUDIT_STATUS_ENABLED,
            enabled: nl::AUDIT_LOCKED,
            ..AuditStatus::default()
        },
    ) {
        // Recorded all the same, but root in the guest could stop it.
        error!(error = %e, "cannot lock the audit configuration");
    }
    audit
        .timeout(TICK)
        .map_err(|e| format!("cannot set the audit socket timeout: {e}"))?;

    let (tx, _) = broadcast::channel(FOLLOW_BACKLOG);
    let monitor = Arc::new(Monitor {
        core: Mutex::new(Core::new(self_pid)),
        tx,
        boot_id,
        started: Instant::now(),
    });
    let m = Arc::clone(&monitor);
    std::thread::Builder::new()
        .name("monitor-audit".into())
        .spawn(move || read_audit(&m, &audit))
        .map_err(|e| format!("cannot start the audit reader: {e}"))?;
    if let Some(conn) = conn {
        let m = Arc::clone(&monitor);
        std::thread::Builder::new()
            .name("monitor-proc".into())
            .spawn(move || read_proc_events(&m, &conn))
            .map_err(|e| format!("cannot start the process event reader: {e}"))?;
    }
    Ok(monitor)
}

fn read_audit(m: &Monitor, sock: &Socket) {
    let mut asm = audit::Assembler::new();
    let mut buf = vec![0u8; RECV_BUF];
    let mut last_status = Instant::now();
    let mut last_prune = Instant::now();
    let mut lost_seen: u32 = 0;
    let mut seq: u32 = 100;
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                for (kind, body) in nl::messages(&buf[..n]) {
                    match kind {
                        nl::AUDIT_GET => {
                            if let Some(st) = AuditStatus::parse(body) {
                                let new = st.lost.wrapping_sub(lost_seen);
                                lost_seen = st.lost;
                                if new > 0 {
                                    warn!(lost = new, "audit records lost");
                                    let at = wall_nanos();
                                    m.update(|c, _| c.lost(u64::from(new), "kernel", at));
                                }
                            }
                        }
                        nl::NLMSG_ERROR | nl::NLMSG_DONE => {}
                        kind => {
                            let text = String::from_utf8_lossy(body);
                            let done = asm.push(kind, &text, m.now_ms());
                            for exec in done {
                                m.update(|c, now| c.on_exec(exec, now));
                            }
                        }
                    }
                }
            }
            Err(Errno::EAGAIN | Errno::EINTR) => {}
            Err(Errno::ENOBUFS) => {
                // The kernel keeps records it could not deliver in its
                // backlog and retries; overflow shows up in `lost`.
                debug!("audit socket buffer full");
            }
            Err(e) => {
                error!(error = %e, "audit read failed");
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        for exec in asm.flush(m.now_ms()) {
            m.update(|c, now| c.on_exec(exec, now));
        }
        m.update(|c, now| c.tick(now));
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            seq = seq.wrapping_add(1);
            if let Err(e) = sock.send(&nl::message(nl::AUDIT_GET, nl::NLM_F_REQUEST, seq, &[])) {
                debug!(error = %e, "cannot ask for the audit status");
            }
        }
        if last_prune.elapsed() >= PRUNE_EVERY {
            last_prune = Instant::now();
            m.lock()
                .prune(|pid| std::path::Path::new(&format!("/proc/{pid}")).exists());
        }
    }
}

fn read_proc_events(m: &Monitor, sock: &Socket) {
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                for (_, body) in nl::messages(&buf[..n]) {
                    match connector::decode(body) {
                        Some(connector::ProcEvent::Fork { parent, child }) => {
                            m.lock().on_fork(parent, child);
                        }
                        Some(connector::ProcEvent::Exec { pid, monotonic_ns }) => {
                            let at = wall_of_monotonic(monotonic_ns);
                            m.lock().on_proc_exec(pid, at);
                        }
                        Some(connector::ProcEvent::Exit {
                            pid,
                            code,
                            signal,
                            monotonic_ns,
                        }) => {
                            let at = wall_of_monotonic(monotonic_ns);
                            m.update(|c, now| c.on_exit(pid, code, signal, at, now));
                        }
                        None => {}
                    }
                }
            }
            Err(Errno::EAGAIN | Errno::EINTR) => {}
            Err(Errno::ENOBUFS) => debug!("process events dropped: socket buffer full"),
            Err(e) => {
                error!(error = %e, "process event read failed");
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_labels_are_short_and_plain() {
        assert_eq!(session_label("agent"), "agent");
        assert_eq!(session_label("shell"), "shell");
        assert_eq!(session_label(""), "exec");
        assert_eq!(session_label("Agent X"), "exec");
        assert_eq!(session_label(&"a".repeat(33)), "exec");
    }

    #[test]
    fn replay_leads_with_what_fell_off() {
        let mut core = Core::with_capacity(1, 2);
        for n in 0..4 {
            core.lost(1, "kernel", n);
        }
        let got = replay(&core, 0);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].seq, 2);
        assert!(matches!(
            got[0].kind,
            Kind::Lost {
                count: 2,
                reason: "buffer"
            }
        ));
        assert_eq!(replay(&core, 3).len(), 1);
    }

    #[test]
    fn events_convert_to_proto() {
        let ev = Event {
            seq: 9,
            unix_nanos: 5,
            kind: Kind::Lost {
                count: 3,
                reason: "kernel",
            },
        };
        let p = to_proto(&ev, "boot");
        assert_eq!((p.seq, p.boot_id.as_str(), p.unix_nanos), (9, "boot", 5));
        assert!(matches!(
            p.kind,
            Some(process_event::Kind::Lost(ActivityLost { count: 3, .. }))
        ));
    }
}
