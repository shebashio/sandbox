//! The command monitor's logic, apart from the kernel: what was started in
//! a guest, by which session, and how it ended. `sbx-init` feeds it from its
//! netlink readers; it does no I/O and takes times as arguments, so it is
//! tested on any platform and fuzzed.
//!
//! Two feeds arrive on different sockets and threads, so they can be out of
//! order with each other: an exec (audit) can come after its process's exit
//! (connector), and a session root's exec can come before sbx-init has
//! registered it. [`Core`] waits a little for the other half in both cases.

pub mod audit;
pub mod connector;
pub mod netlink;
pub mod redact;
pub mod ring;
pub mod sessions;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use ring::Ring;
use sessions::{SYSTEM, Sessions};

/// Events the guest keeps for the host to read.
pub const RING_CAPACITY: usize = 8192;
/// A command line is cut to this many bytes.
pub const MAX_ARGV_BYTES: usize = 4096;
/// How long an exec started by sbx-init itself waits to learn whether it is
/// a session root (sbx-init registers roots just after spawning them).
pub const HOLD_MS: u64 = 250;
/// How long an exit waits for its process's exec to arrive. Longer than an
/// exec can take to come out: assembled at the latest when its records go
/// stale (no EOE), then held as a possible session root.
pub const EXIT_WAIT_MS: u64 = audit::STALE_MS + HOLD_MS + 500;
const MAX_HELD: usize = 1024;
const MAX_EARLY_EXITS: usize = 4096;

/// A program started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub session: Arc<str>,
    /// The session's root pid; 0 for "system".
    pub session_pid: u32,
    pub exe: String,
    /// Redacted and capped.
    pub argv: Vec<String>,
    pub cwd: String,
    pub omitted_args: u32,
}

/// A program that was started ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitEvent {
    pub pid: u32,
    pub exec_seq: u64,
    pub code: i32,
    pub signal: i32,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Exec(ExecEvent),
    Exit(ExitEvent),
    /// Events that could not be kept: `reason` is "kernel" or "buffer".
    Lost {
        count: u64,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub seq: u64,
    /// Guest wall-clock time, nanoseconds since the Unix epoch.
    pub unix_nanos: i64,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy)]
struct RawExit {
    code: i32,
    signal: i32,
    unix_nanos: i64,
}

#[derive(Debug)]
struct Held {
    exec: audit::Exec,
    deadline_ms: u64,
    exit: Option<RawExit>,
}

#[derive(Debug, Default)]
struct Pending {
    balance: i32,
    /// When the connector saw the execs still on their way, oldest first.
    at: VecDeque<i64>,
}

/// How far a connector exec time may be from audit's and still be taken
/// as the same exec's.
const SAME_EXEC_NANOS: i64 = 1_000_000_000;

#[derive(Debug)]
pub struct Core {
    /// sbx-init's own pid: execs of its direct children may be session
    /// roots it has not registered yet.
    self_pid: u32,
    sessions: Sessions,
    ring: Ring<(i64, Kind)>,
    held: VecDeque<Held>,
    /// Processes whose exec was emitted: its seq and time.
    running: HashMap<u32, (u64, i64)>,
    /// Exits whose exec has not been seen yet.
    early_exits: HashMap<u32, (RawExit, u64)>,
    /// Per pid, execs the process connector reported less execs that came
    /// out of audit. The connector is synchronous and the audit queue is
    /// not: a process that execs again and exits at once (the last command
    /// of `sh -c`) can have its exit seen before its second exec. The two
    /// are read on different threads, so either side can be counted first:
    /// a positive balance means an exec is still on its way.
    /// The connector's exec times, finer than audit's (which tick with the
    /// kernel's coarse clock), are kept to date the execs they announce.
    pending: HashMap<u32, Pending>,
}

impl Core {
    pub fn new(self_pid: u32) -> Self {
        Self::with_capacity(self_pid, RING_CAPACITY)
    }

    pub fn with_capacity(self_pid: u32, capacity: usize) -> Self {
        Self {
            self_pid,
            sessions: Sessions::new(),
            ring: Ring::new(capacity),
            held: VecDeque::new(),
            running: HashMap::new(),
            early_exits: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// `pid`, just spawned by sbx-init, starts a session called `label`.
    pub fn register_root(&mut self, pid: u32, label: &str) -> Vec<Event> {
        self.sessions.register_root(pid, label);
        let mut out = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(h) = self.held.pop_front() {
            if self.sessions.knows(h.exec.pid) || self.sessions.knows(h.exec.ppid) {
                self.release(h, &mut out);
            } else {
                keep.push_back(h);
            }
        }
        self.held = keep;
        out
    }

    pub fn on_fork(&mut self, parent: u32, child: u32) {
        self.sessions.fork(parent, child);
    }

    /// The process connector saw `pid` exec at `unix_nanos`; its audit
    /// records follow (or, read on another thread, came first).
    pub fn on_proc_exec(&mut self, pid: u32, unix_nanos: i64) {
        let p = self.pending.entry(pid).or_default();
        if p.balance >= 0 {
            p.at.push_back(unix_nanos);
        }
        p.balance += 1;
        if p.balance == 0 {
            self.pending.remove(&pid);
        }
    }

    /// Counts an exec out of audit; returns the connector's time for it,
    /// if the connector saw it first.
    fn exec_arrived(&mut self, pid: u32) -> Option<i64> {
        let p = self.pending.entry(pid).or_default();
        let at = if p.balance > 0 {
            p.at.pop_front()
        } else {
            None
        };
        p.balance -= 1;
        if p.balance == 0 {
            self.pending.remove(&pid);
        }
        at
    }

    fn exec_pending(&self, pid: u32) -> bool {
        self.pending.get(&pid).is_some_and(|p| p.balance > 0)
    }

    pub fn on_exec(&mut self, exec: audit::Exec, now_ms: u64) -> Vec<Event> {
        let mut out = Vec::new();
        let unregistered_child = exec.ppid == self.self_pid && !self.sessions.knows(exec.pid);
        let child_of_held = self.held.iter().any(|h| h.exec.pid == exec.ppid);
        if unregistered_child || child_of_held {
            self.held.push_back(Held {
                exec,
                deadline_ms: now_ms + HOLD_MS,
                exit: None,
            });
            while self.held.len() > MAX_HELD {
                if let Some(h) = self.held.pop_front() {
                    self.release(h, &mut out);
                }
            }
        } else {
            self.emit_exec(exec, &mut out);
        }
        out
    }

    pub fn on_exit(
        &mut self,
        pid: u32,
        code: i32,
        signal: i32,
        unix_nanos: i64,
        now_ms: u64,
    ) -> Vec<Event> {
        let raw = RawExit {
            code,
            signal,
            unix_nanos,
        };
        let mut out = Vec::new();
        let exec_pending = self.exec_pending(pid);
        if !exec_pending && self.running.contains_key(&pid) {
            self.emit_exit(pid, raw, &mut out);
        } else if let Some(h) = self
            .held
            .iter_mut()
            .find(|h| h.exec.pid == pid)
            .filter(|_| !exec_pending)
        {
            h.exit = Some(raw);
        } else {
            // Its (last) exec may still be on its way, or it never exec'd.
            self.early_exits.insert(pid, (raw, now_ms + EXIT_WAIT_MS));
            if self.early_exits.len() > MAX_EARLY_EXITS {
                self.expire_early_exits(u64::MAX, &mut out);
            }
        }
        out
    }

    /// Records that `count` events were lost.
    pub fn lost(&mut self, count: u64, reason: &'static str, unix_nanos: i64) -> Vec<Event> {
        if count == 0 {
            return Vec::new();
        }
        vec![self.push(unix_nanos, Kind::Lost { count, reason })]
    }

    /// Releases held execs and drops unmatched exits whose time is up.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Event> {
        let mut out = Vec::new();
        while self.held.front().is_some_and(|h| h.deadline_ms <= now_ms) {
            if let Some(h) = self.held.pop_front() {
                self.release(h, &mut out);
            }
        }
        self.expire_early_exits(now_ms, &mut out);
        out
    }

    /// The events after `after` still held, and how many after it are not.
    pub fn since(&self, after: u64) -> (u64, Vec<Event>) {
        let (lost, items) = self.ring.since(after);
        let events = items
            .into_iter()
            .map(|(seq, (unix_nanos, kind))| Event {
                seq,
                unix_nanos,
                kind,
            })
            .collect();
        (lost, events)
    }

    /// Forgets session members `alive` says are gone.
    /// A process whose exit is waiting for its exec keeps its session: the
    /// exit cleans up after it.
    pub fn prune(&mut self, alive: impl Fn(u32) -> bool) {
        let waiting = &self.early_exits;
        self.sessions
            .prune(|pid| alive(pid) || waiting.contains_key(&pid));
        self.running.retain(|pid, _| alive(*pid));
        self.pending
            .retain(|pid, _| alive(*pid) || waiting.contains_key(pid));
    }

    /// Exits whose exec never came: if the process had an earlier program,
    /// the exit is that one's (its last exec was lost); otherwise dropped.
    fn expire_early_exits(&mut self, now_ms: u64, out: &mut Vec<Event>) {
        let mut expired: Vec<(u32, RawExit)> = self
            .early_exits
            .iter()
            .filter(|(_, (_, deadline))| *deadline <= now_ms)
            .map(|(pid, (raw, _))| (*pid, *raw))
            .collect();
        expired.sort_by_key(|(_, raw)| raw.unix_nanos);
        for (pid, raw) in expired {
            self.early_exits.remove(&pid);
            self.pending.remove(&pid);
            if self.running.contains_key(&pid) {
                self.emit_exit(pid, raw, out);
            } else {
                self.sessions.exit(pid);
            }
        }
    }

    fn release(&mut self, h: Held, out: &mut Vec<Event>) {
        let pid = h.exec.pid;
        self.emit_exec(h.exec, out);
        if let Some(raw) = h.exit {
            self.emit_exit(pid, raw, out);
        }
    }

    fn push(&mut self, unix_nanos: i64, kind: Kind) -> Event {
        let seq = self.ring.push((unix_nanos, kind.clone()));
        Event {
            seq,
            unix_nanos,
            kind,
        }
    }

    fn emit_exec(&mut self, e: audit::Exec, out: &mut Vec<Event>) {
        let (session, session_pid) = match self.sessions.resolve(e.pid, e.ppid) {
            Some(s) => (s.label, s.root),
            None => (Arc::from(SYSTEM), 0),
        };
        let (argv, omitted_args) = redact::cap(redact::redact(&e.argv), MAX_ARGV_BYTES);
        let unix_nanos = self
            .exec_arrived(e.pid)
            .filter(|at| (at - e.unix_nanos).abs() < SAME_EXEC_NANOS)
            .unwrap_or(e.unix_nanos);
        let exe = if e.exe.is_empty() || e.exe == "(null)" {
            argv.first().cloned().unwrap_or_default()
        } else {
            e.exe
        };
        let ev = self.push(
            unix_nanos,
            Kind::Exec(ExecEvent {
                pid: e.pid,
                ppid: e.ppid,
                uid: e.uid,
                session,
                session_pid,
                exe,
                argv,
                cwd: e.cwd,
                omitted_args,
            }),
        );
        self.running.insert(e.pid, (ev.seq, unix_nanos));
        out.push(ev);
        // An exit that came early is this program's only once no later exec
        // of the same process is still on its way.
        if !self.exec_pending(e.pid)
            && let Some((raw, _)) = self.early_exits.remove(&e.pid)
        {
            self.emit_exit(e.pid, raw, out);
        }
    }

    fn emit_exit(&mut self, pid: u32, raw: RawExit, out: &mut Vec<Event>) {
        self.sessions.exit(pid);
        self.pending.remove(&pid);
        let Some((exec_seq, started)) = self.running.remove(&pid) else {
            return;
        };
        let duration_ms =
            u64::try_from(raw.unix_nanos.saturating_sub(started) / 1_000_000).unwrap_or(0);
        let ev = self.push(
            raw.unix_nanos,
            Kind::Exit(ExitEvent {
                pid,
                exec_seq,
                code: raw.code,
                signal: raw.signal,
                duration_ms,
            }),
        );
        out.push(ev);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const INIT: u32 = 1;

    fn exec(pid: u32, ppid: u32, argv: &[&str], at_ms: i64) -> audit::Exec {
        audit::Exec {
            serial: u64::from(pid),
            unix_nanos: at_ms * 1_000_000,
            pid,
            ppid,
            uid: 1000,
            exe: format!("/usr/bin/{}", argv[0]),
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: "/home/agent".into(),
        }
    }

    fn execs(events: &[Event]) -> Vec<(u32, &str, u32)> {
        events
            .iter()
            .filter_map(|e| match &e.kind {
                Kind::Exec(x) => Some((x.pid, &*x.session, x.session_pid)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_session_root_and_its_children_carry_its_label() {
        let mut c = Core::new(INIT);
        // The root's exec arrives before sbx-init registers it: held.
        assert!(c.on_exec(exec(100, INIT, &["sh"], 0), 0).is_empty());
        let out = c.register_root(100, "agent");
        assert_eq!(execs(&out), [(100, "agent", 100)]);
        c.on_fork(100, 101);
        let out = c.on_exec(exec(101, 100, &["git", "status"], 5), 5);
        assert_eq!(execs(&out), [(101, "agent", 100)]);
    }

    #[test]
    fn children_of_a_held_root_wait_with_it() {
        let mut c = Core::new(INIT);
        assert!(c.on_exec(exec(100, INIT, &["sh"], 0), 0).is_empty());
        assert!(c.on_exec(exec(101, 100, &["ls"], 1), 1).is_empty());
        let out = c.register_root(100, "exec");
        assert_eq!(execs(&out), [(100, "exec", 100), (101, "exec", 100)]);
        assert_eq!((out[0].seq, out[1].seq), (1, 2));
    }

    #[test]
    fn unregistered_children_of_init_become_system_after_the_hold() {
        let mut c = Core::new(INIT);
        assert!(c.on_exec(exec(50, INIT, &["dockerd"], 0), 0).is_empty());
        assert!(c.tick(HOLD_MS - 1).is_empty());
        let out = c.tick(HOLD_MS);
        assert_eq!(execs(&out), [(50, "system", 0)]);
        // Elsewhere in the tree, unknown processes are system at once.
        let out = c.on_exec(exec(60, 50, &["containerd"], 1), 300);
        assert_eq!(execs(&out), [(60, "system", 0)]);
    }

    #[test]
    fn an_exit_pairs_with_its_exec_in_either_order() {
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        let out = c.on_exec(exec(101, 100, &["false"], 1_000), 0);
        let exec_seq = out[0].seq;
        let out = c.on_exit(101, 1, 0, 1_250 * 1_000_000, 1);
        assert_eq!(
            out[0].kind,
            Kind::Exit(ExitEvent {
                pid: 101,
                exec_seq,
                code: 1,
                signal: 0,
                duration_ms: 250
            })
        );

        // The exit first: it waits for the exec.
        assert!(c.on_exit(102, 0, 9, 2_000 * 1_000_000, 10).is_empty());
        let out = c.on_exec(exec(102, 100, &["sleep"], 1_900), 11);
        assert!(matches!(out[0].kind, Kind::Exec(_)));
        assert!(matches!(
            out[1].kind,
            Kind::Exit(ExitEvent {
                signal: 9,
                duration_ms: 100,
                ..
            })
        ));
    }

    #[test]
    fn an_exit_waits_for_an_exec_whose_records_went_stale() {
        // A one-shot `sbx exec`: spawned and registered, exits at once, and
        // its exec only comes out of the assembler when its records go
        // stale. It keeps its session and its exit.
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        assert!(c.on_exit(100, 6, 0, 2_000_000, 2).is_empty());
        assert!(c.tick(audit::STALE_MS).is_empty());
        let out = c.on_exec(exec(100, INIT, &["curl"], 1), audit::STALE_MS);
        assert_eq!(execs(&out), [(100, "exec", 100)]);
        assert!(matches!(out[1].kind, Kind::Exit(ExitEvent { code: 6, .. })));
    }

    #[test]
    fn an_exit_seen_before_a_second_exec_is_the_second_programs() {
        // `sh -c 'echo; uname'`: sh execs uname in place and it exits, and
        // the connector says so before audit delivers uname's exec.
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        c.on_proc_exec(100, 0);
        let sh = c.on_exec(exec(100, INIT, &["sh"], 0), 0)[0].seq;
        c.on_proc_exec(100, 0);
        assert!(
            c.on_exit(100, 0, 0, 5_000_000, 5).is_empty(),
            "waits for uname"
        );
        let out = c.on_exec(exec(100, INIT, &["uname"], 1), 6);
        assert_eq!(execs(&out), [(100, "exec", 100)]);
        let Kind::Exit(x) = &out[1].kind else {
            panic!("{out:?}")
        };
        assert!(x.exec_seq > sh, "the exit is uname's");
    }

    #[test]
    fn audit_may_be_counted_before_the_connector() {
        // The audit thread emits the exec before the connector thread
        // counts it: the balance still comes out even, and the exit pairs
        // at once rather than waiting.
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        let seq = c.on_exec(exec(100, INIT, &["true"], 0), 0)[0].seq;
        c.on_proc_exec(100, 0);
        let out = c.on_exit(100, 0, 0, 1_000_000, 1);
        assert!(
            matches!(&out[..], [Event { kind: Kind::Exit(ExitEvent { exec_seq, .. }), .. }] if *exec_seq == seq),
            "{out:?}"
        );
        assert!(c.pending.is_empty());
    }

    #[test]
    fn execs_are_dated_by_the_connector_when_it_saw_them_first() {
        // Audit's clock ticks coarsely: sh and the ls it became share one
        // audit time. The connector's times tell them apart.
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        c.on_proc_exec(100, 1_000_000);
        c.on_proc_exec(100, 6_000_000);
        let sh = c.on_exec(exec(100, INIT, &["sh"], 0), 0);
        let ls = c.on_exec(exec(100, INIT, &["ls"], 0), 0);
        assert_eq!((sh[0].unix_nanos, ls[0].unix_nanos), (1_000_000, 6_000_000));
        let out = c.on_exit(100, 0, 0, 10_000_000, 1);
        assert!(
            matches!(
                &out[..],
                [Event {
                    kind: Kind::Exit(ExitEvent { duration_ms: 4, .. }),
                    ..
                }]
            ),
            "{out:?}"
        );
        // A time far from audit's is not this exec's.
        c.register_root(200, "exec");
        c.on_proc_exec(200, 5 * SAME_EXEC_NANOS);
        let out = c.on_exec(exec(200, INIT, &["x"], 7), 0);
        assert_eq!(out[0].unix_nanos, 7_000_000);
    }

    #[test]
    fn an_exit_whose_last_exec_was_lost_ends_the_program_before() {
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        c.on_proc_exec(100, 0);
        let sh = c.on_exec(exec(100, INIT, &["sh"], 0), 0)[0].seq;
        c.on_proc_exec(100, 0); // its audit records never come
        assert!(c.on_exit(100, 3, 0, 5_000_000, 5).is_empty());
        let out = c.tick(5 + EXIT_WAIT_MS);
        assert!(
            matches!(&out[..], [Event { kind: Kind::Exit(ExitEvent { exec_seq, code: 3, .. }), .. }] if *exec_seq == sh),
            "{out:?}"
        );
    }

    #[test]
    fn an_exit_while_its_exec_is_held_follows_it_out() {
        let mut c = Core::new(INIT);
        c.on_exec(exec(100, INIT, &["true"], 0), 0);
        assert!(c.on_exit(100, 0, 0, 3_000_000, 1).is_empty());
        let out = c.register_root(100, "exec");
        assert_eq!(out.len(), 2);
        assert!(matches!(out[1].kind, Kind::Exit(_)));
    }

    #[test]
    fn exits_of_processes_that_never_exec_are_dropped() {
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        c.on_fork(100, 101);
        assert!(c.on_exit(101, 0, 0, 0, 0).is_empty());
        assert!(c.tick(EXIT_WAIT_MS).is_empty());
        assert_eq!(c.since(0).1.len(), 0);
        // And the fork's membership with it.
        let out = c.on_exec(exec(101, 1, &["x"], 0), EXIT_WAIT_MS + HOLD_MS + 1);
        assert!(out.is_empty(), "held as a child of init");
    }

    #[test]
    fn argv_is_redacted_and_capped() {
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        let long = "x".repeat(MAX_ARGV_BYTES);
        let out = c.on_exec(
            exec(101, 100, &["mysql", "--password=pw", &long, "tail"], 0),
            0,
        );
        let Kind::Exec(e) = &out[0].kind else {
            panic!("not an exec")
        };
        assert_eq!(e.argv[1], "--password=[redacted]");
        assert!(e.argv[2].ends_with('…'));
        assert_eq!(e.omitted_args, 1);
    }

    #[test]
    fn history_replays_the_masked_shell_command_with_its_separators() {
        let mut c = Core::new(INIT);
        c.register_root(100, "exec");
        let argv = ["sh", "-c", "export TOKEN=abc; echo ok;API_KEY='x;y';"];
        let live = c.on_exec(exec(100, INIT, &argv, 0), 0);
        let (lost, replay) = c.since(0);
        assert_eq!(lost, 0);
        assert_eq!(live, replay);
        let Kind::Exec(e) = &replay[0].kind else {
            panic!("not an exec")
        };
        assert_eq!(
            e.argv,
            [
                "sh",
                "-c",
                "export TOKEN=[redacted]; echo ok;API_KEY='[redacted]';"
            ]
        );
    }

    #[test]
    fn replay_and_lost_events() {
        let mut c = Core::with_capacity(INIT, 2);
        c.register_root(100, "exec");
        for pid in 101..104 {
            c.on_exec(exec(pid, 100, &["ls"], 0), 0);
        }
        let (lost, events) = c.since(0);
        assert_eq!(lost, 1);
        assert_eq!(events.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
        let out = c.lost(7, "kernel", 5);
        assert_eq!(
            out[0].kind,
            Kind::Lost {
                count: 7,
                reason: "kernel"
            }
        );
        assert!(c.lost(0, "kernel", 5).is_empty());
    }
}
