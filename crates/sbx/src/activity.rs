//! `sbx activity`: what programs ran in sandboxes (the command monitor).
//!
//! sbxd streams events from each running guest: an exec when a program
//! starts, an exit when it ends, and a lost marker when events could not be
//! kept. Here an exit is folded into its exec, so each program is one row.

use std::collections::HashMap;
use std::io::Write as _;

use anyhow::Result;
use clap::Args;
use sbx_proto::v1::{
    ListRequest, ProcessEvent, SandboxActivityRequest, process_event::Kind,
    sandboxes_client::SandboxesClient,
};
use serde_json::json;
use tonic::transport::Channel;

use crate::Client;

#[derive(Debug, Args)]
pub struct ActivityArgs {
    /// Only this sandbox (name or id).
    pub sandbox: Option<String>,
    /// Keep printing programs as they start.
    #[arg(long, short)]
    pub follow: bool,
    /// One JSON object per event (exec, exit or lost).
    #[arg(long)]
    pub json: bool,
    /// How many of the most recent events to show first (0: all held).
    #[arg(long, short = 'n', default_value_t = 200)]
    pub limit: u32,
    /// Only programs of this session: agent, exec, shell or system.
    #[arg(long)]
    pub session: Option<String>,
    /// Only failures, excluding routine system iptables rule checks (exit 1).
    #[arg(long)]
    pub failed: bool,
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub code: i32,
    pub signal: i32,
    pub duration_ms: u64,
    /// It exec'd another program in the same process (`exec foo` in a
    /// shell): no exit of its own, the next program carries on.
    pub replaced: bool,
}

impl Ended {
    pub fn failed(&self) -> bool {
        !self.replaced && (self.code != 0 || self.signal != 0)
    }

    /// `0`, `1`, the signal that ended it (`SIGKILL`), or `exec` when it
    /// became another program.
    pub fn status(&self) -> String {
        if self.replaced {
            "exec".to_owned()
        } else if self.signal != 0 {
            signal_name(self.signal)
        } else {
            self.code.to_string()
        }
    }
}

/// One program: its exec, and its exit once it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub sandbox: String,
    pub boot_id: String,
    pub seq: u64,
    pub unix_nanos: i64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub session: String,
    pub session_pid: u32,
    pub exe: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub omitted_args: u32,
    pub ended: Option<Ended>,
}

impl Run {
    /// The command line, quoted as a shell would read it.
    pub fn command(&self) -> String {
        let mut line = sbx_proto::shell::join(&self.argv);
        if line.is_empty() {
            line.clone_from(&self.exe);
        }
        if self.omitted_args > 0 {
            line.push_str(&format!(" …(+{} args)", self.omitted_args));
        }
        line
    }

    pub fn failed(&self) -> bool {
        self.ended.is_some_and(|e| {
            e.failed() && !(e.code == 1 && e.signal == 0 && self.system_rule_check())
        })
    }

    /// Docker checks for a rule before adding it. Exit 1 means it was absent.
    /// Keep user sessions, other operations and incomplete commands visible.
    /// The guest may report xtables-legacy-multi as exe, so use argv[0].
    fn system_rule_check(&self) -> bool {
        if self.session != "system" || self.uid != 0 || self.omitted_args != 0 {
            return false;
        }
        let Some((cmd, args)) = self.argv.split_first() else {
            return false;
        };
        if !matches!(cmd.rsplit('/').next(), Some("iptables" | "ip6tables")) {
            return false;
        }
        let mut args = args.iter().map(String::as_str).peekable();
        while let Some(arg) = args.next() {
            match arg {
                "-w" | "--wait" => {
                    args.next_if(|s| s.parse::<u32>().is_ok());
                }
                "-t" | "--table" => {
                    args.next();
                }
                "-C" | "--check" => return args.next().is_some(),
                _ => return false,
            }
        }
        false
    }
}

/// What the monitor saw, one row each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Run(Run),
    /// Events that could not be kept.
    Lost {
        sandbox: String,
        unix_nanos: i64,
        count: u64,
        reason: String,
    },
}

impl Item {
    pub fn sandbox(&self) -> &str {
        match self {
            Item::Run(r) => &r.sandbox,
            Item::Lost { sandbox, .. } => sandbox,
        }
    }

    pub fn unix_nanos(&self) -> i64 {
        match self {
            Item::Run(r) => r.unix_nanos,
            Item::Lost { unix_nanos, .. } => *unix_nanos,
        }
    }
}

/// Folds events into items. An exit whose exec is not held (it fell out of
/// the buffer) is dropped: there is nothing to say what it was.
#[derive(Debug, Default)]
pub struct Fold {
    items: Vec<Item>,
    /// (sandbox, boot, exec seq) to index in `items`.
    open: HashMap<(String, String, u64), usize>,
    /// (sandbox, boot, pid) to the exec seq still open in that process.
    pids: HashMap<(String, String, u32), u64>,
}

impl Fold {
    /// Adds one event; returns the index of the item it made or changed.
    pub fn push(&mut self, e: &ProcessEvent) -> Option<usize> {
        match e.kind.as_ref()? {
            Kind::Exec(x) => {
                // The same process exec'ing again ends the program it was.
                if let Some(prev) = self
                    .pids
                    .insert((e.sandbox.clone(), e.boot_id.clone(), x.pid), e.seq)
                    && let Some(at) =
                        self.open
                            .remove(&(e.sandbox.clone(), e.boot_id.clone(), prev))
                    && let Some(Item::Run(r)) = self.items.get_mut(at)
                {
                    let ms = (e.unix_nanos - r.unix_nanos).max(0) / 1_000_000;
                    r.ended = Some(Ended {
                        code: 0,
                        signal: 0,
                        duration_ms: u64::try_from(ms).unwrap_or_default(),
                        replaced: true,
                    });
                }
                self.items.push(Item::Run(Run {
                    sandbox: e.sandbox.clone(),
                    boot_id: e.boot_id.clone(),
                    seq: e.seq,
                    unix_nanos: e.unix_nanos,
                    pid: x.pid,
                    ppid: x.ppid,
                    uid: x.uid,
                    session: x.session.clone(),
                    session_pid: x.session_pid,
                    exe: x.exe.clone(),
                    argv: x.argv.clone(),
                    cwd: x.cwd.clone(),
                    omitted_args: x.omitted_args,
                    ended: None,
                }));
                let at = self.items.len() - 1;
                self.open
                    .insert((e.sandbox.clone(), e.boot_id.clone(), e.seq), at);
                Some(at)
            }
            Kind::Exit(x) => {
                let at = self
                    .open
                    .remove(&(e.sandbox.clone(), e.boot_id.clone(), x.exec_seq))?;
                let pid = (e.sandbox.clone(), e.boot_id.clone(), x.pid);
                if self.pids.get(&pid) == Some(&x.exec_seq) {
                    self.pids.remove(&pid);
                }
                if let Some(Item::Run(r)) = self.items.get_mut(at) {
                    r.ended = Some(Ended {
                        code: x.code,
                        signal: x.signal,
                        duration_ms: x.duration_ms,
                        replaced: false,
                    });
                }
                Some(at)
            }
            Kind::Lost(x) => {
                self.items.push(Item::Lost {
                    sandbox: e.sandbox.clone(),
                    unix_nanos: e.unix_nanos,
                    count: x.count,
                    reason: x.reason.clone(),
                });
                Some(self.items.len() - 1)
            }
        }
    }

    pub fn get(&self, at: usize) -> Option<&Item> {
        self.items.get(at)
    }

    /// Every item, oldest first.
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Drops the oldest items past `max`. A later exit of a program dropped
    /// here is ignored.
    pub fn trim(&mut self, max: usize) {
        let extra = self.items.len().saturating_sub(max);
        if extra == 0 {
            return;
        }
        self.items.drain(..extra);
        self.open.retain(|_, at| {
            let kept = *at >= extra;
            *at = at.saturating_sub(extra);
            kept
        });
        let open = &self.open;
        self.pids.retain(|(sandbox, boot, _), seq| {
            open.contains_key(&(sandbox.clone(), boot.clone(), *seq))
        });
    }

    pub fn into_items(self) -> Vec<Item> {
        self.items
    }
}

/// Folds a whole history.
pub fn fold(events: &[ProcessEvent]) -> Vec<Item> {
    let mut f = Fold::default();
    for e in events {
        f.push(e);
    }
    f.into_items()
}

/// Who a guest uid is: the agent user has the host user's uid.
pub fn user(uid: u32, host_uid: u32) -> String {
    match uid {
        0 => "root".into(),
        u if u == host_uid => sbx_proto::workspace::AGENT_USER.into(),
        u => u.to_string(),
    }
}

/// `ls`-style duration: `850ms`, `3.2s`, `4m10s`, `2h5m`.
pub fn duration(ms: u64) -> String {
    match ms {
        0..1_000 => format!("{ms}ms"),
        1_000..60_000 => format!("{:.1}s", ms as f64 / 1000.0),
        60_000..3_600_000 => format!("{}m{}s", ms / 60_000, ms / 1000 % 60),
        _ => format!("{}h{}m", ms / 3_600_000, ms / 60_000 % 60),
    }
}

/// Wall-clock time of day in UTC, `HH:MM:SSZ`.
pub fn clock(unix_nanos: i64) -> String {
    let s = (unix_nanos / 1_000_000_000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

fn signal_name(sig: i32) -> String {
    let name = match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => return format!("signal {sig}"),
    };
    name.to_owned()
}

/// Whether `item` passes the filters.
pub fn wanted(item: &Item, session: Option<&str>, failed: bool) -> bool {
    match item {
        Item::Run(r) => session.is_none_or(|s| r.session == s) && (!failed || r.failed()),
        // Always worth knowing about.
        Item::Lost { .. } => true,
    }
}

/// The `sbx activity` table.
pub fn table(items: &[Item], names: &HashMap<String, String>, host_uid: u32) -> String {
    if items.is_empty() {
        return "No activity recorded (yet). Programs show up here as they start in a running \
                sandbox.\n"
            .into();
    }
    let rows: Vec<[String; 7]> = items
        .iter()
        .map(|item| match item {
            Item::Run(r) => [
                clock(r.unix_nanos),
                name_of(names, &r.sandbox).to_owned(),
                session_label(r),
                user(r.uid, host_uid),
                r.ended.map_or_else(|| "…".into(), |e| e.status()),
                r.ended
                    .map_or_else(|| "-".into(), |e| duration(e.duration_ms)),
                r.command(),
            ],
            Item::Lost {
                sandbox,
                unix_nanos,
                count,
                reason,
            } => [
                clock(*unix_nanos),
                name_of(names, sandbox).to_owned(),
                "-".into(),
                "-".into(),
                "-".into(),
                "-".into(),
                format!("! {count} events lost ({reason})"),
            ],
        })
        .collect();
    let head = [
        "TIME", "SANDBOX", "SESSION", "USER", "EXIT", "TOOK", "COMMAND",
    ];
    let mut width = head.map(str::len);
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row).take(6) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: [&str; 7]| {
        for (i, cell) in cells.iter().enumerate() {
            if i == 6 {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<w$}  ", w = width[i]));
            }
        }
        out.push('\n');
    };
    line(head);
    for row in &rows {
        line(row.each_ref().map(String::as_str));
    }
    out
}

/// A session and the pid of its root, `agent:412`; `system` alone.
pub fn session_label(r: &Run) -> String {
    if r.session_pid == 0 {
        r.session.clone()
    } else {
        format!("{}:{}", r.session, r.session_pid)
    }
}

fn name_of<'a>(names: &'a HashMap<String, String>, id: &'a str) -> &'a str {
    names.get(id).map_or(id, String::as_str)
}

/// One event as JSON, for `--json`.
pub fn event_json(e: &ProcessEvent, names: &HashMap<String, String>) -> serde_json::Value {
    let mut v = json!({
        "sandbox": name_of(names, &e.sandbox),
        "sandbox_id": e.sandbox,
        "boot_id": e.boot_id,
        "seq": e.seq,
        "unix_nanos": e.unix_nanos,
    });
    let extra = match &e.kind {
        Some(Kind::Exec(x)) => json!({
            "kind": "exec",
            "pid": x.pid,
            "ppid": x.ppid,
            "uid": x.uid,
            "session": x.session,
            "session_pid": x.session_pid,
            "exe": x.exe,
            "argv": x.argv,
            "cwd": x.cwd,
            "omitted_args": x.omitted_args,
        }),
        Some(Kind::Exit(x)) => json!({
            "kind": "exit",
            "pid": x.pid,
            "exec_seq": x.exec_seq,
            "code": x.code,
            "signal": x.signal,
            "duration_ms": x.duration_ms,
        }),
        Some(Kind::Lost(x)) => json!({
            "kind": "lost",
            "count": x.count,
            "reason": x.reason,
        }),
        None => json!({ "kind": "unknown" }),
    };
    if let (Some(v), serde_json::Value::Object(extra)) = (v.as_object_mut(), extra) {
        v.extend(extra);
    }
    v
}

/// The line `--follow` prints for a program that started (`ended` false)
/// or that failed (`ended` true).
pub fn follow_line(
    item: &Item,
    ended: bool,
    names: &HashMap<String, String>,
    host_uid: u32,
) -> String {
    match item {
        Item::Run(r) if ended => {
            let e = r.ended.unwrap_or(Ended {
                code: 0,
                signal: 0,
                duration_ms: 0,
                replaced: false,
            });
            format!(
                "{} {} {} exit {} after {}: {}",
                clock(r.unix_nanos),
                name_of(names, &r.sandbox),
                session_label(r),
                e.status(),
                duration(e.duration_ms),
                r.command(),
            )
        }
        Item::Run(r) => format!(
            "{} {} {} {} {}$ {}",
            clock(r.unix_nanos),
            name_of(names, &r.sandbox),
            session_label(r),
            user(r.uid, host_uid),
            r.cwd,
            r.command(),
        ),
        Item::Lost {
            sandbox,
            unix_nanos,
            count,
            reason,
        } => format!(
            "{} {} ! {count} events lost ({reason})",
            clock(*unix_nanos),
            name_of(names, sandbox),
        ),
    }
}

async fn names(c: &mut SandboxesClient<Channel>) -> Result<HashMap<String, String>> {
    let list = c
        .list(ListRequest::default())
        .await
        .map_err(crate::status_error)?
        .into_inner();
    Ok(list.sandboxes.into_iter().map(|s| (s.id, s.name)).collect())
}

pub async fn run(c: &mut Client, args: ActivityArgs) -> Result<i32> {
    let host_uid = nix::unistd::getuid().as_raw();
    let mut names = names(&mut c.sandboxes).await?;
    let mut stream = c
        .sandboxes
        .activity(SandboxActivityRequest {
            sandbox: args.sandbox.clone().unwrap_or_default(),
            limit: args.limit,
            follow: args.follow,
        })
        .await
        .map_err(crate::status_error)?
        .into_inner();
    let session = args.session.as_deref();
    if !args.follow {
        let mut events = Vec::new();
        while let Some(e) = stream.message().await.map_err(crate::status_error)? {
            events.push(e);
        }
        if args.json {
            for e in &events {
                println!("{}", event_json(e, &names));
            }
            return Ok(0);
        }
        let items: Vec<Item> = fold(&events)
            .into_iter()
            .filter(|i| wanted(i, session, args.failed))
            .collect();
        print!("{}", table(&items, &names, host_uid));
        return Ok(0);
    }
    let mut fold = Fold::default();
    let mut out = std::io::stdout().lock();
    while let Some(e) = stream.message().await.map_err(crate::status_error)? {
        if !names.contains_key(&e.sandbox) {
            names = self::names(&mut c.sandboxes).await?;
        }
        if args.json {
            writeln!(out, "{}", event_json(&e, &names))?;
            out.flush()?;
            continue;
        }
        let Some(item) = fold.push(&e).and_then(|at| fold.get(at)) else {
            continue;
        };
        let ended = matches!(e.kind, Some(Kind::Exit(_)));
        let show = match item {
            // A start, unless only failures are wanted; an end, if it failed.
            Item::Run(r) => {
                session.is_none_or(|s| r.session == s)
                    && if args.failed {
                        ended && r.failed()
                    } else {
                        !ended || r.ended.is_some_and(|e| e.failed())
                    }
            }
            Item::Lost { .. } => true,
        };
        if show {
            writeln!(out, "{}", follow_line(item, ended, &names, host_uid))?;
            out.flush()?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use sbx_proto::v1::{ActivityLost, ProcessExec, ProcessExit};

    /// Each exec in a process of its own: pid 40 + its seq.
    fn ev(seq: u64, kind: Kind) -> ProcessEvent {
        let kind = match kind {
            Kind::Exec(x) if x.pid == 0 => Kind::Exec(ProcessExec {
                pid: 40 + u32::try_from(seq).unwrap(),
                ..x
            }),
            k => k,
        };
        ProcessEvent {
            seq,
            boot_id: "b".into(),
            unix_nanos: 3_723_000_000_000 + i64::try_from(seq).unwrap() * 1_000_000_000,
            kind: Some(kind),
            sandbox: "id1".into(),
        }
    }

    fn exec(argv: &[&str], session: &str, uid: u32) -> Kind {
        Kind::Exec(ProcessExec {
            pid: 0,
            ppid: 39,
            uid,
            session: session.into(),
            session_pid: if session == "system" { 0 } else { 12 },
            exe: format!("/usr/bin/{}", argv[0]),
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            cwd: "/work".into(),
            omitted_args: 0,
        })
    }

    fn exit(exec_seq: u64, code: i32, signal: i32, duration_ms: u64) -> Kind {
        Kind::Exit(ProcessExit {
            pid: 40 + u32::try_from(exec_seq).unwrap(),
            exec_seq,
            code,
            signal,
            duration_ms,
        })
    }

    fn history() -> Vec<ProcessEvent> {
        vec![
            ev(1, exec(&["git", "commit", "-m", "it's done"], "agent", 501)),
            ev(2, exec(&["false"], "exec", 0)),
            ev(3, exit(2, 1, 0, 4)),
            ev(4, exit(1, 0, 0, 1_250)),
            ev(
                5,
                Kind::Lost(ActivityLost {
                    count: 7,
                    reason: "kernel".into(),
                }),
            ),
            ev(6, exec(&["dockerd"], "system", 0)),
            ev(7, exit(99, 0, 0, 1)), // its exec fell out of the buffer
        ]
    }

    #[test]
    fn failure_filter_excludes_only_system_rule_misses() {
        let probe = ["/sbin/iptables", "--wait", "-t", "nat", "-C", "DOCKER"];
        for (argv, session, uid, code, signal, expected) in [
            (&probe[..], "system", 0, 1, 0, false),
            (
                &["ip6tables", "-w", "2", "--check", "FORWARD"],
                "system",
                0,
                1,
                0,
                false,
            ),
            (&probe, "agent", 0, 1, 0, true),
            (&probe, "system", 501, 1, 0, true),
            (&probe, "system", 0, 2, 0, true),
            (&probe, "system", 0, 1, 9, true),
            (
                &["iptables", "-A", "OUTPUT", "--comment", "-C", "test"],
                "system",
                0,
                1,
                0,
                true,
            ),
            (&["git", "-C", "/tmp"], "system", 0, 1, 0, true),
        ] {
            let items = fold(&[
                ev(1, exec(argv, session, uid)),
                ev(2, exit(1, code, signal, 1)),
            ]);
            assert!(wanted(&items[0], None, false));
            assert_eq!(wanted(&items[0], None, true), expected, "{argv:?}");
        }
    }

    #[test]
    fn exits_fold_into_their_execs() {
        let items = fold(&history());
        assert_eq!(items.len(), 4);
        let Item::Run(git) = &items[0] else { panic!() };
        assert_eq!(git.ended.unwrap().duration_ms, 1_250);
        assert_eq!(git.command(), r"git commit -m 'it'\''s done'");
        let Item::Run(f) = &items[1] else { panic!() };
        assert!(f.failed());
        let Item::Run(d) = &items[3] else { panic!() };
        assert_eq!(d.ended, None, "still running");
    }

    #[test]
    fn a_process_that_execs_again_ends_the_program_it_was() {
        let in_pid = |pid, k: Kind| match k {
            Kind::Exec(x) => Kind::Exec(ProcessExec { pid, ..x }),
            k => k,
        };
        let items = fold(&[
            ev(1, in_pid(7, exec(&["sh", "-c", "exec make"], "agent", 501))),
            ev(3, in_pid(7, exec(&["make"], "agent", 501))),
            ev(4, exit(3, 2, 0, 900)),
        ]);
        let [Item::Run(sh), Item::Run(make)] = &items[..] else {
            panic!("{items:?}")
        };
        let e = sh.ended.unwrap();
        assert!(e.replaced && !e.failed(), "{e:?}");
        assert_eq!((e.status(), e.duration_ms), ("exec".to_owned(), 2_000));
        // The exit is make's, and only make's.
        assert_eq!(make.ended.unwrap().code, 2);
        assert!(make.failed());
    }

    #[test]
    fn table_shows_one_row_per_program() {
        let names = HashMap::from([("id1".to_owned(), "demo".to_owned())]);
        let t = table(&fold(&history()), &names, 501);
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[0].starts_with("TIME"), "{t}");
        assert!(lines[1].starts_with("01:02:04Z  demo"), "{t}");
        assert!(
            lines[1].contains("agent:12") && lines[1].contains("agent  0"),
            "{t}"
        );
        assert!(lines[1].contains("1.2s"), "{t}");
        assert!(lines[2].contains("root") && lines[2].contains(" 1 "), "{t}");
        assert!(lines[3].ends_with("! 7 events lost (kernel)"), "{t}");
        assert!(
            lines[4].contains("system ") && lines[4].contains('…'),
            "{t}"
        );
    }

    #[test]
    fn filters_by_session_and_failure_but_always_show_losses() {
        let items = fold(&history());
        let only = |s: Option<&str>, failed| items.iter().filter(|i| wanted(i, s, failed)).count();
        assert_eq!(only(Some("agent"), false), 2);
        assert_eq!(only(None, true), 2);
        assert_eq!(only(Some("system"), true), 1);
    }

    #[test]
    fn follow_lines_name_the_sandbox_and_the_exit() {
        let names = HashMap::new();
        let mut f = Fold::default();
        let at = f.push(&history()[1]).unwrap();
        assert_eq!(
            follow_line(f.get(at).unwrap(), false, &names, 501),
            "01:02:05Z id1 exec:12 root /work$ false"
        );
        let at = f.push(&history()[2]).unwrap();
        assert_eq!(
            follow_line(f.get(at).unwrap(), true, &names, 501),
            "01:02:05Z id1 exec:12 exit 1 after 4ms: false"
        );
    }

    #[test]
    fn json_is_one_flat_object_per_event() {
        let names = HashMap::from([("id1".to_owned(), "demo".to_owned())]);
        let v = event_json(&history()[2], &names);
        assert_eq!(v["kind"], "exit");
        assert_eq!(v["sandbox"], "demo");
        assert_eq!(v["exec_seq"], 2);
        assert_eq!(v["code"], 1);
    }

    #[test]
    fn trimming_keeps_later_exits_pointing_at_their_execs() {
        let h = history();
        let mut f = Fold::default();
        f.push(&h[0]);
        f.push(&h[1]);
        f.trim(1);
        assert_eq!(f.items().len(), 1);
        // The exit of `false` (seq 2) still lands on it; git's is dropped.
        assert_eq!(f.push(&h[2]), Some(0));
        assert_eq!(f.push(&h[3]), None);
        let Item::Run(r) = &f.items()[0] else {
            panic!()
        };
        assert!(r.failed());
    }

    #[test]
    fn formats_durations_signals_and_users() {
        assert_eq!(duration(850), "850ms");
        assert_eq!(duration(3_240), "3.2s");
        assert_eq!(duration(250_000), "4m10s");
        assert_eq!(duration(7_500_000), "2h5m");
        let killed = Ended {
            code: 0,
            signal: 9,
            duration_ms: 1,
            replaced: false,
        };
        assert_eq!(killed.status(), "SIGKILL");
        assert!(killed.failed());
        assert_eq!(user(0, 501), "root");
        assert_eq!(user(501, 501), "agent");
        assert_eq!(user(1001, 501), "1001");
    }
}
