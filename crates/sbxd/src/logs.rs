//! What a sandbox logged, for `sbx logs`: its guest console and sbxd's own
//! events about it, merged by time.
//!
//! **Console.** The VM writes its console (kernel and sbx-init) to
//! `console.log` in the sandbox's directory. While the sandbox runs, a pump
//! reads what is new every [`PUMP_EVERY`], stamps each line with the host
//! time it read it and appends it to [`TIMED`]. The guest's own clock is not
//! used: it is the guest's to set, and it stands still while a VM is saved.
//! Lines are cut at [`LINE_MAX`] bytes and control characters are replaced,
//! so nothing the guest prints can drive the terminal that shows it.
//!
//! Both files stay bounded whatever the guest writes. Once the pump has read
//! [`SPOOL_MAX`] of `console.log` it empties it (the VM appends, so it goes
//! on writing at the start); bytes written between that last read and the
//! truncation are lost. More than [`BACKLOG_MAX`] written between two reads
//! is skipped, with a line saying so. [`TIMED`] is renamed to [`TIMED_OLD`],
//! replacing the one before, before it would pass [`TIMED_MAX`].
//!
//! **Events.** sbxd's events about the sandbox come from the audit log
//! (`sbx-audit`): the records whose `sandbox` field is its id, from its
//! latest `sandbox.create` on (an id is derived from the workspace and
//! template, so a sandbox made again in the same folder has the old one's
//! id). Allowed connections and lookups are left out (`sbx policy log`
//! lists them; refused ones are kept), and so is each program the guest
//! runs (`sbx activity` lists those). The audit log is written only by
//! sbxd, stamped by the host, kept across restarts and rotated by
//! `sbx-audit`, which is why it is the source rather than sbxd's `tracing`
//! output.
//!
//! **Following** reads both files on from where the history ended, every
//! [`FOLLOW_EVERY`], following the renames of either. It ends when the
//! client goes away, the sandbox is removed, or [`Logs::close`] is called.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::Stream;
use sbx_audit::time::{format_millis, parse_millis};
use sbx_proto::v1::{SandboxLogEntry, SandboxLogSource, SandboxLogsRequest};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tracing::debug;

use crate::paths::Paths;

/// The console, stamped: one `<RFC 3339 time> <line>` per line.
pub const TIMED: &str = "console.timed.log";
/// The stamped console before the last rotation.
pub const TIMED_OLD: &str = "console.timed.log.1";
/// The most either stamped file holds.
pub const TIMED_MAX: u64 = 4 << 20;
/// How much of `console.log` is read before it is emptied.
pub const SPOOL_MAX: u64 = 1 << 20;
/// The most console output kept from one read to the next.
pub const BACKLOG_MAX: u64 = 8 << 20;
/// Longer console lines are cut into lines of this many bytes.
pub const LINE_MAX: usize = 4096;
const PUMP_EVERY: Duration = Duration::from_millis(200);
const FOLLOW_EVERY: Duration = Duration::from_millis(250);
const READ_CHUNK: usize = 64 << 10;
/// Event kinds left out when they were allowed: one per connection and
/// lookup, which `sbx policy log` shows.
const CONNECTION_KINDS: [&str; 2] = ["gateway.conn", "gateway.lookup"];
/// Event kinds always left out: one per program the guest runs, which
/// `sbx activity` shows.
const PROCESS_KINDS: [&str; 2] = ["guest.exec", "guest.exit"];

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Text the guest (or anything it influenced) wrote, safe to print: ANSI
/// control sequences dropped, other control characters but tab replaced
/// with U+FFFD, invalid UTF-8 likewise, and a trailing CR removed.
pub fn clean(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.strip_suffix('\r').unwrap_or(&text);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' if chars.peek() == Some(&'[') => {
                // Colours, cursor moves: parameters up to a final byte.
                chars.next();
                for c in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
            }
            '\t' => out.push('\t'),
            c if c.is_control() => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// Adds `data` to the unfinished line in `partial` and moves every line it
/// completes, or that reaches [`LINE_MAX`], to `out`.
fn split_lines(partial: &mut Vec<u8>, data: &[u8], out: &mut Vec<String>) {
    for &b in data {
        if b == b'\n' {
            out.push(clean(partial));
            partial.clear();
        } else {
            partial.push(b);
            if partial.len() >= LINE_MAX {
                out.push(clean(partial));
                partial.clear();
            }
        }
    }
}

/// Appends `lines`, stamped `ms`, to the sandbox's [`TIMED`] file in `dir`,
/// rotating it before it would pass [`TIMED_MAX`].
fn append_timed(dir: &Path, ms: i64, lines: &[String]) -> io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let path = dir.join(TIMED);
    let open = || {
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .map(BufWriter::new)
    };
    let ts = format_millis(ms);
    let mut out = open()?;
    let mut size = out.get_ref().metadata()?.len();
    for line in lines {
        let record = format!("{ts} {line}\n");
        let len = record.len() as u64;
        if size > 0 && size + len > TIMED_MAX {
            out.flush()?;
            fs::rename(&path, dir.join(TIMED_OLD))?;
            out = open()?;
            size = 0;
        }
        out.write_all(record.as_bytes())?;
        size += len;
    }
    out.flush()
}

/// A [`TIMED`] line back as an entry; `None` for anything else.
fn parse_timed(line: &str) -> Option<SandboxLogEntry> {
    let (ts, text) = line.split_once(' ')?;
    Some(SandboxLogEntry {
        time_unix_ms: parse_millis(ts)?,
        source: SandboxLogSource::Console.into(),
        text: text.to_owned(),
        ..Default::default()
    })
}

/// Moves one sandbox's console output into its stamped log. See the
/// module docs.
#[derive(Debug)]
struct Pump {
    /// `console.log`, which the VM appends to.
    raw: PathBuf,
    /// Where the stamped files go: the sandbox's directory.
    dir: PathBuf,
    /// How far into `raw` has been read.
    offset: u64,
    /// The line the guest has not finished yet.
    partial: Vec<u8>,
}

impl Pump {
    fn new(raw: &Path) -> Self {
        Self {
            raw: raw.to_owned(),
            dir: raw.parent().unwrap_or(Path::new(".")).to_owned(),
            offset: 0,
            partial: Vec::new(),
        }
    }

    /// Stamps what the guest wrote since the last call with `ms` and
    /// appends it to the stamped log. With `last`, an unfinished line is
    /// kept too: the VM has stopped.
    fn drain(&mut self, ms: i64, last: bool) -> io::Result<()> {
        let mut lines = Vec::new();
        match File::open(&self.raw) {
            Ok(mut f) => self.read(&mut f, &mut lines)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if last {
            self.flush(&mut lines);
        }
        append_timed(&self.dir, ms, &lines)
    }

    fn read(&mut self, f: &mut File, lines: &mut Vec<String>) -> io::Result<()> {
        let len = f.metadata()?.len();
        if len < self.offset {
            // Emptied for a new boot.
            self.offset = 0;
            self.flush(lines);
        }
        let backlog = len - self.offset;
        if backlog > BACKLOG_MAX {
            self.flush(lines);
            lines.push(format!(
                "[sbxd] skipped {backlog} bytes of console output: the guest wrote them faster than they are kept"
            ));
            self.offset = len;
        } else {
            self.read_on(f, lines)?;
        }
        if self.offset >= SPOOL_MAX {
            // Take what came since, then empty it: the VM appends, so it
            // goes on at the start.
            self.read_on(f, lines)?;
            OpenOptions::new().write(true).open(&self.raw)?.set_len(0)?;
            self.offset = 0;
        }
        Ok(())
    }

    /// Reads from `offset` to the end (at most [`BACKLOG_MAX`]).
    fn read_on(&mut self, f: &mut File, lines: &mut Vec<String>) -> io::Result<()> {
        f.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        let n = Read::by_ref(f).take(BACKLOG_MAX).read_to_end(&mut buf)?;
        self.offset += n as u64;
        split_lines(&mut self.partial, &buf, lines);
        Ok(())
    }

    fn flush(&mut self, lines: &mut Vec<String>) {
        if !self.partial.is_empty() {
            lines.push(clean(&self.partial));
            self.partial.clear();
        }
    }
}

/// A running pump; dropping it stops its task.
#[derive(Debug)]
struct Pumping {
    pump: Arc<Mutex<Pump>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Pumping {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pump_every(pump: Arc<Mutex<Pump>>, id: String) {
    let mut every = tokio::time::interval(PUMP_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let p = pump.clone();
        let r = tokio::task::spawn_blocking(move || lock(&p).drain(now_ms(), false)).await;
        if let Ok(Err(e)) = r {
            debug!(sandbox = %id, error = %e, "cannot read the console log");
        }
    }
}

/// Follows one file by name, as `tail -F` does: after a rename (a
/// rotation), the old file is read to its end, then the new one from its
/// start.
#[derive(Debug)]
struct Tail {
    path: PathBuf,
    /// The file being read, and its inode.
    open: Option<(File, u64)>,
    /// Bytes after the last complete line.
    partial: Vec<u8>,
}

impl Tail {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            open: None,
            partial: Vec::new(),
        }
    }

    /// Complete lines written since the last call (every line, the first
    /// time) for which `keep` holds. Nothing while the file does not exist.
    fn lines(&mut self, keep: &dyn Fn(&str) -> bool) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        if let Some((f, _)) = &mut self.open {
            read_lines(f, &mut self.partial, keep, &mut out)?;
        }
        let at_path = match fs::metadata(&self.path) {
            Ok(m) => m.ino(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        if self.open.as_ref().map(|(_, ino)| *ino) != Some(at_path) {
            // Rotated or created: a line the old file left unfinished never
            // will be.
            self.partial.clear();
            let mut f = File::open(&self.path)?;
            let ino = f.metadata()?.ino();
            read_lines(&mut f, &mut self.partial, keep, &mut out)?;
            self.open = Some((f, ino));
        }
        Ok(out)
    }
}

/// Reads `f` to its end, moving complete lines for which `keep` holds to
/// `out` and leaving the rest in `partial`.
fn read_lines(
    f: &mut File,
    partial: &mut Vec<u8>,
    keep: &dyn Fn(&str) -> bool,
    out: &mut Vec<String>,
) -> io::Result<()> {
    let mut chunk = vec![0; READ_CHUNK];
    loop {
        let n = f.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        partial.extend_from_slice(&chunk[..n]);
        let Some(end) = partial.iter().rposition(|&b| b == b'\n') else {
            continue;
        };
        let rest = partial.split_off(end + 1);
        for line in partial[..end].split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line);
            if keep(&line) {
                out.push(line.into_owned());
            }
        }
        *partial = rest;
    }
}

/// Whether an event is worth showing: not an allowed connection or lookup.
fn shown(kind: &str, fields: &serde_json::Map<String, Value>) -> bool {
    let allowed = fields.get("allowed") == Some(&Value::Bool(true));
    !PROCESS_KINDS.contains(&kind) && !(CONNECTION_KINDS.contains(&kind) && allowed)
}

fn field_text(v: &Value) -> String {
    match v {
        Value::String(s) => clean(s.as_bytes()),
        other => clean(other.to_string().as_bytes()),
    }
}

/// What [`events`] found in some audit lines.
#[derive(Debug, Default)]
struct Found {
    entries: Vec<SandboxLogEntry>,
    /// The sandbox's `sandbox.create` was among them: older lines are about
    /// an earlier sandbox with the same id.
    created: bool,
    /// The time of the first line about the sandbox.
    first_ms: Option<i64>,
}

/// The entries for sandbox `id` at or after `since` in audit lines, oldest
/// first, from its last `sandbox.create` among them on.
fn events(lines: Vec<String>, id: &str, since: i64) -> Found {
    let mut found = Found::default();
    for line in lines {
        let Ok(r) = serde_json::from_str::<sbx_audit::Record>(&line) else {
            continue;
        };
        if r.fields.get("sandbox").and_then(Value::as_str) != Some(id) {
            continue;
        }
        let Some(ms) = parse_millis(&r.ts) else {
            continue;
        };
        found.first_ms.get_or_insert(ms);
        if r.kind == "sandbox.create" {
            found.entries.clear();
            found.created = true;
        }
        if ms < since || !shown(&r.kind, &r.fields) {
            continue;
        }
        let mut fields = r.fields;
        fields.remove("sandbox");
        let text = fields.remove("message").map(|m| field_text(&m));
        found.entries.push(SandboxLogEntry {
            time_unix_ms: ms,
            source: SandboxLogSource::Daemon.into(),
            text: text.unwrap_or_default(),
            kind: clean(r.kind.as_bytes()),
            level: r.level,
            fields: fields
                .iter()
                .map(|(k, v)| (clean(k.as_bytes()), field_text(v)))
                .collect(),
        });
    }
    found
}

/// What `sbx logs` asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query {
    /// Only entries at or after this time (Unix ms).
    pub since_ms: i64,
    /// Only the last this many entries of the history; 0 for all.
    pub tail: usize,
    pub follow: bool,
}

impl From<&SandboxLogsRequest> for Query {
    fn from(r: &SandboxLogsRequest) -> Self {
        Self {
            since_ms: r.since_unix_ms,
            tail: usize::try_from(r.tail).unwrap_or(usize::MAX),
            follow: r.follow,
        }
    }
}

/// Where one sandbox's logs are.
#[derive(Debug, Clone)]
struct Source {
    id: String,
    /// The sandbox's directory.
    dir: PathBuf,
    /// The audit log's directory.
    audit: PathBuf,
}

/// The ends of the files a follower reads on from.
#[derive(Debug)]
struct Tails {
    console: Tail,
    audit: Tail,
}

impl Source {
    fn audit_line<'a>(&'a self) -> impl Fn(&str) -> bool + 'a {
        // Cheap before parsing: most audit lines are other sandboxes'.
        move |line: &str| line.contains(self.id.as_str())
    }

    /// Everything logged so far that `q` asks for, oldest first, and where
    /// to follow on from.
    fn history(&self, q: Query) -> io::Result<(Vec<SandboxLogEntry>, Tails)> {
        let all = |_: &str| true;
        let mut console = Tail::new(self.dir.join(TIMED));
        let mut lines = Tail::new(self.dir.join(TIMED_OLD)).lines(&all)?;
        lines.extend(console.lines(&all)?);
        let mut entries: Vec<SandboxLogEntry> = lines
            .iter()
            .filter_map(|l| parse_timed(l))
            .filter(|e| e.time_unix_ms >= q.since_ms)
            .collect();
        let mut audit = Tail::new(self.audit.join(sbx_audit::CURRENT));
        entries.extend(self.event_history(q, &mut audit)?);
        entries.sort_by_key(|e| e.time_unix_ms);
        if q.tail > 0 && entries.len() > q.tail {
            entries.drain(..entries.len() - q.tail);
        }
        Ok((entries, Tails { console, audit }))
    }

    /// The sandbox's events in the audit log, newest file first until the
    /// files left can only hold older ones than `q` wants: before its
    /// `sandbox.create`, before `q.since_ms`, or beyond `q.tail`.
    fn event_history(&self, q: Query, current: &mut Tail) -> io::Result<Vec<SandboxLogEntry>> {
        let keep = self.audit_line();
        let found = events(current.lines(&keep)?, &self.id, q.since_ms);
        let mut entries = found.entries;
        let mut done = found.created || found.first_ms.is_some_and(|ms| ms < q.since_ms);
        let rotated = match sbx_audit::files(&self.audit) {
            Ok(files) => files,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let current_path = self.audit.join(sbx_audit::CURRENT);
        for path in rotated.iter().rev().filter(|p| **p != current_path) {
            if done || (q.tail > 0 && entries.len() >= q.tail) {
                break;
            }
            let older = events(Tail::new(path.clone()).lines(&keep)?, &self.id, q.since_ms);
            done = older.created || older.first_ms.is_some_and(|ms| ms < q.since_ms);
            entries.splice(0..0, older.entries);
        }
        Ok(entries)
    }

    /// What was logged since the last call, oldest first.
    fn poll(&self, tails: &mut Tails) -> io::Result<Vec<SandboxLogEntry>> {
        let mut entries: Vec<SandboxLogEntry> = tails
            .console
            .lines(&|_| true)?
            .iter()
            .filter_map(|l| parse_timed(l))
            .collect();
        let keep = self.audit_line();
        entries.extend(events(tails.audit.lines(&keep)?, &self.id, i64::MIN).entries);
        entries.sort_by_key(|e| e.time_unix_ms);
        Ok(entries)
    }
}

/// The entries one `Logs` call streams.
pub type EntryStream = Pin<Box<dyn Stream<Item = Result<SandboxLogEntry, Status>> + Send>>;

/// Every sandbox's console pump, and the followers' off switch.
#[derive(Debug)]
pub struct Logs {
    pumps: Mutex<HashMap<String, Pumping>>,
    closed: watch::Sender<bool>,
}

impl Default for Logs {
    fn default() -> Self {
        Self {
            pumps: Mutex::new(HashMap::new()),
            closed: watch::channel(false).0,
        }
    }
}

impl Logs {
    /// Starts stamping sandbox `id`'s console, written to `console` (its
    /// `console.log`), into its stamped log. Replaces a pump already
    /// running for it.
    pub fn watch_console(&self, id: &str, console: &Path) {
        let pump = Arc::new(Mutex::new(Pump::new(console)));
        let task = tokio::spawn(pump_every(pump.clone(), id.to_owned()));
        let old = lock(&self.pumps).insert(id.to_owned(), Pumping { pump, task });
        drop(old);
    }

    /// Stops the pump for sandbox `id` once it has taken what is left,
    /// unfinished last line included. Nothing if there is none.
    pub fn unwatch_console(&self, id: &str) {
        let Some(pumping) = lock(&self.pumps).remove(id) else {
            return;
        };
        let pump = pumping.pump.clone();
        drop(pumping);
        // A read under way finishes first: the lock orders them.
        if let Err(e) = lock(&pump).drain(now_ms(), true) {
            debug!(sandbox = %id, error = %e, "cannot read the console log");
        }
    }

    /// Ends every follower, now and later.
    pub fn close(&self) {
        self.closed.send_replace(true);
    }

    /// Sandbox `id`'s logs as `q` asks: the history, then with `q.follow`
    /// what comes next.
    pub fn stream(&self, paths: &Paths, id: &str, q: Query) -> EntryStream {
        let source = Source {
            id: id.to_owned(),
            dir: paths.sandbox_dir(id),
            audit: paths.audit.clone(),
        };
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(serve(source, q, tx, self.closed.subscribe()));
        Box::pin(ReceiverStream::new(rx))
    }
}

type Sender = mpsc::Sender<Result<SandboxLogEntry, Status>>;

async fn send_all(tx: &Sender, entries: Vec<SandboxLogEntry>) -> bool {
    for e in entries {
        if tx.send(Ok(e)).await.is_err() {
            return false;
        }
    }
    true
}

fn read_failed(e: impl std::fmt::Display) -> Status {
    Status::internal(format!("cannot read the sandbox's logs: {e}"))
}

async fn serve(source: Source, q: Query, tx: Sender, mut closed: watch::Receiver<bool>) {
    let s = source.clone();
    let (history, mut tails) = match tokio::task::spawn_blocking(move || s.history(q)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = tx.send(Err(read_failed(e))).await;
            return;
        }
        Err(e) => {
            let _ = tx.send(Err(read_failed(e))).await;
            return;
        }
    };
    if !send_all(&tx, history).await || !q.follow {
        return;
    }
    let source = Arc::new(source);
    let mut every = tokio::time::interval(FOLLOW_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            _ = closed.wait_for(|c| *c) => return,
            () = tx.closed() => return,
        }
        // Removed: its directory went with it.
        if !source.dir.exists() {
            return;
        }
        let s = source.clone();
        let polled = tokio::task::spawn_blocking(move || {
            let r = s.poll(&mut tails);
            (r, tails)
        })
        .await;
        let new = match polled {
            Ok((Ok(new), t)) => {
                tails = t;
                new
            }
            Ok((Err(e), _)) => {
                let _ = tx.send(Err(read_failed(e))).await;
                return;
            }
            Err(e) => {
                let _ = tx.send(Err(read_failed(e))).await;
                return;
            }
        };
        if !send_all(&tx, new).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use sbx_audit::{AuditLog, Event};
    use serde_json::Map;

    fn timed_lines(dir: &Path, name: &str) -> Vec<String> {
        fs::read_to_string(dir.join(name))
            .unwrap_or_default()
            .lines()
            .map(|l| l.split_once(' ').unwrap().1.to_owned())
            .collect()
    }

    fn append(path: &Path, bytes: &[u8]) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn clean_keeps_text_and_defuses_control_characters() {
        assert_eq!(clean(b"sbx-init ready\r"), "sbx-init ready");
        assert_eq!(clean(b"\x1b[1;31mred\x1b[0m plain"), "red plain");
        assert_eq!(clean(b"a\tb"), "a\tb");
        assert_eq!(
            clean(b"bell\x07 osc\x1b]0;t\x07"),
            "bell\u{fffd} osc\u{fffd}]0;t\u{fffd}"
        );
        assert_eq!(clean(b"bad \xff utf8"), "bad \u{fffd} utf8");
        assert_eq!(clean("é ✓".as_bytes()), "é ✓");
    }

    #[test]
    fn lines_are_split_at_newlines_and_cut_at_the_limit() {
        let mut partial = Vec::new();
        let mut out = Vec::new();
        split_lines(&mut partial, b"one\ntw", &mut out);
        assert_eq!(out, ["one"]);
        split_lines(&mut partial, b"o\n", &mut out);
        assert_eq!(out, ["one", "two"]);
        out.clear();
        split_lines(&mut partial, &vec![b'x'; LINE_MAX + 10], &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), LINE_MAX);
        assert_eq!(partial.len(), 10);
    }

    #[test]
    fn the_pump_stamps_lines_and_keeps_an_unfinished_one_for_later() {
        let d = tempfile::tempdir().unwrap();
        let raw = d.path().join("console.log");
        let mut pump = Pump::new(&raw);
        pump.drain(1_000, false).unwrap(); // no console yet
        append(&raw, b"[    0.000000] Booting Linux\nsbx-init re");
        pump.drain(2_000, false).unwrap();
        append(&raw, b"ady\nhalf");
        pump.drain(3_000, false).unwrap();
        let text = fs::read_to_string(d.path().join(TIMED)).unwrap();
        assert_eq!(
            text,
            "1970-01-01T00:00:02.000Z [    0.000000] Booting Linux\n\
             1970-01-01T00:00:03.000Z sbx-init ready\n"
        );
        // A new boot empties console.log; the old boot's last words stay.
        fs::write(&raw, b"").unwrap();
        append(&raw, b"again\n");
        pump.drain(4_000, false).unwrap();
        append(&raw, b"cut off");
        pump.drain(5_000, true).unwrap();
        assert_eq!(
            timed_lines(d.path(), TIMED),
            [
                "[    0.000000] Booting Linux",
                "sbx-init ready",
                "half",
                "again",
                "cut off"
            ]
        );
    }

    #[test]
    fn the_raw_console_is_emptied_once_read_far_enough() {
        let d = tempfile::tempdir().unwrap();
        let raw = d.path().join("console.log");
        let mut pump = Pump::new(&raw);
        let line = format!("{}\n", "y".repeat(1023));
        append(
            &raw,
            line.repeat((SPOOL_MAX / 1024) as usize + 1).as_bytes(),
        );
        pump.drain(1, false).unwrap();
        assert_eq!(fs::metadata(&raw).unwrap().len(), 0);
        // The VM appends: the next lines land at the start, and are read.
        append(&raw, b"after\n");
        pump.drain(2, false).unwrap();
        let lines = timed_lines(d.path(), TIMED);
        assert_eq!(lines.len(), (SPOOL_MAX / 1024) as usize + 2);
        assert_eq!(lines.last().unwrap(), "after");
    }

    #[test]
    fn a_flood_between_reads_is_skipped_and_said_so() {
        let d = tempfile::tempdir().unwrap();
        let raw = d.path().join("console.log");
        let mut pump = Pump::new(&raw);
        append(&raw, &vec![b'z'; BACKLOG_MAX as usize + 1]);
        pump.drain(1, false).unwrap();
        let lines = timed_lines(d.path(), TIMED);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("[sbxd] skipped 8388609 bytes"),
            "{lines:?}"
        );
        assert_eq!(fs::metadata(&raw).unwrap().len(), 0);
    }

    #[test]
    fn the_stamped_log_rotates_and_stays_bounded() {
        let d = tempfile::tempdir().unwrap();
        let line = "w".repeat(LINE_MAX - 1);
        let lines = vec![line; (2 * TIMED_MAX as usize) / LINE_MAX + 5];
        append_timed(d.path(), 0, &lines).unwrap();
        append_timed(d.path(), 1, &lines).unwrap();
        for name in [TIMED, TIMED_OLD] {
            let len = fs::metadata(d.path().join(name)).unwrap().len();
            assert!(len <= TIMED_MAX && len > 0, "{name}: {len}");
        }
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(d.path().join(TIMED))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_tail_reads_on_across_a_rotation() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("f.log");
        let mut t = Tail::new(path.clone());
        let all = |_: &str| true;
        assert!(t.lines(&all).unwrap().is_empty());
        append(&path, b"a\nb");
        assert_eq!(t.lines(&all).unwrap(), ["a"]);
        append(&path, b"\nc\n");
        fs::rename(&path, d.path().join("f.log.1")).unwrap();
        append(&path, b"d\n");
        assert_eq!(t.lines(&all).unwrap(), ["b", "c", "d"]);
        append(&path, b"skip\nkeep\n");
        assert_eq!(t.lines(&|l: &str| l != "skip").unwrap(), ["keep"]);
    }

    fn event(kind: &str, sandbox: &str, extra: &[(&str, Value)]) -> Event {
        let mut fields = Map::new();
        fields.insert("sandbox".into(), sandbox.into());
        for (k, v) in extra {
            fields.insert((*k).into(), v.clone());
        }
        Event {
            kind: kind.into(),
            level: "INFO".into(),
            target: "sbxd::daemon".into(),
            fields,
        }
    }

    fn source(home: &Path, id: &str) -> Source {
        let dir = home.join("sandboxes").join(id);
        fs::create_dir_all(&dir).unwrap();
        Source {
            id: id.into(),
            dir,
            audit: home.join("audit"),
        }
    }

    fn summary(entries: &[SandboxLogEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| {
                if e.source == i32::from(SandboxLogSource::Console) {
                    format!("console {}", e.text)
                } else {
                    format!("{} {}", e.kind, e.text)
                }
            })
            .collect()
    }

    #[test]
    fn events_are_this_sandboxs_since_its_last_create_without_allowed_connections() {
        let home = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&home.path().join("audit")).unwrap();
        let id = "aaaaaaaaaaaa";
        log.append(event("sandbox.start", id, &[])).unwrap(); // an earlier sandbox
        log.append(event("sandbox.create", id, &[])).unwrap();
        log.append(event("sandbox.start", "bbbbbbbbbbbb", &[]))
            .unwrap();
        log.append(event(
            "gateway.conn",
            id,
            &[("allowed", true.into()), ("host", "ok.example".into())],
        ))
        .unwrap();
        log.append(event(
            "gateway.conn",
            id,
            &[("allowed", false.into()), ("host", "no.example".into())],
        ))
        .unwrap();
        log.append(event("guest.exec", id, &[("program", "ls".into())]))
            .unwrap();
        let mut stop = event(
            "gateway.stop",
            id,
            &[
                ("message", "gateway failed".into()),
                ("error", "boom\x1b[2J".into()),
            ],
        );
        stop.level = "WARN".into();
        log.append(stop).unwrap();
        let s = source(home.path(), id);
        let (entries, _) = s.history(Query::default()).unwrap();
        assert_eq!(
            summary(&entries),
            [
                "sandbox.create ",
                "gateway.conn ",
                "gateway.stop gateway failed"
            ]
        );
        assert_eq!(entries[1].fields["host"], "no.example");
        assert_eq!(entries[1].fields["allowed"], "false");
        assert!(!entries[1].fields.contains_key("sandbox"));
        assert_eq!(entries[2].level, "WARN");
        assert_eq!(entries[2].fields["error"], "boom");
    }

    #[test]
    fn history_merges_by_time_reads_rotated_files_and_honours_since_and_tail() {
        let home = tempfile::tempdir().unwrap();
        let id = "cccccccccccc";
        let s = source(home.path(), id);
        let audit = home.path().join("audit");
        // An older, rotated audit file, then the current one.
        let log = AuditLog::open(&audit).unwrap();
        log.append(event("sandbox.create", id, &[])).unwrap();
        log.append(event("sandbox.start", id, &[])).unwrap();
        drop(log);
        // Room for a console line between the start and the stop.
        std::thread::sleep(Duration::from_millis(5));
        fs::rename(
            audit.join(sbx_audit::CURRENT),
            audit.join("audit-00000000000000000001.jsonl"),
        )
        .unwrap();
        let log = AuditLog::open(&audit).unwrap();
        let stop = log.append(event("sandbox.stop", id, &[])).unwrap();
        let stop_ms = parse_millis(&stop.ts).unwrap();
        // Console lines either side of the stop.
        append_timed(&s.dir, stop_ms - 1, &["booted".into()]).unwrap();
        append_timed(&s.dir, stop_ms + 1, &["late".into()]).unwrap();

        let (all, _) = s.history(Query::default()).unwrap();
        assert_eq!(
            summary(&all),
            [
                "sandbox.create ",
                "sandbox.start ",
                "console booted",
                "sandbox.stop ",
                "console late"
            ]
        );
        let (last2, _) = s
            .history(Query {
                tail: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(summary(&last2), ["sandbox.stop ", "console late"]);
        let (since, _) = s
            .history(Query {
                since_ms: stop_ms,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(summary(&since), ["sandbox.stop ", "console late"]);
    }

    #[test]
    fn polling_after_the_history_gives_only_what_is_new() {
        let home = tempfile::tempdir().unwrap();
        let id = "dddddddddddd";
        let s = source(home.path(), id);
        let log = AuditLog::open(&home.path().join("audit")).unwrap();
        log.append(event("sandbox.create", id, &[])).unwrap();
        append_timed(&s.dir, 1, &["old".into()]).unwrap();
        let (history, mut tails) = s.history(Query::default()).unwrap();
        assert_eq!(history.len(), 2);
        assert!(s.poll(&mut tails).unwrap().is_empty());
        log.append(event("sandbox.start", id, &[])).unwrap();
        log.append(event("sandbox.start", "eeeeeeeeeeee", &[]))
            .unwrap();
        append_timed(&s.dir, now_ms() + 60_000, &["new".into()]).unwrap();
        assert_eq!(
            summary(&s.poll(&mut tails).unwrap()),
            ["sandbox.start ", "console new"]
        );
    }
}
