//! The sbxd audit log: an append-only file of JSON lines, one per
//! security-relevant event, each carrying the hash of the line before it.
//!
//! A line is a JSON object whose members come in a fixed order and end with
//! the line's own hash:
//!
//! ```text
//! {"seq":7,"ts":"2026-12-16T10:31:32.876Z","kind":"sandbox.stop","level":"INFO",
//!  "target":"sbxd::daemon","fields":{"sandbox":"6898484723e6","mode":"saved"},
//!  "prev":"<hash of line 6>","hash":"<hash of this line>"}
//! ```
//!
//! `hash` is the hex SHA-256 of the line's bytes with the trailing
//! `,"hash":"…"` member removed (so it ends in `}`). The first line ever
//! written has `prev` = 64 zeros and `seq` = 1. Editing, inserting, removing
//! or reordering lines breaks the chain, which [`verify`] reports with the
//! file and line. Cutting lines off the end cannot be detected from the file
//! alone: that is what exporting each line as it is written ([`OtlpSink`])
//! is for.
//!
//! The current file is `audit.jsonl`; at [`MAX_FILE_BYTES`] it is renamed to
//! `audit-<first seq, 20 digits>.jsonl` and the chain continues in a new one.
//! Rotated files are never deleted by sbxd.

pub mod explorer;
mod layer;
mod otlp;
pub mod time;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub use layer::{AUDITED, layer};
pub use otlp::OtlpSink;

/// `prev` of the first line ever written.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// The file being appended to, in the audit directory.
pub const CURRENT: &str = "audit.jsonl";
/// Size at which the current file is rotated.
pub const MAX_FILE_BYTES: u64 = 64 << 20;

const HASH_KEY: &str = ",\"hash\":\"";
/// `,"hash":"` + 64 hex digits + `"}`.
const HASH_SUFFIX_LEN: usize = HASH_KEY.len() + 64 + 2;
/// The most of a file's end read to find its last line.
const TAIL_BYTES: u64 = 1 << 20;

/// Errors opening or writing the log.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("audit log: {0}")]
    Io(#[from] io::Error),
    #[error(
        "audit log {}: {reason}; run `sbx audit verify`, and move the file aside to start a new chain",
        file.display()
    )]
    Corrupt { file: PathBuf, reason: String },
    #[error("OTLP export: {0}")]
    Otlp(String),
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub level: String,
    pub target: String,
    pub fields: Map<String, Value>,
    pub prev: String,
    pub hash: String,
}

/// The hashed part of a line: [`Record`] without `hash`, members in order.
#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    ts: &'a str,
    kind: &'a str,
    level: &'a str,
    target: &'a str,
    fields: &'a Map<String, Value>,
    prev: &'a str,
}

/// An event to append.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub kind: String,
    pub level: String,
    pub target: String,
    pub fields: Map<String, Value>,
}

impl Event {
    /// An INFO event of the log's own (target `sbx_audit`).
    pub fn internal(kind: &str, fields: Map<String, Value>) -> Self {
        Self {
            kind: kind.to_owned(),
            level: "INFO".to_owned(),
            target: "sbx_audit".to_owned(),
            fields,
        }
    }
}

/// Where each line also goes once it is on disk.
pub trait Sink: Send + Sync + std::fmt::Debug {
    fn export(&self, record: &Record);
    /// Flushes what is buffered; called when sbxd stops.
    fn shutdown(&self) {}
}

/// Encodes a line (without its newline) and returns it with its hash.
fn encode(seq: u64, ts: &str, ev: &Event, prev: &str) -> (String, String) {
    let body = Body {
        seq,
        ts,
        kind: &ev.kind,
        level: &ev.level,
        target: &ev.target,
        fields: &ev.fields,
        prev,
    };
    // Serializing a struct of strings, integers and a JSON map cannot fail.
    let mut line = serde_json::to_string(&body).unwrap_or_default();
    let hash = hex::encode(Sha256::digest(line.as_bytes()));
    line.pop(); // the closing brace
    line.push_str(HASH_KEY);
    line.push_str(&hash);
    line.push_str("\"}");
    (line, hash)
}

/// Checks a line's own hash and parses it.
fn decode(line: &str) -> Result<Record, String> {
    if line.len() < HASH_SUFFIX_LEN || !line.ends_with("\"}") {
        return Err("not an audit line".to_owned());
    }
    let split = line.len() - HASH_SUFFIX_LEN;
    let (head, suffix) = line
        .split_at_checked(split)
        .ok_or("invalid hash boundary")?;
    let claimed = suffix
        .strip_prefix(HASH_KEY)
        .and_then(|s| s.strip_suffix("\"}"))
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("no trailing hash")?;
    let actual = hex::encode(Sha256::new_with_prefix(head).chain_update("}").finalize());
    if actual != claimed {
        return Err(format!("hash mismatch (line hashes to {actual})"));
    }
    let record: Record = serde_json::from_str(line).map_err(|_| "bad audit JSON")?;
    if record.hash != claimed {
        return Err("hash member does not match the line".to_owned());
    }
    Ok(record)
}

fn rotated_name(first_seq: u64) -> String {
    format!("audit-{first_seq:020}.jsonl")
}

/// The log's files, oldest first: rotated ones, then the current one.
pub fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut rotated = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let digits = name
            .strip_prefix("audit-")
            .and_then(|n| n.strip_suffix(".jsonl"));
        if digits.is_some_and(|d| d.len() == 20 && d.bytes().all(|b| b.is_ascii_digit())) {
            rotated.push(dir.join(name));
        }
    }
    rotated.sort();
    let current = dir.join(CURRENT);
    if current.exists() {
        rotated.push(current);
    }
    Ok(rotated)
}

/// The last complete line of `file`, and the bytes after it (a line cut
/// short by a crash).
fn last_line(file: &mut File) -> io::Result<(Option<String>, u64)> {
    let len = file.metadata()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    let Some(end) = tail.iter().rposition(|&b| b == b'\n') else {
        if start == 0 {
            return Ok((None, len));
        }
        return Err(io::Error::other("last line longer than 1 MiB"));
    };
    let torn = (tail.len() - end - 1) as u64;
    let begin = tail[..end]
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .or((start == 0).then_some(0))
        .ok_or_else(|| io::Error::other("last line longer than 1 MiB"))?;
    let line = String::from_utf8(tail[begin..end].to_vec())
        .map_err(|_| io::Error::other("last line is not UTF-8"))?;
    Ok((Some(line), torn))
}

fn first_line(path: &Path) -> io::Result<Option<String>> {
    let mut line = String::new();
    let n = BufReader::new(File::open(path)?).read_line(&mut line)?;
    Ok((n > 0 && line.ends_with('\n')).then(|| line.trim_end_matches('\n').to_owned()))
}

fn open_current(dir: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join(CURRENT))
}

#[derive(Debug)]
struct State {
    file: File,
    size: u64,
    /// `seq` of the current file's first line (the next one if it is empty).
    first_seq: u64,
    next_seq: u64,
    prev: String,
}

/// The audit log of one sbxd home, open for appending.
#[derive(Debug)]
pub struct AuditLog {
    dir: PathBuf,
    state: Mutex<State>,
    sinks: Vec<Box<dyn Sink>>,
}

impl AuditLog {
    /// Opens (creating) the log in `dir` and continues its chain. A line cut
    /// short by a crash is dropped and the drop logged (`audit.truncated`);
    /// a last line that fails its own hash is refused.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let current = dir.join(CURRENT);
        let corrupt = |file: &Path, reason: String| Error::Corrupt {
            file: file.to_owned(),
            reason,
        };
        let mut file = open_current(dir)?;
        let (last, torn) = last_line(&mut file).map_err(|e| corrupt(&current, e.to_string()))?;
        let mut size = file.metadata()?.len();
        if torn > 0 {
            size -= torn;
            file.set_len(size)?;
        }
        let tip = match last {
            Some(line) => Some(decode(&line).map_err(|r| corrupt(&current, r))?),
            None => {
                // An empty current file: the chain goes on from the newest
                // rotated one, if any.
                let rotated = files(dir)?.into_iter().rfind(|p| *p != current);
                match rotated {
                    Some(path) => {
                        let mut f = File::open(&path)?;
                        let (line, _) =
                            last_line(&mut f).map_err(|e| corrupt(&path, e.to_string()))?;
                        let line = line.ok_or_else(|| corrupt(&path, "empty".to_owned()))?;
                        Some(decode(&line).map_err(|r| corrupt(&path, r))?)
                    }
                    None => None,
                }
            }
        };
        let (next_seq, prev) = tip.map_or((1, GENESIS.to_owned()), |r| (r.seq + 1, r.hash));
        let first_seq = if size == 0 {
            next_seq
        } else {
            let line = first_line(&current)?
                .ok_or_else(|| corrupt(&current, "no complete first line".to_owned()))?;
            decode(&line).map_err(|r| corrupt(&current, r))?.seq
        };
        let log = Self {
            dir: dir.to_owned(),
            state: Mutex::new(State {
                file,
                size,
                first_seq,
                next_seq,
                prev,
            }),
            sinks: Vec::new(),
        };
        if torn > 0 {
            let mut fields = Map::new();
            fields.insert("bytes".to_owned(), torn.into());
            log.append(Event::internal("audit.truncated", fields))?;
        }
        Ok(log)
    }

    /// Also sends every line written from now on to `sink`.
    #[must_use]
    pub fn with_sink(mut self, sink: Box<dyn Sink>) -> Self {
        self.sinks.push(sink);
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Appends `ev` as the next line, rotating first if the file is full,
    /// then hands the record to the sinks.
    pub fn append(&self, ev: Event) -> Result<Record, Error> {
        let record = {
            let mut st = self.lock();
            let ts = time::now_rfc3339();
            let seq = st.next_seq;
            let (line, hash) = encode(seq, &ts, &ev, &st.prev);
            let len = line.len() as u64 + 1;
            if st.size > 0 && st.size + len > MAX_FILE_BYTES {
                st.file.sync_all()?;
                fs::rename(
                    self.dir.join(CURRENT),
                    self.dir.join(rotated_name(st.first_seq)),
                )?;
                st.file = open_current(&self.dir)?;
                st.size = 0;
                st.first_seq = seq;
            }
            let mut buf = line.into_bytes();
            buf.push(b'\n');
            // One write of the whole line to an O_APPEND file.
            st.file.write_all(&buf)?;
            st.size += len;
            st.next_seq = seq + 1;
            let prev = std::mem::replace(&mut st.prev, hash.clone());
            Record {
                seq,
                ts,
                kind: ev.kind,
                level: ev.level,
                target: ev.target,
                fields: ev.fields,
                prev,
                hash,
            }
        };
        for sink in &self.sinks {
            sink.export(&record);
        }
        Ok(record)
    }

    /// Flushes the file and the sinks.
    pub fn shutdown(&self) {
        let _ = self.lock().file.sync_all();
        for sink in &self.sinks {
            sink.shutdown();
        }
    }
}

/// What [`verify`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub files: usize,
    pub records: u64,
    /// `seq` of the first line present (1 unless old files were removed).
    pub first_seq: u64,
    pub last_seq: u64,
    pub last_hash: String,
    /// Whether the chain starts at the first line ever written.
    pub from_genesis: bool,
}

/// Where and why verification failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}:{line}: {reason}", file.display())]
pub struct VerifyError {
    pub file: PathBuf,
    /// 1-based; 0 for a file that cannot be read.
    pub line: usize,
    pub reason: String,
}

/// Checks every line of the log in `dir`: each line's own hash, `seq`
/// increasing by one, and `prev` naming the line before, across files.
pub fn verify(dir: &Path) -> Result<Report, VerifyError> {
    visit(dir, |_| {})
}

fn visit(dir: &Path, mut accept: impl FnMut(&Record)) -> Result<Report, VerifyError> {
    let fail = |file: &Path, line: usize, reason: String| VerifyError {
        file: file.to_owned(),
        line,
        reason,
    };
    let paths = files(dir).map_err(|e| fail(dir, 0, e.to_string()))?;
    let mut tip: Option<(u64, String)> = None;
    let mut report = Report {
        files: paths.len(),
        records: 0,
        first_seq: 0,
        last_seq: 0,
        last_hash: GENESIS.to_owned(),
        from_genesis: true,
    };
    for path in &paths {
        let file = File::open(path).map_err(|e| fail(path, 0, e.to_string()))?;
        // Snapshot the length so a busy daemon cannot keep the scan running.
        let len = file
            .metadata()
            .map_err(|e| fail(path, 0, e.to_string()))?
            .len();
        let mut reader = BufReader::new(file.take(len));
        let mut text = String::new();
        for n in 1.. {
            text.clear();
            if reader
                .read_line(&mut text)
                .map_err(|e| fail(path, n, e.to_string()))?
                == 0
            {
                if reader.get_ref().limit() != 0 {
                    return Err(fail(path, n, "file shortened during verification".into()));
                }
                break;
            }
            let line = text
                .strip_suffix('\n')
                .ok_or_else(|| fail(path, n, "incomplete last line".into()))?;
            let line = line.strip_suffix('\r').unwrap_or(line);
            let record = decode(line).map_err(|r| fail(path, n, r))?;
            match &tip {
                None => {
                    report.first_seq = record.seq;
                    report.from_genesis = record.seq == 1 && record.prev == GENESIS;
                    if record.seq == 1 && record.prev != GENESIS {
                        return Err(fail(path, n, "first line does not start the chain".into()));
                    }
                }
                Some((seq, hash)) => {
                    if seq.checked_add(1) != Some(record.seq) {
                        return Err(fail(path, n, format!("seq {} follows {seq}", record.seq)));
                    }
                    if record.prev != *hash {
                        return Err(fail(
                            path,
                            n,
                            format!("prev does not match the hash of seq {seq}"),
                        ));
                    }
                }
            }
            accept(&record);
            report.records += 1;
            report.last_seq = record.seq;
            tip = Some((record.seq, record.hash));
        }
    }
    if let Some((_, hash)) = tip {
        report.last_hash = hash;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn ev(kind: &str, n: u64) -> Event {
        let mut fields = Map::new();
        fields.insert("n".to_owned(), n.into());
        fields.insert("sandbox".to_owned(), "abc".into());
        Event {
            kind: kind.to_owned(),
            level: "INFO".to_owned(),
            target: "test".to_owned(),
            fields,
        }
    }

    fn write(dir: &Path, n: u64) -> AuditLog {
        let log = AuditLog::open(dir).unwrap();
        for i in 0..n {
            log.append(ev("sandbox.exec", i)).unwrap();
        }
        log
    }

    fn lines(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join(CURRENT))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn rewrite(dir: &Path, lines: &[String]) {
        let mut s = lines.join("\n");
        s.push('\n');
        fs::write(dir.join(CURRENT), s).unwrap();
    }

    #[test]
    fn a_fresh_log_chains_from_genesis_and_verifies() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), 3);
        let r = verify(d.path()).unwrap();
        assert_eq!((r.records, r.first_seq, r.last_seq), (3, 1, 3));
        assert!(r.from_genesis);
        let first: Record = serde_json::from_str(&lines(d.path())[0]).unwrap();
        assert_eq!(first.prev, GENESIS);
        assert_eq!(first.kind, "sandbox.exec");
    }

    #[test]
    fn the_hash_covers_the_line_without_its_hash_member() {
        let (line, hash) = encode(1, "t", &ev("k", 1), GENESIS);
        let body = &line[..line.len() - HASH_SUFFIX_LEN];
        assert_eq!(
            hex::encode(Sha256::digest(format!("{body}}}").as_bytes())),
            hash
        );
        assert!(line.starts_with(
            r#"{"seq":1,"ts":"t","kind":"k","level":"INFO","target":"test","fields":{"#
        ));
        assert_eq!(decode(&line).unwrap().hash, hash);
    }

    #[test]
    fn reopening_continues_the_chain() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 2));
        drop(write(d.path(), 2));
        let r = verify(d.path()).unwrap();
        assert_eq!((r.records, r.last_seq), (4, 4));
    }

    #[test]
    fn an_edited_line_is_caught() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 3));
        let mut l = lines(d.path());
        l[1] = l[1].replace("\"abc\"", "\"xyz\"");
        rewrite(d.path(), &l);
        let e = verify(d.path()).unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.reason.contains("hash mismatch"), "{e}");
    }

    #[test]
    fn a_removed_or_reordered_line_is_caught() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 4));
        let l = lines(d.path());
        rewrite(d.path(), &[l[0].clone(), l[2].clone(), l[3].clone()]);
        assert_eq!(verify(d.path()).unwrap_err().line, 2);
        rewrite(
            d.path(),
            &[l[0].clone(), l[2].clone(), l[1].clone(), l[3].clone()],
        );
        assert!(
            verify(d.path())
                .unwrap_err()
                .reason
                .contains("seq 3 follows 1")
        );
    }

    #[test]
    fn a_rehashed_forgery_still_breaks_the_next_link() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 3));
        let mut l = lines(d.path());
        let old: Record = serde_json::from_str(&l[1]).unwrap();
        let mut forged = ev("sandbox.exec", 99);
        forged.fields.insert("sandbox".to_owned(), "forged".into());
        l[1] = encode(old.seq, &old.ts, &forged, &old.prev).0;
        rewrite(d.path(), &l);
        let e = verify(d.path()).unwrap_err();
        assert_eq!(e.line, 3);
        assert!(e.reason.contains("prev does not match"), "{e}");
    }

    #[test]
    fn a_torn_last_line_is_dropped_and_logged_on_open() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 2));
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join(CURRENT))
            .unwrap();
        f.write_all(b"{\"seq\":3,\"ts\"").unwrap();
        assert!(verify(d.path()).unwrap_err().reason.contains("incomplete"));
        let log = AuditLog::open(d.path()).unwrap();
        log.append(ev("after", 0)).unwrap();
        let r = verify(d.path()).unwrap();
        assert_eq!(r.records, 4);
        let l = lines(d.path());
        let truncated: Record = serde_json::from_str(&l[2]).unwrap();
        assert_eq!(truncated.kind, "audit.truncated");
        assert_eq!(truncated.fields["bytes"], 13);
    }

    #[test]
    fn a_corrupt_tail_refuses_to_open() {
        let d = tempfile::tempdir().unwrap();
        drop(write(d.path(), 2));
        let mut l = lines(d.path());
        l[1] = l[1].replace("\"abc\"", "\"xyz\"");
        rewrite(d.path(), &l);
        let e = AuditLog::open(d.path()).unwrap_err();
        assert!(matches!(e, Error::Corrupt { .. }), "{e}");
    }

    #[test]
    fn rotation_keeps_one_chain_across_files() {
        let d = tempfile::tempdir().unwrap();
        let log = write(d.path(), 2);
        // Rotate by hand at the size limit: rename as append would.
        {
            let mut st = log.lock();
            st.size = MAX_FILE_BYTES;
        }
        log.append(ev("rotated", 0)).unwrap();
        log.append(ev("rotated", 1)).unwrap();
        drop(log);
        assert!(d.path().join(rotated_name(1)).exists());
        assert_eq!(lines(d.path()).len(), 2);
        let r = verify(d.path()).unwrap();
        assert_eq!((r.files, r.records, r.last_seq), (2, 4, 4));
        // An empty current file continues from the newest rotated one.
        fs::write(d.path().join(CURRENT), "").unwrap();
        let log = AuditLog::open(d.path()).unwrap();
        assert_eq!(log.append(ev("x", 0)).unwrap().seq, 3);
    }

    #[test]
    fn removing_old_files_is_reported_not_failed() {
        let d = tempfile::tempdir().unwrap();
        let log = write(d.path(), 2);
        log.lock().size = MAX_FILE_BYTES;
        log.append(ev("rotated", 0)).unwrap();
        drop(log);
        fs::remove_file(d.path().join(rotated_name(1))).unwrap();
        let r = verify(d.path()).unwrap();
        assert_eq!((r.first_seq, r.records), (3, 1));
        assert!(!r.from_genesis);
    }

    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("audit");
        drop(write(&dir, 1));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(CURRENT)), 0o600);
    }

    #[derive(Debug, Default)]
    struct Collect(Mutex<Vec<Record>>);
    impl Sink for std::sync::Arc<Collect> {
        fn export(&self, r: &Record) {
            self.0.lock().unwrap().push(r.clone());
        }
    }

    #[test]
    fn sinks_get_each_record_as_written() {
        let d = tempfile::tempdir().unwrap();
        let c = std::sync::Arc::new(Collect::default());
        let log = AuditLog::open(d.path())
            .unwrap()
            .with_sink(Box::new(c.clone()));
        let r = log.append(ev("k", 1)).unwrap();
        assert_eq!(c.0.lock().unwrap().as_slice(), &[r]);
    }
}
