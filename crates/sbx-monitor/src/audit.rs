//! Linux audit records, as the kernel sends them to the audit daemon over
//! netlink, assembled into one [`Exec`] per successful `execve`.
//!
//! One syscall makes several records that share a serial number: SYSCALL
//! (ids, result), EXECVE (the arguments, split over several records when
//! long), CWD, PATH and PROCTITLE, then EOE to close the event. Each record's
//! text is `audit(SECONDS.MILLIS:SERIAL): key=value ...`. Strings the process
//! controls are either `"quoted"` or, when they hold spaces, quotes or
//! control characters, hex-encoded and unquoted.

use std::collections::BTreeMap;

/// Record types (`linux/audit.h`).
pub const AUDIT_SYSCALL: u16 = 1300;
pub const AUDIT_PATH: u16 = 1302;
pub const AUDIT_CWD: u16 = 1307;
pub const AUDIT_EXECVE: u16 = 1309;
pub const AUDIT_EOE: u16 = 1320;
pub const AUDIT_PROCTITLE: u16 = 1327;

/// The guest architecture's `AUDIT_ARCH_*` (`linux/audit.h`) and the
/// syscall numbers the monitor's rule matches. sbx-init is built for the
/// guest, so the target's architecture is the guest's: x86_64, else aarch64
/// (also what tests and fuzzing on any other host see).
#[cfg(target_arch = "x86_64")]
mod guest_arch {
    /// `AUDIT_ARCH_X86_64`
    pub const GUEST_AUDIT_ARCH: u32 = 0xC000_003E;
    pub const SYS_EXECVE: u32 = 59;
    pub const SYS_EXECVEAT: u32 = 322;
}
#[cfg(not(target_arch = "x86_64"))]
mod guest_arch {
    /// `AUDIT_ARCH_AARCH64`
    pub const GUEST_AUDIT_ARCH: u32 = 0xC000_00B7;
    pub const SYS_EXECVE: u32 = 221;
    pub const SYS_EXECVEAT: u32 = 281;
}
pub use guest_arch::{GUEST_AUDIT_ARCH, SYS_EXECVE, SYS_EXECVEAT};

/// An event whose EOE never came is completed this long after its first
/// record.
pub const STALE_MS: u64 = 1_000;
/// At most this many events are assembled at once; beyond it the oldest is
/// completed as it stands.
pub const MAX_PARTIAL: usize = 256;

/// A program started: one successful `execve` or `execveat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exec {
    pub serial: u64,
    /// When the kernel logged it, nanoseconds since the Unix epoch
    /// (millisecond precision).
    pub unix_nanos: i64,
    pub pid: u32,
    pub ppid: u32,
    /// Real user id.
    pub uid: u32,
    pub exe: String,
    pub argv: Vec<String>,
    pub cwd: String,
}

/// The header of one record: its timestamp and serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub unix_nanos: i64,
    pub serial: u64,
}

/// Splits `audit(1700000000.123:42): rest` into its header and the rest.
pub fn header(text: &str) -> Option<(Header, &str)> {
    let rest = text.strip_prefix("audit(")?;
    let close = rest.find("):")?;
    let (stamp, body) = (&rest[..close], &rest[close + 2..]);
    let (time, serial) = stamp.split_once(':')?;
    let (secs, millis) = time.split_once('.')?;
    let secs: i64 = secs.parse().ok()?;
    let millis: i64 = millis.parse().ok()?;
    if !(0..1000).contains(&millis) {
        return None;
    }
    let unix_nanos = secs
        .checked_mul(1_000_000_000)?
        .checked_add(millis * 1_000_000)?;
    Some((
        Header {
            unix_nanos,
            serial: serial.parse().ok()?,
        },
        body.trim_start(),
    ))
}

/// The `key=value` fields of a record body, in order. A value is a quoted
/// string (kept with its quotes, so [`string`] can tell it from hex) or a
/// run of non-space characters.
pub fn fields(body: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut rest = body.trim_end_matches(['\0', '\n']);
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else { break };
        let key = &rest[..eq];
        if key.contains(char::is_whitespace) {
            // Not a field (free text); skip the word.
            let skip = rest.find(char::is_whitespace).unwrap_or(rest.len());
            rest = &rest[skip..];
            continue;
        }
        let after = &rest[eq + 1..];
        let (value, next) = if let Some(quoted) = after.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => (&after[..end + 2], &after[end + 2..]),
                None => (after, ""),
            }
        } else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        out.push((key, value));
        rest = next;
    }
    out
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The bytes of an untrusted string field: the inside of a quoted value,
/// the decoding of a hex one, or the value as it stands (`(null)`, `?`).
pub fn string_bytes(value: &str) -> Vec<u8> {
    if let Some(inner) = value.strip_prefix('"') {
        return inner.strip_suffix('"').unwrap_or(inner).as_bytes().to_vec();
    }
    hex_bytes(value).unwrap_or_else(|| value.as_bytes().to_vec())
}

/// [`string_bytes`] as text, invalid UTF-8 replaced.
pub fn string(value: &str) -> String {
    String::from_utf8_lossy(&string_bytes(value)).into_owned()
}

fn number(fields: &[(&str, &str)], key: &str) -> Option<u64> {
    fields
        .iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| v.parse().ok())
}

fn field<'a>(fields: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// One event being put together.
#[derive(Debug, Default)]
struct Partial {
    unix_nanos: i64,
    first_seen_ms: u64,
    syscall: Option<SyscallPart>,
    argc: Option<usize>,
    /// Argument index to its bytes; split arguments are appended in order.
    args: BTreeMap<usize, Vec<u8>>,
    cwd: Option<String>,
    proctitle: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct SyscallPart {
    syscall: u32,
    success: bool,
    pid: u32,
    ppid: u32,
    uid: u32,
}

#[derive(Debug, Default)]
struct SyscallFields {
    exe: String,
}

impl Partial {
    fn add(&mut self, kind: u16, body: &str, exe: &mut SyscallFields) {
        let f = fields(body);
        match kind {
            AUDIT_SYSCALL => {
                let get = |k| number(&f, k).and_then(|v| u32::try_from(v).ok());
                if let (Some(syscall), Some(pid), Some(ppid), Some(uid)) =
                    (get("syscall"), get("pid"), get("ppid"), get("uid"))
                {
                    self.syscall = Some(SyscallPart {
                        syscall,
                        success: field(&f, "success") == Some("yes"),
                        pid,
                        ppid,
                        uid,
                    });
                }
                if let Some(v) = field(&f, "exe") {
                    exe.exe = string(v);
                }
            }
            AUDIT_EXECVE => {
                for (k, v) in &f {
                    if *k == "argc" {
                        self.argc = v.parse().ok();
                    } else if let Some(i) = arg_index(k) {
                        match i {
                            Arg::Whole(i) => {
                                self.args.insert(i, string_bytes(v));
                            }
                            Arg::Chunk(i) => {
                                self.args.entry(i).or_default().extend(string_bytes(v));
                            }
                            Arg::Len => {}
                        }
                    }
                }
            }
            AUDIT_CWD => {
                if let Some(v) = field(&f, "cwd") {
                    self.cwd = Some(string(v));
                }
            }
            AUDIT_PROCTITLE => {
                if let Some(v) = field(&f, "proctitle") {
                    self.proctitle = Some(string_bytes(v));
                }
            }
            _ => {}
        }
    }

    fn finish(self, serial: u64, exe: SyscallFields) -> Option<Exec> {
        let sc = self.syscall?;
        if !sc.success || !matches!(sc.syscall, SYS_EXECVE | SYS_EXECVEAT) {
            return None;
        }
        let mut argv: Vec<String> = if self.args.is_empty() {
            // No EXECVE record: fall back on the (truncated) proctitle.
            self.proctitle
                .unwrap_or_default()
                .split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        } else {
            self.args
                .into_values()
                .map(|a| String::from_utf8_lossy(&a).into_owned())
                .collect()
        };
        if let Some(argc) = self.argc {
            argv.truncate(argc);
        }
        Some(Exec {
            serial,
            unix_nanos: self.unix_nanos,
            pid: sc.pid,
            ppid: sc.ppid,
            uid: sc.uid,
            exe: exe.exe,
            argv,
            cwd: self.cwd.unwrap_or_default(),
        })
    }
}

enum Arg {
    /// `a3`
    Whole(usize),
    /// `a3[0]`, `a3[1]`, ...
    Chunk(usize),
    /// `a3_len`
    Len,
}

fn arg_index(key: &str) -> Option<Arg> {
    let rest = key.strip_prefix('a')?;
    if let Some(n) = rest.strip_suffix("_len") {
        return n.parse::<usize>().ok().map(|_| Arg::Len);
    }
    if let Some((n, chunk)) = rest.split_once('[') {
        chunk.strip_suffix(']')?.parse::<usize>().ok()?;
        return n.parse().ok().map(Arg::Chunk);
    }
    rest.parse().ok().map(Arg::Whole)
}

/// Puts records together into events by serial number.
#[derive(Debug, Default)]
pub struct Assembler {
    partial: BTreeMap<u64, (Partial, SyscallFields)>,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one record (its netlink message type and text), received at
    /// `now_ms` on any monotonic clock. Returns the events it completed.
    pub fn push(&mut self, kind: u16, text: &str, now_ms: u64) -> Vec<Exec> {
        let mut done = Vec::new();
        if !matches!(
            kind,
            AUDIT_SYSCALL | AUDIT_PATH | AUDIT_CWD | AUDIT_EXECVE | AUDIT_EOE | AUDIT_PROCTITLE
        ) {
            return done;
        }
        let Some((hdr, body)) = header(text) else {
            return done;
        };
        if kind == AUDIT_EOE {
            if let Some((p, exe)) = self.partial.remove(&hdr.serial)
                && let Some(e) = p.finish(hdr.serial, exe)
            {
                done.push(e);
            }
        } else {
            let (p, exe) = self.partial.entry(hdr.serial).or_insert_with(|| {
                (
                    Partial {
                        unix_nanos: hdr.unix_nanos,
                        first_seen_ms: now_ms,
                        ..Partial::default()
                    },
                    SyscallFields::default(),
                )
            });
            p.add(kind, body, exe);
        }
        while self.partial.len() > MAX_PARTIAL {
            if let Some((serial, (p, exe))) = self.partial.pop_first()
                && let Some(e) = p.finish(serial, exe)
            {
                done.push(e);
            }
        }
        done.extend(self.flush(now_ms));
        done
    }

    /// Completes events whose EOE has not come within [`STALE_MS`].
    pub fn flush(&mut self, now_ms: u64) -> Vec<Exec> {
        let stale: Vec<u64> = self
            .partial
            .iter()
            .filter(|(_, (p, _))| now_ms.saturating_sub(p.first_seen_ms) >= STALE_MS)
            .map(|(s, _)| *s)
            .collect();
        stale
            .into_iter()
            .filter_map(|s| {
                let (p, exe) = self.partial.remove(&s)?;
                p.finish(s, exe)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::LazyLock;

    /// A successful execve's SYSCALL record, for the architecture under test.
    static SYSCALL: LazyLock<String> = LazyLock::new(|| {
        format!(
            r#"audit(1765900000.123:42): arch={GUEST_AUDIT_ARCH:x} syscall={SYS_EXECVE} success=yes exit=0 a0=ffffd9c0 a1=ffffd9e0 a2=ffffda00 a3=0 items=2 ppid=812 pid=813 auid=4294967295 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=4294967295 comm="ls" exe="/usr/bin/ls" key=(null)"#
        )
    });

    fn feed(a: &mut Assembler, records: &[(u16, &str)], now: u64) -> Vec<Exec> {
        records
            .iter()
            .flat_map(|(k, t)| a.push(*k, t, now))
            .collect()
    }

    #[test]
    fn parses_the_header() {
        let (h, rest) = header("audit(1765900000.123:42): argc=1").unwrap();
        assert_eq!(h.serial, 42);
        assert_eq!(h.unix_nanos, 1_765_900_000_123_000_000);
        assert_eq!(rest, "argc=1");
        assert!(header("audit(17:42): x").is_none());
        assert!(header("nonsense").is_none());
    }

    #[test]
    fn decodes_quoted_hex_and_bare_values() {
        assert_eq!(string("\"/usr/bin/ls\""), "/usr/bin/ls");
        assert_eq!(string("2F746D702F6120622063"), "/tmp/a b c");
        assert_eq!(string("(null)"), "(null)");
        // Odd length or non-hex: kept as it stands.
        assert_eq!(string("ABC"), "ABC");
    }

    #[test]
    fn assembles_an_exec_with_quoted_and_hex_args() {
        let mut a = Assembler::new();
        let got = feed(
            &mut a,
            &[
                (AUDIT_SYSCALL, SYSCALL.as_str()),
                (
                    AUDIT_EXECVE,
                    r#"audit(1765900000.123:42): argc=3 a0="ls" a1="-la" a2=2F746D702F6D7920646972"#,
                ),
                (AUDIT_CWD, r#"audit(1765900000.123:42): cwd="/home/agent""#),
                (
                    AUDIT_PATH,
                    r#"audit(1765900000.123:42): item=0 name="/usr/bin/ls" inode=1 dev=fe:00 mode=0100755"#,
                ),
                (
                    AUDIT_PROCTITLE,
                    "audit(1765900000.123:42): proctitle=6C73002D6C61",
                ),
                (AUDIT_EOE, "audit(1765900000.123:42): "),
            ],
            0,
        );
        assert_eq!(
            got,
            [Exec {
                serial: 42,
                unix_nanos: 1_765_900_000_123_000_000,
                pid: 813,
                ppid: 812,
                uid: 1000,
                exe: "/usr/bin/ls".into(),
                argv: vec!["ls".into(), "-la".into(), "/tmp/my dir".into()],
                cwd: "/home/agent".into(),
            }]
        );
    }

    #[test]
    fn joins_a_long_argument_split_over_records() {
        let mut a = Assembler::new();
        let got = feed(
            &mut a,
            &[
                (AUDIT_SYSCALL, SYSCALL.as_str()),
                (
                    AUDIT_EXECVE,
                    r#"audit(1765900000.123:42): argc=3 a0="sh" a1="-c" a2_len=12 a2[0]=6563686F2022"#,
                ),
                (
                    AUDIT_EXECVE,
                    r#"audit(1765900000.123:42): a2[1]=6869206C6F6E67"#,
                ),
                (AUDIT_EOE, "audit(1765900000.123:42): "),
            ],
            0,
        );
        assert_eq!(got[0].argv, ["sh", "-c", "echo \"hi long"]);
    }

    #[test]
    fn ignores_failed_execs_and_other_syscalls() {
        let mut a = Assembler::new();
        let failed = SYSCALL.replace("success=yes exit=0", "success=no exit=-2");
        assert!(
            feed(
                &mut a,
                &[
                    (AUDIT_SYSCALL, &failed),
                    (AUDIT_EOE, "audit(1765900000.123:42): ")
                ],
                0
            )
            .is_empty()
        );
        // 56 is neither execve nor execveat on either architecture.
        let open = SYSCALL.replace(&format!("syscall={SYS_EXECVE} "), "syscall=56 ");
        assert!(
            feed(
                &mut a,
                &[
                    (AUDIT_SYSCALL, &open),
                    (AUDIT_EOE, "audit(1765900000.123:42): ")
                ],
                0
            )
            .is_empty()
        );
    }

    #[test]
    fn interleaved_serials_assemble_separately() {
        let mut a = Assembler::new();
        let other = SYSCALL
            .replace(":42)", ":43)")
            .replace("pid=813", "pid=900");
        let got = feed(
            &mut a,
            &[
                (AUDIT_SYSCALL, SYSCALL.as_str()),
                (AUDIT_SYSCALL, &other),
                (AUDIT_EXECVE, r#"audit(1765900000.124:43): argc=1 a0="b""#),
                (AUDIT_EXECVE, r#"audit(1765900000.123:42): argc=1 a0="a""#),
                (AUDIT_EOE, "audit(1765900000.124:43): "),
                (AUDIT_EOE, "audit(1765900000.123:42): "),
            ],
            0,
        );
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].pid, got[0].argv[0].as_str()), (900, "b"));
        assert_eq!((got[1].pid, got[1].argv[0].as_str()), (813, "a"));
    }

    #[test]
    fn an_event_without_eoe_is_completed_when_stale() {
        let mut a = Assembler::new();
        assert!(
            feed(
                &mut a,
                &[
                    (AUDIT_SYSCALL, SYSCALL.as_str()),
                    (AUDIT_EXECVE, r#"audit(1765900000.123:42): argc=1 a0="ls""#),
                ],
                100
            )
            .is_empty()
        );
        assert!(a.flush(100 + STALE_MS - 1).is_empty());
        let got = a.flush(100 + STALE_MS);
        assert_eq!(got[0].argv, ["ls"]);
    }

    #[test]
    fn falls_back_on_proctitle_without_execve() {
        let mut a = Assembler::new();
        let got = feed(
            &mut a,
            &[
                (AUDIT_SYSCALL, SYSCALL.as_str()),
                (
                    AUDIT_PROCTITLE,
                    "audit(1765900000.123:42): proctitle=6C73002D6C61",
                ),
                (AUDIT_EOE, "audit(1765900000.123:42): "),
            ],
            0,
        );
        assert_eq!(got[0].argv, ["ls", "-la"]);
    }

    #[test]
    fn too_many_open_events_complete_the_oldest() {
        let mut a = Assembler::new();
        let mut got = Vec::new();
        for serial in 0..=MAX_PARTIAL as u64 {
            let t = SYSCALL.replace(":42)", &format!(":{serial})"));
            got.extend(a.push(AUDIT_SYSCALL, &t, 0));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].serial, 0);
    }

    #[test]
    fn garbage_is_ignored() {
        let mut a = Assembler::new();
        for t in ["", "audit(", "audit(1.1:1): =", "audit(1.1:1): a0", "\0\0"] {
            assert!(a.push(AUDIT_EXECVE, t, 0).is_empty());
            assert!(a.push(AUDIT_SYSCALL, t, 0).is_empty());
        }
        assert!(a.push(1305, "audit(1.1:1): op=add_rule", 0).is_empty());
    }
}
