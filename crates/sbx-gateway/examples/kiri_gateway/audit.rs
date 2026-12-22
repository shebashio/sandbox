//! Private, per-boot native decisions. The runtime supplies a fresh /lab
//! memory volume and a single writer. No reader or file I/O on the stack task.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use sbx_gateway::{Config, ConnEvent, EventSink, PolicySource};
use sbx_policy::{Destination, Policy};

const LIMIT: usize = 256 * 1024;
const QUEUE: usize = 256;

#[derive(Debug)]
struct NativeAudit {
    slot: String,
    policy: Arc<dyn PolicySource>,
    tx: mpsc::SyncSender<(ConnEvent, Arc<Policy>)>,
}

impl EventSink for NativeAudit {
    fn record(&self, mut event: ConnEvent) {
        if event.sandbox == self.slot {
            event.secrets = Vec::new();
            // Overload drops the newest decision, never stalls enforcement.
            // A reload may occur before the writer drains this decision.
            let _ = self.tx.try_send((event, self.policy.current()));
        }
    }
}

pub(super) struct Writer {
    thread: thread::JoinHandle<()>,
    done: mpsc::Receiver<()>,
}

impl Writer {
    pub(super) fn finish(self) {
        // Bound shutdown even if the container's stderr pipe is stuck.
        if self.done.recv_timeout(Duration::from_millis(500)).is_ok() {
            let _ = self.thread.join();
        }
    }
}

pub(super) fn start(dir: &Path, cfg: &mut Config) -> io::Result<Writer> {
    if !matches!(cfg.sandbox.as_str(), "a" | "b") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut journal = Some(Journal::new(dir)?);
    let (tx, rx) = mpsc::sync_channel::<(ConnEvent, Arc<Policy>)>(QUEUE);
    let (finished, done) = mpsc::channel();
    let thread = thread::Builder::new()
        .name("network-audit".into())
        .spawn(move || {
            for (event, policy) in rx {
                if let Some(log) = &mut journal
                    && log.append(&event, &policy).is_err()
                {
                    // Never append after a failed rotation or partial write.
                    journal = None;
                    let _ = writeln!(io::stderr(), "network audit file unavailable");
                }
                super::Audit.record(event);
            }
            let _ = finished.send(());
        })?;
    cfg.events = Arc::new(NativeAudit {
        slot: cfg.sandbox.clone(),
        policy: cfg.policy.clone(),
        tx,
    });
    Ok(Writer { thread, done })
}

struct Journal {
    current: PathBuf,
    previous: PathBuf,
    file: File,
    len: usize,
    seq: u64,
}

impl Journal {
    fn create(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    fn new(dir: &Path) -> io::Result<Self> {
        let current = dir.join("network.jsonl");
        let previous = dir.join("network.prev");
        // Never adopt stale files or follow links from a different boot.
        match fs::symlink_metadata(&previous) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        }
        let file = Self::create(&current)?;
        Ok(Self {
            current,
            previous,
            file,
            len: 0,
            seq: 0,
        })
    }

    fn append(&mut self, event: &ConnEvent, policy: &Policy) -> io::Result<()> {
        let line = encode(self.seq + 1, event, policy);
        if self.len + line.len() > LIMIT {
            fs::rename(&self.current, &self.previous)?;
            self.file = Self::create(&self.current)?;
            self.len = 0;
        }
        if let Err(e) = self.file.write_all(line.as_bytes()) {
            let _ = self.file.set_len(self.len as u64);
            return Err(e);
        }
        self.len += line.len();
        self.seq += 1;
        Ok(())
    }
}

// DNS and ClientHello names are guest input. In particular, the gateway's
// SNI parser accepts arbitrary ASCII. Keep only canonical names and IPs,
// excluding common credential shapes even when syntactically valid DNS.
fn destination(value: &str) -> &str {
    if value.len() > 253 || !value.is_ascii() {
        return "";
    }
    if value.parse::<IpAddr>().is_ok() {
        return value;
    }
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && matches!(Destination::parse(value), Ok(Destination::Host(name)) if name == value)
        && !value.split('.').any(credential_label)
    {
        value
    } else {
        ""
    }
}

fn credential_label(label: &str) -> bool {
    [
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "eyj",
    ]
    .iter()
    .any(|prefix| label.starts_with(prefix))
        || (label.len() >= 20
            && ["akia", "asia", "aiza"]
                .iter()
                .any(|prefix| label.starts_with(prefix)))
        || (label.len() >= 32 && label.bytes().all(|b| b.is_ascii_hexdigit()))
}

// Do not forward free-form OS errors or the raw SNI embedded in refusals.
fn reason<'a>(event: &'a ConnEvent, host: &str, sni: &str) -> &'a str {
    let text = event.reason.as_str();
    match text {
        "allowed by rule"
        | "denied by rule"
        | "no matching allow rule (default deny)"
        | "always blocked: loopback"
        | "not an Internet-class query"
        | "not a host name"
        | "too many open connections"
        | "TLS ClientHello too long to check"
        | "connection closed inside a TLS ClientHello"
        | "upstream failed: timed out connecting" => text,
        _ if text.starts_with("upstream failed: ") => "upstream failed",
        _ if text.starts_with("unreadable TLS ClientHello: ") => "unreadable TLS ClientHello",
        _ if text.starts_with("TLS server name ") => {
            if !sni.is_empty()
                && [
                    "no matching allow rule (default deny)",
                    "always blocked: loopback",
                    "denied by rule",
                ]
                .iter()
                .any(|why| text == format!("TLS server name {sni}: {why}"))
            {
                text
            } else {
                "TLS server name denied"
            }
        }
        _ if host
            .parse()
            .ok()
            .and_then(sbx_policy::hard_deny)
            .is_some_and(|why| text == format!("always blocked: {why}")) =>
        {
            text
        }
        _ if event.port.is_some_and(|port| {
            text == format!("the host is reachable only with an allow rule for localhost:{port}")
        }) =>
        {
            text
        }
        _ => "",
    }
}

fn encode(seq: u64, event: &ConnEvent, policy: &Policy) -> String {
    let host = destination(&event.host);
    let sni = destination(event.sni.as_deref().unwrap_or_default());
    let reason = reason(event, host, sni);
    // Allow only generated IDs and an exact, sanitized host. An SNI
    // refusal can refer to a different host from the one originally dialed.
    let target = if event.reason.starts_with("TLS server name ") {
        sni
    } else {
        host
    };
    let (id, resource) = event
        .rule
        .as_ref()
        .filter(|rule| {
            !target.is_empty()
                && rule.id.strip_prefix('r').is_some_and(|n| {
                    n.parse::<u64>()
                        .is_ok_and(|id| id > 0 && !n.starts_with('+'))
                })
                && (rule.resource.strip_suffix(":443") == Some(target)
                    || (!event.allowed && rule.resource == target))
                && policy
                    .rules_for(Some(&event.sandbox))
                    .any(|r| r.id == rule.id && r.resource.to_string() == rule.resource)
        })
        .map_or(("", ""), |rule| (rule.id.as_str(), rule.resource.as_str()));
    let at = event
        .at
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    // All interpolated strings are restricted above to JSON-safe ASCII.
    format!(
        concat!(
            r#"{{"seq":{},"slot":"{}","atMs":{},"host":"{}","sni":"{}","port":{},"allowed":{},"#,
            r#""ruleId":"{}","rule":"{}","reason":"{}","bytesUp":{},"bytesDown":{},"durationMs":{}}}"#,
            "\n"
        ),
        seq,
        event.sandbox,
        at,
        host,
        sni,
        event.port.unwrap_or(0),
        event.allowed,
        id,
        resource,
        reason,
        event.bytes_up,
        event.bytes_down,
        event.duration.as_millis()
    )
}

#[cfg(test)]
mod tests;
