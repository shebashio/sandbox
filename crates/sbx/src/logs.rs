//! `sbx logs`: what a sandbox logged (its guest console and sbxd's events
//! about it), merged by time. sbxd serves them; nothing here reads its
//! files.

use std::io::Write as _;
use std::time::Duration;

use anyhow::{Result, bail};
use sbx_audit::time::format_millis;
use sbx_proto::v1::{SandboxLogEntry, SandboxLogSource, SandboxLogsRequest};

use crate::{Client, status_error};

/// `sbx logs` arguments.
#[derive(Debug, clap::Args)]
pub struct LogsArgs {
    /// Sandbox name or id.
    pub sandbox: String,
    /// Keep printing new lines as they are logged, until interrupted.
    #[arg(short, long)]
    pub follow: bool,
    /// Only what was logged in this last stretch: `30s`, `10m`, `2h`,
    /// `1d`, or a mix such as `1h30m`.
    #[arg(long, value_name = "DUR", value_parser = parse_duration)]
    pub since: Option<Duration>,
    /// Only the last N lines of what is already logged.
    #[arg(short = 'n', long = "tail", value_name = "N")]
    pub tail: Option<u32>,
    /// One JSON object per line.
    #[arg(long)]
    pub json: bool,
}

/// Parses `30s`, `10m`, `2h`, `1d`, `1h30m`; a bare number is seconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let bad = || format!("{s:?} is not a duration such as 30s, 10m, 2h, 1d or 1h30m");
    if s.is_empty() {
        return Err(bad());
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    let mut total: u64 = 0;
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        let n: u64 = digits.parse().map_err(|_| bad())?;
        digits.clear();
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(bad)?;
    }
    if !digits.is_empty() {
        return Err(bad());
    }
    Ok(Duration::from_secs(total))
}

fn is_console(e: &SandboxLogEntry) -> bool {
    e.source == i32::from(SandboxLogSource::Console)
}

/// Whether an entry is a warning or an error from sbxd.
pub fn is_alert(e: &SandboxLogEntry) -> bool {
    matches!(e.level.as_str(), "WARN" | "ERROR")
}

/// An event's fields as `key=value`, sorted by key; values with spaces (or
/// none) quoted.
fn fields_text(e: &SandboxLogEntry) -> String {
    let mut keys: Vec<&String> = e.fields.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| {
            let v = &e.fields[k];
            if v.is_empty() || v.contains(char::is_whitespace) || v.contains('"') {
                format!("{k}={v:?}")
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What an entry says, without its time: the console line, or sbxd's
/// event as `kind [LEVEL] message key=value…`.
pub fn entry_body(e: &SandboxLogEntry) -> String {
    if is_console(e) {
        return e.text.clone();
    }
    let mut parts = vec![e.kind.clone()];
    if is_alert(e) {
        parts.push(e.level.clone());
    }
    if !e.text.is_empty() {
        parts.push(e.text.clone());
    }
    let fields = fields_text(e);
    if !fields.is_empty() {
        parts.push(fields);
    }
    parts.join(" ")
}

/// Where an entry came from: `console` or `sbxd`.
pub fn source_name(e: &SandboxLogEntry) -> &'static str {
    if is_console(e) { "console" } else { "sbxd" }
}

/// One line of `sbx logs`: UTC time, source, what it says.
pub fn entry_line(e: &SandboxLogEntry) -> String {
    format!(
        "{} {:<7} {}",
        format_millis(e.time_unix_ms),
        source_name(e),
        entry_body(e)
    )
}

/// One entry as `sbx logs --json` prints it.
pub fn entry_json(e: &SandboxLogEntry) -> serde_json::Value {
    let mut v = serde_json::json!({
        "time": format_millis(e.time_unix_ms),
        "time_unix_ms": e.time_unix_ms,
        "source": source_name(e),
        "text": e.text,
    });
    if !is_console(e) {
        v["kind"] = e.kind.clone().into();
        v["level"] = e.level.clone().into();
        v["fields"] = serde_json::to_value(&e.fields).unwrap_or_default();
    }
    v
}

/// The request for `args`, `since` counted back from `now_ms`.
pub fn request(args: &LogsArgs, now_ms: i64) -> SandboxLogsRequest {
    let since_unix_ms = args.since.map_or(0, |d| {
        now_ms.saturating_sub(i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    });
    SandboxLogsRequest {
        sandbox: args.sandbox.clone(),
        follow: args.follow,
        since_unix_ms: since_unix_ms.max(0),
        tail: args.tail.unwrap_or(0),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub async fn run(c: &mut Client, args: LogsArgs) -> Result<i32> {
    if args.tail == Some(0) {
        bail!("-n must be at least 1");
    }
    let mut stream = c
        .sandboxes
        .logs(request(&args, now_ms()))
        .await
        .map_err(status_error)?
        .into_inner();
    let mut out = std::io::stdout().lock();
    while let Some(e) = stream.message().await.map_err(status_error)? {
        if args.json {
            writeln!(out, "{}", entry_json(&e))?;
        } else {
            writeln!(out, "{}", entry_line(&e))?;
        }
        if args.follow {
            out.flush()?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        let secs = |s: &str| parse_duration(s).map(|d| d.as_secs());
        assert_eq!(secs("90"), Ok(90));
        assert_eq!(secs("30s"), Ok(30));
        assert_eq!(secs("10m"), Ok(600));
        assert_eq!(secs("2h"), Ok(7200));
        assert_eq!(secs("1d"), Ok(86_400));
        assert_eq!(secs("1h30m"), Ok(5400));
        for bad in [
            "",
            "m",
            "10x",
            "1h30",
            "-5m",
            "1.5h",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    fn console(ms: i64, text: &str) -> SandboxLogEntry {
        SandboxLogEntry {
            time_unix_ms: ms,
            source: SandboxLogSource::Console.into(),
            text: text.into(),
            ..Default::default()
        }
    }

    fn event(level: &str, text: &str, fields: &[(&str, &str)]) -> SandboxLogEntry {
        SandboxLogEntry {
            time_unix_ms: 1_797_330_692_876,
            source: SandboxLogSource::Daemon.into(),
            text: text.into(),
            kind: "sandbox.start".into(),
            level: level.into(),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn lines_say_when_where_and_what() {
        assert_eq!(
            entry_line(&console(1_797_330_692_876, "sbx-init ready")),
            "2026-12-15T10:31:32.876Z console sbx-init ready"
        );
        assert_eq!(
            entry_line(&event("INFO", "", &[("mode", "boot"), ("ms", "812")])),
            "2026-12-15T10:31:32.876Z sbxd    sandbox.start mode=boot ms=812"
        );
        assert_eq!(
            entry_body(&event(
                "WARN",
                "gateway failed",
                &[("error", "broken pipe"), ("a", "")]
            )),
            "sandbox.start WARN gateway failed a=\"\" error=\"broken pipe\""
        );
    }

    #[test]
    fn json_has_the_event_parts_only_for_events() {
        let c = entry_json(&console(0, "hi"));
        assert_eq!(c["source"], "console");
        assert_eq!(c["time"], "1970-01-01T00:00:00.000Z");
        assert!(c.get("kind").is_none());
        let e = entry_json(&event("INFO", "", &[("mode", "boot")]));
        assert_eq!(e["source"], "sbxd");
        assert_eq!(e["kind"], "sandbox.start");
        assert_eq!(e["fields"]["mode"], "boot");
    }

    #[test]
    fn since_counts_back_from_now() {
        let args = LogsArgs {
            sandbox: "s".into(),
            follow: true,
            since: Some(Duration::from_secs(60)),
            tail: Some(5),
            json: false,
        };
        let r = request(&args, 100_000);
        assert_eq!((r.since_unix_ms, r.tail, r.follow), (40_000, 5, true));
        let r = request(&args, 1_000);
        assert_eq!(r.since_unix_ms, 0);
    }
}
