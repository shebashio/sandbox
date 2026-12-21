//! `sbx idle`: idle auto-stop. sbxd saves and stops a running sandbox that
//! nobody has used for its idle period; the next start resumes it.

use anyhow::Result;
use sbx_proto::v1::{GetRequest, Sandbox, SetIdleStopRequest, State};

use crate::{Client, status_error};

/// Sets a sandbox's idle period (`30m`, `off`, `default`), or with no
/// setting shows it.
pub async fn run(c: &mut Client, sandbox: String, setting: Option<String>) -> Result<i32> {
    let s = match setting {
        Some(idle_stop) => c
            .sandboxes
            .set_idle_stop(SetIdleStopRequest { sandbox, idle_stop })
            .await
            .map_err(status_error)?
            .into_inner(),
        None => c
            .sandboxes
            .get(GetRequest { sandbox })
            .await
            .map_err(status_error)?
            .into_inner(),
    };
    println!(
        "{}: idle auto-stop {}",
        s.name,
        describe(&s, crate::unix_now())
    );
    Ok(0)
}

/// `1h30m`, `30m`, `45s`: whole units, largest first.
pub fn period(secs: u64) -> String {
    let mut left = secs;
    let mut out = String::new();
    for (unit, name) in [(86_400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')] {
        if left >= unit {
            out.push_str(&format!("{}{name}", left / unit));
            left %= unit;
        }
    }
    if out.is_empty() { "0s".into() } else { out }
}

/// Round up to the next minute so a fresh 2h timer still reads 2h.
/// Never round past the configured period (e.g. 90s), and show exact
/// seconds in the last minute.
fn remaining(secs: u64, timeout: u64) -> String {
    if secs < 60 {
        return period(secs);
    }
    let rounded = secs.checked_next_multiple_of(60).unwrap_or(secs);
    period(rounded.min(timeout))
}

/// The idle auto-stop line `sbx inspect` and the dashboard show: the period
/// and where it comes from, and while it runs, when it would stop. `now`
/// is Unix seconds.
pub fn describe(s: &Sandbox, now: i64) -> String {
    let from_default = if s.idle_stop.is_empty() {
        " (daemon default)"
    } else {
        ""
    };
    if s.idle_stop_secs == 0 {
        return format!("off{from_default}");
    }
    let mut out = format!("after {}{from_default}", period(s.idle_stop_secs));
    if s.state == i32::from(State::Running) {
        if s.idle_stop_at_unix == 0 {
            out.push_str("; in use (a session is open)");
        } else if s.idle_stop_at_unix <= now {
            out.push_str("; stopping now");
        } else {
            out.push_str(&format!(
                "; stops in {} if still idle",
                remaining(s.idle_stop_at_unix.abs_diff(now), s.idle_stop_secs)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox(setting: &str, secs: u64, state: State, at: i64) -> Sandbox {
        Sandbox {
            name: "app".into(),
            idle_stop: setting.into(),
            idle_stop_secs: secs,
            idle_stop_at_unix: at,
            state: state.into(),
            ..Default::default()
        }
    }

    #[test]
    fn periods_print_in_whole_units() {
        assert_eq!(period(1800), "30m");
        assert_eq!(period(5400), "1h30m");
        assert_eq!(period(90), "1m30s");
        assert_eq!(period(86_400), "1d");
        assert_eq!(period(0), "0s");
    }

    #[test]
    fn countdown_rounds_up_to_minutes_and_keeps_the_last_seconds() {
        let now = 10_000;
        for (left, want) in [
            (7200, "2h"),
            (7199, "2h"),
            (7140, "1h59m"),
            (3601, "1h1m"),
            (3600, "1h"),
            (3599, "1h"),
            (61, "2m"),
            (60, "1m"),
            (59, "59s"),
            (1, "1s"),
        ] {
            let s = sandbox("2h", 7200, State::Running, now + left);
            assert_eq!(
                describe(&s, now),
                format!("after 2h; stops in {want} if still idle"),
                "{left} seconds left"
            );
        }
    }

    #[test]
    fn inspection_rounds_only_the_countdown() {
        use crate::inspect::{Inspection, json, table};

        let now = 10_000;
        let mut s = sandbox("", 7200, State::Running, now + 7199);
        s.created_at_unix = now - 7199;
        let i = Inspection::new(s, Default::default(), vec![]);
        let text = table(&i, now);
        assert!(text.contains("after 2h (daemon default); stops in 2h if still idle"));
        assert!(text.contains("1h ago"));
        assert_eq!(json(&i)["idle_stop"]["stops_at_unix"], now + 7199);
    }

    #[test]
    fn describes_the_setting_and_the_countdown() {
        let now = 10_000;
        for (s, want) in [
            (sandbox("", 0, State::Running, 0), "off (daemon default)"),
            (sandbox("off", 0, State::Running, 0), "off"),
            (sandbox("30m", 1800, State::Stopped, 0), "after 30m"),
            (
                sandbox("", 3600, State::Stopped, 0),
                "after 1h (daemon default)",
            ),
            (
                sandbox("90s", 90, State::Running, now + 89),
                "after 1m30s; stops in 1m30s if still idle",
            ),
            (
                sandbox("30m", 1800, State::Running, now + 720),
                "after 30m; stops in 12m if still idle",
            ),
            (
                sandbox("30m", 1800, State::Running, 0),
                "after 30m; in use (a session is open)",
            ),
            (
                sandbox("30m", 1800, State::Running, now),
                "after 30m; stopping now",
            ),
        ] {
            assert_eq!(describe(&s, now), want);
        }
    }
}
