//! `sbx idle`: idle auto-stop. sbxd saves and stops a running sandbox that
//! nobody has used for its idle period; the next start resumes it.

use anyhow::Result;
use sbx_proto::v1::{GetRequest, Sandbox, SetIdleStopRequest, State};

use crate::tui::ui::age;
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
                age(now, s.idle_stop_at_unix)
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
