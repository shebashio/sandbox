//! Idle auto-stop: sbxd saves and stops a running sandbox that nobody has
//! used for its idle period, as a plain `sbx stop` would, so the next
//! `sbx start`, `attach` or `run` resumes it where it was.
//!
//! A sandbox is in use while any of these keeps happening:
//!
//! - an exec stream is open through sbxd (`sbx run`, `attach`, `exec`,
//!   `shell`, the dashboard's shell); its end counts too;
//! - its guest uses more than [`CPU_BUSY_PERCENT`] of one CPU between two
//!   checks, or does not report its CPU at all;
//! - the gateway finishes an outbound connection it allowed, or a host
//!   connection arrives on one of its published ports;
//! - it starts, or its idle setting changes.
//!
//! It is stopped once the last of these is older than its idle period.
//! Refused lookups and connections do not count: a process retrying a
//! blocked host is not someone using the sandbox.
//!
//! Whether to stop is [`decide`], a pure function of the last activity, the
//! time now and the period. [`Daemon::check_idle`] takes the time as an
//! argument, so tests drive it without waiting; [`spawn`] runs it every
//! [`CHECK_EVERY`].

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt as _};
use sbx_driver::VmStatus;
use sbx_gateway::{ConnEvent, EventSink};
use sbx_proto::v1::{GuestStats, Sandbox};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::daemon::{Daemon, Error, Result, View};

/// How often running sandboxes are checked.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);

/// Guest CPU use, in percent of one CPU averaged between two checks, above
/// which a sandbox is in use. An idle guest (the kernel, sbx-init, an
/// agent waiting on the network) stays well under it.
pub const CPU_BUSY_PERCENT: f64 = 5.0;

/// The shortest and longest idle periods accepted.
pub const MIN_PERIOD: Duration = Duration::from_secs(60);
pub const MAX_PERIOD: Duration = Duration::from_secs(30 * 86_400);

/// A sandbox's own idle auto-stop setting, kept in its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Setting {
    /// Follow the daemon's default (`sbxd --idle-stop`).
    #[default]
    Default,
    /// Never stop it for being idle, whatever the default.
    Off,
    /// Stop it after this many seconds idle.
    After(u64),
}

impl Setting {
    /// Parses `off`, `default`, or a period such as `30m` (see
    /// [`parse_period`]).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "off" => Ok(Self::Off),
            "default" => Ok(Self::Default),
            other => parse_period(other).map(|d| Self::After(d.as_secs())),
        }
    }

    /// The period in force, given the daemon's default; `None` when the
    /// sandbox is never stopped for being idle.
    pub fn period(self, default: Option<Duration>) -> Option<Duration> {
        match self {
            Self::Default => default,
            Self::Off => None,
            Self::After(secs) => Some(Duration::from_secs(secs)),
        }
    }

    /// How the API shows it: empty for the default, `off`, or a period.
    pub fn label(self) -> String {
        match self {
            Self::Default => String::new(),
            Self::Off => "off".into(),
            Self::After(secs) => format_period(Duration::from_secs(secs)),
        }
    }
}

/// Parses a period of whole units, largest first: `90s`, `30m`, `2h`,
/// `1h30m`, `1d`. It must be between [`MIN_PERIOD`] and [`MAX_PERIOD`].
pub fn parse_period(s: &str) -> Result<Duration, String> {
    let bad = || format!("{s:?} is not a period such as 30m, 2h or 1h30m (or off)");
    let mut secs: u64 = 0;
    let mut digits = String::new();
    let mut last_unit = u64::MAX;
    for c in s.trim().chars() {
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
        // Each unit once, largest first: "1h30m", not "30m1h" or "1m1m".
        if digits.is_empty() || unit >= last_unit {
            return Err(bad());
        }
        last_unit = unit;
        let n: u64 = digits.parse().map_err(|_| bad())?;
        secs = n
            .checked_mul(unit)
            .and_then(|v| secs.checked_add(v))
            .ok_or_else(bad)?;
        digits.clear();
    }
    if !digits.is_empty() || last_unit == u64::MAX {
        return Err(bad());
    }
    let d = Duration::from_secs(secs);
    if !(MIN_PERIOD..=MAX_PERIOD).contains(&d) {
        return Err(format!(
            "the idle period must be between {} and {}",
            format_period(MIN_PERIOD),
            format_period(MAX_PERIOD)
        ));
    }
    Ok(d)
}

/// `1h30m`, `30m`, `45s`: whole units, largest first.
pub fn format_period(d: Duration) -> String {
    let mut left = d.as_secs();
    if left == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    for (unit, name) in [(86_400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')] {
        if left >= unit {
            out.push_str(&format!("{}{name}", left / unit));
            left %= unit;
        }
    }
    out
}

/// What to do about a running sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No idle period applies.
    Off,
    /// Idle for less than its period; stopped after `remaining` more.
    Wait { remaining: Duration },
    /// Idle for its whole period: save and stop it.
    Stop { idle_for: Duration },
}

/// Whether a sandbox last used at `last_activity` is due to stop at `now`.
pub fn decide(last_activity: Instant, now: Instant, period: Option<Duration>) -> Verdict {
    let Some(period) = period else {
        return Verdict::Off;
    };
    let idle_for = now.saturating_duration_since(last_activity);
    match period.checked_sub(idle_for) {
        Some(remaining) if !remaining.is_zero() => Verdict::Wait { remaining },
        _ => Verdict::Stop { idle_for },
    }
}

/// Whether a guest with `cpus` CPUs used more than [`CPU_BUSY_PERCENT`] of
/// one CPU between two `(busy, total)` tick samples. `total` counts every
/// CPU's ticks, so `busy / total` is a share of the whole VM.
pub fn cpu_busy(before: (u64, u64), after: (u64, u64), cpus: u32) -> bool {
    let busy = after.0.saturating_sub(before.0);
    let total = after.1.saturating_sub(before.1);
    if total == 0 {
        // No time passed, or the counters restarted with the guest.
        return false;
    }
    #[allow(clippy::cast_precision_loss)]
    let share = busy as f64 / total as f64;
    share * f64::from(cpus.max(1)) * 100.0 > CPU_BUSY_PERCENT
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    last: Instant,
    /// Exec streams open now.
    sessions: usize,
    /// The last CPU sample, `(busy, total)` ticks.
    cpu: Option<(u64, u64)>,
}

impl Seen {
    fn new(at: Instant) -> Self {
        Self {
            last: at,
            sessions: 0,
            cpu: None,
        }
    }
}

/// When each sandbox was last used, and what is using it now.
#[derive(Debug, Default)]
pub struct Activity {
    sandboxes: Mutex<HashMap<String, Seen>>,
}

impl Activity {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Seen>> {
        self.sandboxes.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Records that `id` was used at `at` (never moving its clock back).
    pub fn touch(&self, id: &str, at: Instant) {
        let mut all = self.lock();
        let seen = all.entry(id.to_owned()).or_insert_with(|| Seen::new(at));
        seen.last = seen.last.max(at);
    }

    /// A (re)started sandbox: its clock starts at `at` and its CPU counters
    /// start over with the guest.
    pub fn restart(&self, id: &str, at: Instant) {
        let mut all = self.lock();
        let seen = all.entry(id.to_owned()).or_insert_with(|| Seen::new(at));
        seen.last = at;
        seen.cpu = None;
    }

    /// Forgets a removed sandbox.
    pub fn forget(&self, id: &str) {
        self.lock().remove(id);
    }

    /// When `id` was last used, if it has been since sbxd started.
    pub fn last(&self, id: &str) -> Option<Instant> {
        self.lock().get(id).map(|s| s.last)
    }

    /// Whether an exec stream into `id` is open.
    pub fn in_session(&self, id: &str) -> bool {
        self.lock().get(id).is_some_and(|s| s.sessions > 0)
    }

    /// Marks `id` in use until the returned guard is dropped.
    pub fn session(self: &Arc<Self>, id: &str) -> Session {
        let mut all = self.lock();
        let now = Instant::now();
        let seen = all.entry(id.to_owned()).or_insert_with(|| Seen::new(now));
        seen.sessions += 1;
        seen.last = seen.last.max(now);
        Session {
            activity: self.clone(),
            id: id.to_owned(),
        }
    }

    /// Takes a CPU sample of `id`; returns whether its guest was busy since
    /// the last one. The first sample after a start only sets the baseline.
    pub fn sample_cpu(&self, id: &str, stats: &GuestStats, cpus: u32, at: Instant) -> bool {
        let mut all = self.lock();
        let seen = all.entry(id.to_owned()).or_insert_with(|| Seen::new(at));
        let now = (stats.cpu_busy_ticks, stats.cpu_total_ticks);
        let busy = seen.cpu.is_some_and(|before| cpu_busy(before, now, cpus));
        seen.cpu = Some(now);
        busy
    }
}

/// An open exec stream. Its end counts as use too.
#[derive(Debug)]
pub struct Session {
    activity: Arc<Activity>,
    id: String,
}

impl Session {
    /// Keeps the session open for as long as `stream` lives.
    pub fn hold<S>(self, stream: S) -> Pin<Box<dyn Stream<Item = S::Item> + Send>>
    where
        S: Stream + Send + 'static,
    {
        Box::pin(stream.map(move |item| {
            let _open = &self;
            item
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut all = self.activity.lock();
        if let Some(seen) = all.get_mut(&self.id) {
            seen.sessions = seen.sessions.saturating_sub(1);
            seen.last = seen.last.max(Instant::now());
        }
    }
}

/// Passes gateway events on, counting each outbound connection the gateway
/// allowed as use of its sandbox when it finishes.
#[derive(Debug)]
struct Watch {
    inner: Arc<dyn EventSink>,
    activity: Arc<Activity>,
}

impl EventSink for Watch {
    fn record(&self, event: ConnEvent) {
        if event.allowed && event.port.is_some() {
            self.activity.touch(&event.sandbox, Instant::now());
        }
        self.inner.record(event);
    }
}

/// Idle auto-stop's state in the daemon.
#[derive(Debug, Default)]
pub struct Idle {
    pub activity: Arc<Activity>,
    /// The period for sandboxes that follow the default (`sbxd
    /// --idle-stop`); `None`: off.
    pub default: Option<Duration>,
}

impl Idle {
    /// A gateway event sink that forwards to `inner` and records use.
    pub fn events(&self, inner: Arc<dyn EventSink>) -> Arc<dyn EventSink> {
        Arc::new(Watch {
            inner,
            activity: self.activity.clone(),
        })
    }
}

/// What the API shows about a sandbox's idle auto-stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleView {
    pub setting: String,
    pub period_secs: u64,
    pub stops_at_unix: i64,
}

impl IdleView {
    pub fn apply(self, s: &mut Sandbox) {
        s.idle_stop = self.setting;
        s.idle_stop_secs = self.period_secs;
        s.idle_stop_at_unix = self.stops_at_unix;
    }
}

impl Daemon {
    /// Sets the period for sandboxes that follow the default.
    #[must_use]
    pub fn with_idle_stop_default(mut self, period: Option<Duration>) -> Self {
        self.idle.default = period;
        self
    }

    /// A sandbox's idle setting, the period in force, and while it runs
    /// idle, when it will stop.
    pub fn idle_view(&self, v: &View) -> IdleView {
        let id = &v.record.id;
        let period = v.record.idle_stop.period(self.idle.default);
        let activity = &self.idle.activity;
        let stops_at_unix = match period {
            Some(_) if v.status == VmStatus::Running && !activity.in_session(id) => {
                let now = Instant::now();
                match decide(activity.last(id).unwrap_or(now), now, period) {
                    Verdict::Wait { remaining } => crate::daemon::now_unix()
                        .saturating_add(i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX)),
                    // Due at the next check.
                    Verdict::Stop { .. } => crate::daemon::now_unix(),
                    Verdict::Off => 0,
                }
            }
            _ => 0,
        };
        IdleView {
            setting: v.record.idle_stop.label(),
            period_secs: period.map_or(0, |d| d.as_secs()),
            stops_at_unix,
        }
    }

    /// Changes a sandbox's idle setting (`sbx idle`). Its idle clock starts
    /// over, so giving a long-idle sandbox a period does not stop it at once.
    pub async fn set_idle_stop(&self, query: &str, setting: &str) -> Result<View> {
        if setting.trim().is_empty() {
            return Err(Error::Invalid(
                "give a period such as 30m, off, or default".into(),
            ));
        }
        let setting = Setting::parse(setting).map_err(Error::Invalid)?;
        let rec = self.store.resolve(query)?;
        let lock = self.lock_for(&rec.id);
        let _guard = lock.lock().await;
        let mut rec = self.store.resolve(&rec.id)?;
        rec.idle_stop = setting;
        self.store.insert(rec.clone())?;
        self.idle.activity.touch(&rec.id, Instant::now());
        info!(
            event = "sandbox.idle_setting",
            sandbox = %rec.id,
            setting = %match setting {
                Setting::Default => "default".to_owned(),
                other => other.label(),
            }
        );
        self.get(&rec.id).await
    }

    /// Saves and stops every running sandbox that has been idle for its
    /// period as of `now`; returns their ids. Run every [`CHECK_EVERY`].
    pub async fn check_idle(&self, now: Instant) -> Vec<String> {
        let default = self.idle.default;
        let watched: Vec<_> = self
            .store
            .list()
            .into_iter()
            .filter_map(|r| r.idle_stop.period(default).map(|p| (r, p)))
            .collect();
        if watched.is_empty() {
            return Vec::new();
        }
        let stats: HashMap<String, GuestStats> = self.stats().await.into_iter().collect();
        let activity = &self.idle.activity;
        let mut stopped = Vec::new();
        for (rec, period) in watched {
            if !matches!(self.driver.status(&rec.id).await, Ok(VmStatus::Running)) {
                continue;
            }
            let cpu_busy = match stats.get(&rec.id) {
                Some(s) => activity.sample_cpu(&rec.id, s, rec.cpus, now),
                // Too old to report its CPU, or too busy to answer in time:
                // assume it is in use.
                None => true,
            };
            if cpu_busy || activity.in_session(&rec.id) {
                activity.touch(&rec.id, now);
            }
            let last = activity.last(&rec.id).unwrap_or(now);
            if !matches!(decide(last, now, Some(period)), Verdict::Stop { .. }) {
                continue;
            }
            match self.stop_idle(&rec.id, now).await {
                Ok(true) => stopped.push(rec.id),
                Ok(false) => {}
                Err(e) => {
                    warn!(event = "sandbox.idle_stop_failed", sandbox = %rec.id, error = %e);
                }
            }
        }
        stopped
    }

    /// Stops `id` if, under its lock, it is still running and idle for its
    /// period: a session may have opened, or its setting changed, since the
    /// check.
    async fn stop_idle(&self, id: &str, now: Instant) -> Result<bool> {
        let lock = self.lock_for(id);
        let _guard = lock.lock().await;
        let Some(rec) = self.store.get(id) else {
            return Ok(false);
        };
        let activity = &self.idle.activity;
        if activity.in_session(id) || self.driver.status(id).await? != VmStatus::Running {
            return Ok(false);
        }
        let period = rec.idle_stop.period(self.idle.default);
        let last = activity.last(id).unwrap_or(now);
        let Verdict::Stop { idle_for } = decide(last, now, period) else {
            return Ok(false);
        };
        self.stop_locked(id, false).await?;
        info!(
            event = "sandbox.idle_stop",
            sandbox = %id,
            name = %rec.name,
            idle_secs = idle_for.as_secs(),
            period_secs = period.map_or(0, |d| d.as_secs()),
        );
        Ok(true)
    }
}

/// The periodic idle check; stop it with [`Monitor::shutdown`].
#[derive(Debug)]
pub struct Monitor {
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Monitor {
    /// Stops checking, letting a stop already under way finish.
    pub async fn shutdown(mut self) {
        drop(self.stop.take());
        let _ = (&mut self.task).await;
    }
}

/// Checks `daemon`'s sandboxes every [`CHECK_EVERY`].
pub fn spawn(daemon: Arc<Daemon>) -> Monitor {
    let (tx, mut rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut every = tokio::time::interval(CHECK_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = every.tick() => {
                    daemon.check_idle(Instant::now()).await;
                }
            }
        }
    });
    Monitor {
        stop: Some(tx),
        task,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn periods_parse_and_print() {
        for (text, secs, shown) in [
            ("30m", 1800, "30m"),
            ("2h", 7200, "2h"),
            ("1h30m", 5400, "1h30m"),
            ("90s", 90, "1m30s"),
            ("1d", 86_400, "1d"),
            (" 45m ", 2700, "45m"),
        ] {
            let d = parse_period(text).unwrap();
            assert_eq!(d.as_secs(), secs, "{text}");
            assert_eq!(format_period(d), shown);
        }
        for bad in [
            "",
            "30",
            "m",
            "-5m",
            "30x",
            "1.5h",
            "30m1h",
            "1m1m",
            "30 m",
            "0m",
            "59s",
            "31d",
            "99999999999999999999d",
        ] {
            assert!(parse_period(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn settings_parse_and_resolve_against_the_default() {
        assert_eq!(Setting::parse("off").unwrap(), Setting::Off);
        assert_eq!(Setting::parse("default").unwrap(), Setting::Default);
        assert_eq!(Setting::parse("30m").unwrap(), Setting::After(1800));
        assert!(Setting::parse("soon").is_err());
        let default = Some(Duration::from_secs(600));
        assert_eq!(Setting::Default.period(default), default);
        assert_eq!(Setting::Default.period(None), None);
        assert_eq!(Setting::Off.period(default), None, "off beats the default");
        assert_eq!(
            Setting::After(60).period(default),
            Some(Duration::from_secs(60))
        );
        assert_eq!(Setting::Default.label(), "");
        assert_eq!(Setting::Off.label(), "off");
        assert_eq!(Setting::After(5400).label(), "1h30m");
    }

    #[test]
    fn settings_round_trip_through_json() {
        for s in [Setting::Default, Setting::Off, Setting::After(1800)] {
            let text = serde_json::to_string(&s).unwrap();
            assert_eq!(serde_json::from_str::<Setting>(&text).unwrap(), s);
        }
    }

    #[test]
    fn decides_from_last_activity_now_and_period() {
        let t0 = Instant::now();
        let p = Some(30 * MIN);
        assert_eq!(decide(t0, t0 + 2 * 60 * MIN, None), Verdict::Off);
        assert_eq!(
            decide(t0, t0 + 10 * MIN, p),
            Verdict::Wait {
                remaining: 20 * MIN
            }
        );
        assert_eq!(
            decide(t0, t0 + 30 * MIN, p),
            Verdict::Stop { idle_for: 30 * MIN },
            "stops once the whole period has passed"
        );
        assert_eq!(
            decide(t0, t0 + 45 * MIN, p),
            Verdict::Stop { idle_for: 45 * MIN }
        );
        // Activity after `now` (a check that started earlier) is not idle.
        assert_eq!(
            decide(t0 + MIN, t0, p),
            Verdict::Wait {
                remaining: 30 * MIN
            }
        );
    }

    #[test]
    fn cpu_busy_is_a_share_of_one_cpu() {
        // 2 CPUs, 1000 ticks across both: 30 busy ticks is 6% of one CPU.
        assert!(cpu_busy((0, 0), (30, 1000), 2));
        // 20 busy ticks is 4% of one CPU.
        assert!(!cpu_busy((0, 0), (20, 1000), 2));
        // One busy CPU of 64 is 1.6% of the VM but a whole CPU.
        assert!(cpu_busy((100, 6400), (200, 12_800), 64));
        assert!(!cpu_busy((5, 10), (5, 10), 2), "no time passed");
        assert!(!cpu_busy((500, 9000), (10, 100), 2), "counters restarted");
    }

    #[test]
    fn the_first_cpu_sample_only_sets_a_baseline() {
        let a = Activity::default();
        let t = Instant::now();
        let stats = |busy, total| GuestStats {
            cpu_busy_ticks: busy,
            cpu_total_ticks: total,
            ..Default::default()
        };
        assert!(!a.sample_cpu("s", &stats(900, 1000), 2, t));
        assert!(a.sample_cpu("s", &stats(1900, 2000), 2, t));
        assert!(!a.sample_cpu("s", &stats(1900, 3000), 2, t));
        // A restart drops the baseline: the guest's counters start over.
        a.restart("s", t);
        assert!(!a.sample_cpu("s", &stats(1000, 1100), 2, t));
    }

    #[test]
    fn sessions_hold_a_sandbox_in_use_and_their_end_counts() {
        let a = Arc::new(Activity::default());
        let t0 = Instant::now();
        a.restart("s", t0);
        let one = a.session("s");
        let two = a.session("s");
        assert!(a.in_session("s"));
        drop(one);
        assert!(a.in_session("s"), "one still open");
        drop(two);
        assert!(!a.in_session("s"));
        assert!(a.last("s").unwrap() >= t0);
        // A session outliving its sandbox's record does no harm.
        let late = a.session("gone");
        a.forget("gone");
        drop(late);
        assert_eq!(a.last("gone"), None);
    }

    #[tokio::test]
    async fn a_held_stream_keeps_its_session() {
        let a = Arc::new(Activity::default());
        let s = a.session("s").hold(futures::stream::iter([1, 2]));
        assert!(a.in_session("s"));
        let got: Vec<i32> = s.collect().await;
        assert_eq!(got, [1, 2]);
        assert!(!a.in_session("s"), "dropping the stream ends the session");
    }

    #[test]
    fn touch_never_moves_the_clock_back() {
        let a = Activity::default();
        let t0 = Instant::now();
        a.touch("s", t0 + MIN);
        a.touch("s", t0);
        assert_eq!(a.last("s"), Some(t0 + MIN));
        a.restart("s", t0);
        assert_eq!(a.last("s"), Some(t0), "a restart resets it");
    }

    #[derive(Debug, Default)]
    struct Count(Mutex<usize>);

    impl EventSink for Count {
        fn record(&self, _event: ConnEvent) {
            *self.0.lock().unwrap() += 1;
        }
    }

    fn event(sandbox: &str, allowed: bool, port: Option<u16>) -> ConnEvent {
        ConnEvent {
            sandbox: sandbox.into(),
            at: std::time::SystemTime::now(),
            host: "api.example.com".into(),
            port,
            sni: None,
            allowed,
            rule: None,
            reason: String::new(),
            bytes_up: 1,
            bytes_down: 1,
            duration: Duration::from_millis(1),
            secrets: Vec::new(),
        }
    }

    #[test]
    fn allowed_connections_count_as_use_refused_ones_do_not() {
        let idle = Idle::default();
        let inner = Arc::new(Count::default());
        let sink = idle.events(inner.clone());
        sink.record(event("refused", false, Some(443)));
        sink.record(event("lookup", true, None));
        assert_eq!(idle.activity.last("refused"), None);
        assert_eq!(idle.activity.last("lookup"), None);
        sink.record(event("used", true, Some(443)));
        assert!(idle.activity.last("used").is_some());
        assert_eq!(*inner.0.lock().unwrap(), 3, "every event is passed on");
    }
}
