//! What every sandbox's gateway decided, for `sbx policy log`.
//!
//! The gateway reports one event per refused lookup, refused connection
//! and finished connection. Here they are folded into one entry per
//! (sandbox, verdict, host, port, rule, reason), counted, and kept in memory
//! only: the log starts empty each time the daemon starts. The daemon's own
//! structured log (`gateway.conn`, `gateway.lookup`) has every event.
//!
//! Live events also go to a broadcast channel for `sbx policy log -f`,
//! closed when the daemon shuts down so that followers end and the API
//! server can stop.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use sbx_gateway::{ConnEvent, EventSink};
use tokio::sync::broadcast;

/// How many distinct entries are kept before the least recently seen go.
pub const DEFAULT_CAPACITY: usize = 4096;

/// How many live events a slow follower may fall behind before it skips.
const FOLLOW_BACKLOG: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    sandbox: String,
    allowed: bool,
    host: String,
    port: Option<u16>,
    rule_id: Option<String>,
    reason: String,
}

/// Everything recorded for one (sandbox, verdict, host, port, rule, reason).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub sandbox: String,
    pub allowed: bool,
    pub host: String,
    /// `None` for a DNS lookup.
    pub port: Option<u16>,
    pub rule_id: Option<String>,
    pub rule: Option<String>,
    pub reason: String,
    /// The TLS server name last asked for.
    pub sni: Option<String>,
    pub count: u64,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Every connection's time open, added up.
    pub duration: Duration,
    /// Services whose stored secret the gateway sent for these connections.
    pub secrets: std::collections::BTreeSet<String>,
}

impl Entry {
    fn new(ev: &ConnEvent) -> Self {
        Self {
            sandbox: ev.sandbox.clone(),
            allowed: ev.allowed,
            host: ev.host.clone(),
            port: ev.port,
            rule_id: ev.rule.as_ref().map(|r| r.id.clone()),
            rule: ev.rule.as_ref().map(|r| r.resource.clone()),
            reason: ev.reason.clone(),
            sni: None,
            count: 0,
            first_seen: ev.at,
            last_seen: ev.at,
            bytes_up: 0,
            bytes_down: 0,
            duration: Duration::ZERO,
            secrets: std::collections::BTreeSet::new(),
        }
    }

    fn add(&mut self, ev: &ConnEvent) {
        self.count += 1;
        self.first_seen = self.first_seen.min(ev.at);
        self.last_seen = self.last_seen.max(ev.at);
        self.bytes_up = self.bytes_up.saturating_add(ev.bytes_up);
        self.bytes_down = self.bytes_down.saturating_add(ev.bytes_down);
        self.duration = self.duration.saturating_add(ev.duration);
        if let Some(rule) = &ev.rule {
            // A rule's resource is fixed for its id; keep the text current.
            self.rule = Some(rule.resource.clone());
        }
        if ev.sni.is_some() {
            self.sni.clone_from(&ev.sni);
        }
        self.secrets.extend(ev.secrets.iter().cloned());
    }

    /// The entry for one event on its own, as a follower sees it.
    pub fn of(ev: &ConnEvent) -> Self {
        let mut entry = Self::new(ev);
        entry.add(ev);
        entry
    }
}

#[derive(Debug)]
pub struct ConnLog {
    entries: Mutex<HashMap<Key, Entry>>,
    capacity: usize,
    /// `None` once closed.
    live: Mutex<Option<broadcast::Sender<ConnEvent>>>,
}

impl Default for ConnLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl ConnLog {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            capacity: capacity.max(1),
            live: Mutex::new(Some(broadcast::channel(FOLLOW_BACKLOG).0)),
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Entry>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Entries for one sandbox, or every sandbox: the blocked first, then
    /// the allowed, each most recently seen first and at most `limit` long
    /// (0 for no limit).
    pub fn query(&self, sandbox: Option<&str>, limit: usize) -> Vec<Entry> {
        let mut all: Vec<Entry> = self
            .entries()
            .values()
            .filter(|e| sandbox.is_none_or(|s| e.sandbox == s))
            .cloned()
            .collect();
        all.sort_by(|a, b| {
            a.allowed
                .cmp(&b.allowed)
                .then(b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.host.cmp(&b.host))
        });
        if limit == 0 {
            return all;
        }
        let (blocked, allowed): (Vec<_>, Vec<_>) = all.into_iter().partition(|e| !e.allowed);
        blocked
            .into_iter()
            .take(limit)
            .chain(allowed.into_iter().take(limit))
            .collect()
    }

    fn live(&self) -> std::sync::MutexGuard<'_, Option<broadcast::Sender<ConnEvent>>> {
        self.live.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every event from now on, until [`close`](Self::close).
    pub fn subscribe(&self) -> broadcast::Receiver<ConnEvent> {
        match &*self.live() {
            Some(tx) => tx.subscribe(),
            // Already closed: a receiver whose sender is gone ends at once.
            None => broadcast::channel(1).1,
        }
    }

    /// Ends every follower, now and later. Recording carries on.
    pub fn close(&self) {
        self.live().take();
    }

    /// Forgets a removed sandbox.
    pub fn remove_sandbox(&self, sandbox: &str) {
        self.entries().retain(|k, _| k.sandbox != sandbox);
    }
}

impl EventSink for ConnLog {
    fn record(&self, event: ConnEvent) {
        let key = Key {
            sandbox: event.sandbox.clone(),
            allowed: event.allowed,
            host: event.host.clone(),
            port: event.port,
            rule_id: event.rule.as_ref().map(|r| r.id.clone()),
            reason: event.reason.clone(),
        };
        {
            let mut entries = self.entries();
            if !entries.contains_key(&key) && entries.len() >= self.capacity {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    entries.remove(&oldest);
                }
            }
            entries
                .entry(key)
                .or_insert_with(|| Entry::new(&event))
                .add(&event);
        }
        // No followers is not an error.
        if let Some(tx) = &*self.live() {
            let _ = tx.send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use sbx_gateway::RuleRef;

    fn ev(sandbox: &str, host: &str, port: Option<u16>, allowed: bool, secs: u64) -> ConnEvent {
        ConnEvent {
            sandbox: sandbox.into(),
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
            host: host.into(),
            port,
            sni: None,
            secrets: Vec::new(),
            allowed,
            rule: allowed.then(|| RuleRef {
                id: "r1".into(),
                resource: host.into(),
            }),
            reason: if allowed {
                "allowed by rule"
            } else {
                "no matching allow rule"
            }
            .into(),
            bytes_up: 10,
            bytes_down: 100,
            duration: Duration::from_millis(5),
        }
    }

    #[test]
    fn folds_repeats_into_one_entry() {
        let log = ConnLog::default();
        log.record(ev("a", "api.github.com", Some(443), true, 1));
        let mut later = ev("a", "api.github.com", Some(443), true, 9);
        later.sni = Some("api.github.com".into());
        log.record(later);
        log.record(ev("a", "example.com", None, false, 5));
        let got = log.query(None, 0);
        assert_eq!(got.len(), 2);
        assert!(!got[0].allowed, "blocked come first");
        let e = &got[1];
        assert_eq!((e.count, e.bytes_up, e.bytes_down), (2, 20, 200));
        assert_eq!(e.duration, Duration::from_millis(10));
        assert_eq!(
            e.first_seen,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1)
        );
        assert_eq!(e.last_seen, SystemTime::UNIX_EPOCH + Duration::from_secs(9));
        assert_eq!(e.sni.as_deref(), Some("api.github.com"));
        assert_eq!(e.rule.as_deref(), Some("api.github.com"));
    }

    #[test]
    fn a_different_port_or_reason_is_a_different_entry() {
        let log = ConnLog::default();
        log.record(ev("a", "github.com", Some(443), false, 1));
        log.record(ev("a", "github.com", Some(22), false, 2));
        let mut other = ev("a", "github.com", Some(22), false, 3);
        other.reason = "always blocked: loopback".into();
        log.record(other);
        assert_eq!(log.query(None, 0).len(), 3);
    }

    #[test]
    fn filters_by_sandbox_and_limits_each_section() {
        let log = ConnLog::default();
        for i in 0..5 {
            log.record(ev("a", &format!("b{i}.example"), Some(443), false, i));
            log.record(ev("a", &format!("a{i}.example"), Some(443), true, i));
        }
        log.record(ev("b", "other.example", Some(443), false, 100));
        let got = log.query(Some("a"), 2);
        let hosts: Vec<_> = got.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(
            hosts,
            ["b4.example", "b3.example", "a4.example", "a3.example"]
        );
        assert_eq!(log.query(Some("b"), 0).len(), 1);
        log.remove_sandbox("a");
        assert_eq!(log.query(None, 0).len(), 1);
    }

    #[test]
    fn evicts_the_least_recently_seen() {
        let log = ConnLog::with_capacity(2);
        log.record(ev("a", "one.example", Some(443), false, 1));
        log.record(ev("a", "two.example", Some(443), false, 2));
        // Seeing "one" again makes "two" the oldest.
        log.record(ev("a", "one.example", Some(443), false, 3));
        log.record(ev("a", "three.example", Some(443), false, 4));
        let mut hosts: Vec<_> = log.query(None, 0).into_iter().map(|e| e.host).collect();
        hosts.sort();
        assert_eq!(hosts, ["one.example", "three.example"]);
    }

    #[tokio::test]
    async fn followers_see_each_event() {
        let log = ConnLog::default();
        let mut rx = log.subscribe();
        log.record(ev("a", "example.com", None, false, 1));
        let got = rx.recv().await.unwrap();
        assert_eq!(got.host, "example.com");
        assert_eq!(Entry::of(&got).count, 1);
        log.close();
        assert!(rx.recv().await.is_err(), "closing ends followers");
        assert!(log.subscribe().recv().await.is_err(), "and later ones");
        log.record(ev("a", "example.com", None, false, 2));
        assert_eq!(log.query(None, 0)[0].count, 2, "recording carries on");
    }
}
