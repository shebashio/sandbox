//! Feeds sbxd's structured `tracing` events into the audit log.
//!
//! sbxd already logs every security-relevant action as an event with an
//! `event = "<kind>"` field. The audit layer has its own filter, so
//! `--log`/`RUST_LOG` never hides an audited event: it takes INFO and above
//! events that have an `event` field and appends those whose kind is in
//! [`AUDITED`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::{FilterFn, Filtered, filter_fn};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::{AuditLog, Event};

/// Event kinds written to the audit log: who did what to which sandbox,
/// what the policy allowed or refused, and where credentials went.
pub const AUDITED: &[&str] = &[
    "daemon.start",
    "daemon.stopping",
    "daemon.unverified_templates",
    "daemon.insecure_registry",
    "sandbox.create",
    "sandbox.start",
    "sandbox.stop",
    "sandbox.remove",
    "sandbox.exec",
    "sandbox.agent",
    "sandbox.save_failed",
    "sandbox.resume_skipped",
    "sandbox.upgrade",
    "secret.set",
    "secret.remove",
    "secret.remove_failed",
    "secret.unreadable",
    "policy.init",
    "policy.reset",
    "policy.rule.add",
    "policy.rule.remove",
    "policy.create",
    "policy.delete",
    "policy.default",
    "policy.use",
    "policy.migrate",
    "image.verified",
    "template.unverified",
    "port.publish",
    "port.unpublish",
    "gateway.conn",
    "gateway.lookup",
    "gateway.inbound",
    "gateway.intercept",
    "gateway.secret",
    "guest.exec",
    "guest.exit",
    "guest.activity_lost",
    "guest.activity_unavailable",
    // A sandbox lost its network, or a published port could not be had:
    // shown by `sbx logs` next to the sandbox's lifecycle.
    "gateway.stop",
    "port.unavailable",
    "sandbox.idle_stop",
    "sandbox.idle_setting",
    "sandbox.checkpoint",
    "sandbox.restore",
    "sandbox.checkpoint_remove",
];

fn candidate(meta: &Metadata<'_>) -> bool {
    meta.is_event() && *meta.level() <= Level::INFO && meta.fields().field("event").is_some()
}

/// The audit layer for a subscriber, with its own filter.
pub fn layer<S>(log: Arc<AuditLog>) -> Filtered<AuditLayer, FilterFn, S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    AuditLayer {
        log,
        failed: AtomicBool::new(false),
    }
    .with_filter(filter_fn(candidate))
}

/// See [`layer`].
#[derive(Debug)]
pub struct AuditLayer {
    log: Arc<AuditLog>,
    failed: AtomicBool,
}

impl<S: Subscriber> Layer<S> for AuditLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut v = Collect::default();
        event.record(&mut v);
        let Some(kind) = v.kind.filter(|k| AUDITED.contains(&k.as_str())) else {
            return;
        };
        let meta = event.metadata();
        let ev = Event {
            kind,
            level: meta.level().to_string(),
            target: meta.target().to_owned(),
            fields: v.fields,
        };
        match self.log.append(ev) {
            Ok(_) => {
                self.failed.store(false, Ordering::Relaxed);
            }
            // Not through tracing: this layer would see it. Once per outage.
            Err(e) if !self.failed.swap(true, Ordering::Relaxed) => {
                eprintln!("sbxd: audit log write failed: {e}");
            }
            Err(_) => {}
        }
    }
}

#[derive(Default)]
struct Collect {
    kind: Option<String>,
    fields: Map<String, Value>,
}

impl Collect {
    fn put(&mut self, field: &Field, value: Value) {
        self.fields.insert(field.name().to_owned(), value);
    }
}

impl Visit for Collect {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "event" {
            self.kind = Some(value.to_owned());
        } else {
            self.put(field, value.into());
        }
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, value.into());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        // `%x` fields arrive here too, formatted with Display.
        let text = format!("{value:?}");
        if field.name() == "event" {
            self.kind = Some(text.trim_matches('"').to_owned());
        } else {
            self.put(field, text.into());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::{CURRENT, Record, verify};
    use tracing_subscriber::layer::SubscriberExt as _;

    fn records(dir: &std::path::Path) -> Vec<Record> {
        std::fs::read_to_string(dir.join(CURRENT))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn audited_events_are_written_whatever_the_log_filter() {
        let d = tempfile::tempdir().unwrap();
        let log = Arc::new(AuditLog::open(d.path()).unwrap());
        // The console filter shows errors only; the audit layer filters alone.
        let sub = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::sink)
                    .with_filter(tracing_subscriber::EnvFilter::new("error")),
            )
            .with(layer(log));
        tracing::subscriber::with_default(sub, || {
            let id = "6898484723e6";
            tracing::info!(event = "sandbox.exec", sandbox = %id, program = "true", tty = false, pid = 7_u64, "ran");
            tracing::info!(event = "guest.ready", sandbox = %id); // not audited
            tracing::debug!(event = "sandbox.exec", sandbox = %id); // below INFO
            tracing::info!(sandbox = %id, "no event field");
            tracing::warn!(event = "secret.unreadable", service = "anthropic", scope = ?Some("global"));
        });
        let r = records(d.path());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, "sandbox.exec");
        assert_eq!(r[0].level, "INFO");
        assert_eq!(r[0].fields["sandbox"], "6898484723e6");
        assert_eq!(r[0].fields["program"], "true");
        assert_eq!(r[0].fields["tty"], false);
        assert_eq!(r[0].fields["pid"], 7);
        assert_eq!(r[0].fields["message"], "ran");
        assert!(!r[0].fields.contains_key("event"));
        assert_eq!(r[1].kind, "secret.unreadable");
        assert_eq!(r[1].level, "WARN");
        assert_eq!(r[1].fields["scope"], "Some(\"global\")");
        assert_eq!(verify(d.path()).unwrap().records, 2);
    }

    #[test]
    fn every_audited_kind_is_logged_somewhere() {
        // Guards the list against typos and renamed events.
        fn sources(dir: &std::path::Path, out: &mut String) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push_str(&std::fs::read_to_string(&path).unwrap());
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut all = String::new();
        for c in ["sbxd", "sbx-gateway", "sbx-image"] {
            sources(&crates.join(c).join("src"), &mut all);
        }
        for kind in AUDITED {
            assert!(
                all.contains(&format!("event = \"{kind}\"")),
                "{kind} is never logged"
            );
        }
    }
}
