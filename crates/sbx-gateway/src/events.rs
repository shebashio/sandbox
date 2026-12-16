//! What the gateway decided, one event per refused lookup, refused
//! connection and finished connection, for the audit log (`sbx policy log`).

use std::fmt::Debug;
use std::time::{Duration, SystemTime};

use sbx_policy::Verdict;

/// The rule that decided an event: its id and its resource as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleRef {
    pub id: String,
    pub resource: String,
}

impl RuleRef {
    pub(crate) fn of(verdict: &Verdict) -> Option<Self> {
        verdict.rule.as_ref().map(|r| Self {
            id: r.id.clone(),
            resource: r.resource.to_string(),
        })
    }
}

/// One decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnEvent {
    /// Sandbox id.
    pub sandbox: String,
    /// When it started: the lookup, or the guest's SYN.
    pub at: SystemTime,
    /// The name the guest asked for, or the address it used.
    pub host: String,
    /// `None` for a DNS lookup.
    pub port: Option<u16>,
    /// The server name a TLS client asked for, when it was read.
    pub sni: Option<String>,
    pub allowed: bool,
    pub rule: Option<RuleRef>,
    pub reason: String,
    /// Bytes from the guest to upstream, and back. Zero when refused.
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// How long the connection was open. Zero when refused.
    pub duration: Duration,
    /// Services whose stored secret the gateway sent in place of the
    /// guest's placeholder on this connection (never the values).
    pub secrets: Vec<String>,
}

/// Where events go. Called on the gateway's own task, so it must not block.
pub trait EventSink: Send + Sync + Debug + 'static {
    fn record(&self, event: ConnEvent);
}

/// A sink that keeps nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoEvents;

impl EventSink for NoEvents {
    fn record(&self, _event: ConnEvent) {}
}
