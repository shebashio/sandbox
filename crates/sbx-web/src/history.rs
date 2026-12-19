//! One bounded window per CLI run or authenticated SSE connection.
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use sbx_proto::local::Client;
use sbx_proto::v1::{GetRequest, GuestStats, LogEntry, LogRequest, SandboxStatsRequest};
use serde::Serialize;
use tonic::Status;

pub const CAPACITY: usize = 120;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    pub sandbox_id: String,
    pub samples: VecDeque<Sample>,
    #[serde(skip)]
    previous: Option<GuestStats>,
    #[serde(skip)]
    counters: HashMap<LogKey, Network>,
}

// Match sbxd's connection aggregation and distinguish recreated entries.
type LogKey = (bool, String, u32, String, String, i64);

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Network {
    pub events: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub timestamp_ms: i64,
    pub cpu_percent: Option<f64>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub network: Option<Network>,
}

impl History {
    pub async fn open(client: &mut Client, sandbox: String) -> Result<Self, Status> {
        let sandbox_id = client
            .sandboxes
            .get(GetRequest { sandbox })
            .await?
            .into_inner()
            .id;
        Ok(Self {
            sandbox_id,
            ..Self::default()
        })
    }

    pub async fn poll(&mut self, client: &mut Client) -> Result<(), Status> {
        let stats = client
            .sandboxes
            .stats(SandboxStatsRequest {})
            .await?
            .into_inner()
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox_id == self.sandbox_id)
            .and_then(|s| s.stats);
        let entries = client
            .policies
            .log(LogRequest {
                sandbox: self.sandbox_id.clone(),
                limit: 500,
            })
            .await?
            .into_inner()
            .entries;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        self.record(
            i64::try_from(now.as_millis()).unwrap_or(i64::MAX),
            stats,
            entries,
        );
        Ok(())
    }

    fn record(&mut self, timestamp_ms: i64, stats: Option<GuestStats>, entries: Vec<LogEntry>) {
        let cpu_percent = self
            .previous
            .as_ref()
            .zip(stats.as_ref())
            .and_then(|(old, new)| {
                let busy = new.cpu_busy_ticks.checked_sub(old.cpu_busy_ticks)?;
                let total = new.cpu_total_ticks.checked_sub(old.cpu_total_ticks)?;
                (total > 0 && busy <= total).then(|| 100.0 * busy as f64 / total as f64)
            });
        let memory = stats.as_ref().filter(|s| s.mem_total_bytes > 0);
        let mut delta = Network::default();
        let mut next = HashMap::new();
        for e in entries {
            let key = (
                e.allowed,
                e.host,
                e.port,
                e.rule_id,
                e.reason,
                e.first_seen_ms,
            );
            // A previously evicted row can reappear with historical totals.
            let old = self.counters.get(&key);
            if old.is_some()
                || self
                    .samples
                    .back()
                    .is_some_and(|s| e.first_seen_ms >= s.timestamp_ms)
            {
                let zero = Network::default();
                let base = old.unwrap_or(&zero);
                delta.events = delta
                    .events
                    .saturating_add(e.count.saturating_sub(base.events));
                delta.bytes_up = delta
                    .bytes_up
                    .saturating_add(e.bytes_up.saturating_sub(base.bytes_up));
                delta.bytes_down = delta
                    .bytes_down
                    .saturating_add(e.bytes_down.saturating_sub(base.bytes_down));
            }
            next.insert(
                key,
                Network {
                    events: e.count,
                    bytes_up: e.bytes_up,
                    bytes_down: e.bytes_down,
                },
            );
        }
        self.counters = next;
        if self.samples.len() == CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(Sample {
            timestamp_ms,
            cpu_percent,
            memory_used_bytes: memory
                .map(|s| s.mem_total_bytes.saturating_sub(s.mem_available_bytes)),
            memory_total_bytes: memory.map(|s| s.mem_total_bytes),
            network: (!self.samples.is_empty()).then_some(delta),
        });
        self.previous = stats;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn deltas_reset_and_retention() {
        let mut h = History::default();
        let stats = |busy, total| {
            Some(GuestStats {
                cpu_busy_ticks: busy,
                cpu_total_ticks: total,
                mem_total_bytes: 100,
                mem_available_bytes: 30,
            })
        };
        let log = |count| {
            vec![LogEntry {
                host: "private.example".into(),
                count,
                bytes_up: count * 2,
                bytes_down: count * 3,
                ..Default::default()
            }]
        };
        h.record(1, stats(5, 10), log(10));
        assert!(h.samples[0].network.is_none());
        assert!(h.samples[0].cpu_percent.is_none());
        h.record(2, stats(6, 14), log(12));
        let s = &h.samples[1];
        assert_eq!(s.cpu_percent, Some(25.0));
        assert_eq!(s.memory_used_bytes, Some(70));
        let n = s.network.as_ref().unwrap();
        assert_eq!((n.events, n.bytes_up, n.bytes_down), (2, 4, 6));
        assert!(
            !serde_json::to_string(&h)
                .unwrap()
                .contains("private.example")
        );
        h.record(3, stats(1, 2), log(1));
        assert!(h.samples[2].cpu_percent.is_none());
        assert_eq!(h.samples[2].network.as_ref().unwrap().events, 0);
        for t in 4..=123 {
            h.record(t, None, vec![]);
        }
        assert_eq!(h.samples.len(), CAPACITY);
        assert_eq!(h.samples[0].timestamp_ms, 4);
        assert!(h.samples[0].memory_used_bytes.is_none());
    }
}
