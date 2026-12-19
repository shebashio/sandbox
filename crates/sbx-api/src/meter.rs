//! Metering: every 15 s, each tenant's running sandboxes are counted into
//! the usage table, one row per sandbox per 15 s slot. A slot is keyed by
//! its start on the wall clock, so a meter that runs twice in one slot (a
//! restart) records it once; slots while sbx-api was down are not counted.
//! What it saw last also feeds the admin page and `/metrics`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sbx_proto::v1::{ListRequest, Sandbox};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::backend::Tenants;
use crate::quota::{self, Current};
use crate::store::{self, Sample, Store, TenantState};

pub const INTERVAL_SECS: i64 = 15;

#[derive(Debug, Default)]
pub struct Meter {
    latest: std::sync::Mutex<HashMap<i64, Current>>,
    pub errors: std::sync::atomic::AtomicU64,
}

impl Meter {
    /// What the meter last saw of each tenant.
    pub fn latest(&self) -> HashMap<i64, Current> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set(&self, n: i64, c: Current) {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(n, c);
    }

    /// One pass at `now` (unix seconds): every live tenant's sandboxes.
    pub async fn tick(&self, store: &Arc<Store>, tenants: &Tenants, now: i64) -> usize {
        let slot = now - now.rem_euclid(INTERVAL_SECS);
        let list = match store::blocking(store, |s| s.list()).await {
            Ok(l) => l,
            Err(e) => {
                warn!(event = "meter.store_failed", error = %e);
                self.errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return 0;
            }
        };
        let mut samples = Vec::new();
        for t in list.iter().filter(|t| t.state != TenantState::Removed) {
            let sandboxes = match tenants.client_for(t.n).await {
                Ok(mut c) => c
                    .sandboxes
                    .list(ListRequest::default())
                    .await
                    .map(|r| r.into_inner().sandboxes),
                Err(e) => Err(tonic::Status::unavailable(e.message)),
            };
            match sandboxes {
                Ok(s) => {
                    samples.extend(samples_of(t.n, slot, &s));
                    let mut c = quota::count(&s);
                    c.seen_unix = now;
                    self.set(t.n, c);
                }
                Err(e) => {
                    debug!(event = "meter.tenant_failed", tenant = %t.id, error = %e.message());
                    self.errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    // A restarted sbxd needs a new connection.
                    tenants.forget(t.n).await;
                }
            }
        }
        match store::blocking(store, move |s| s.record(&samples)).await {
            Ok(n) => n,
            Err(e) => {
                warn!(event = "meter.record_failed", error = %e);
                self.errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                0
            }
        }
    }

    /// Runs until `stop` turns true.
    pub async fn run(
        self: Arc<Self>,
        store: Arc<Store>,
        tenants: Arc<Tenants>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut every = tokio::time::interval(Duration::from_secs(INTERVAL_SECS as u64));
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = every.tick() => {}
                _ = stop.wait_for(|s| *s) => return,
            }
            self.tick(&store, &tenants, unix_now()).await;
        }
    }
}

/// One sample per sandbox holding host resources.
fn samples_of(n: i64, slot: i64, list: &[Sandbox]) -> Vec<Sample> {
    list.iter()
        .filter(|s| quota::holds_host(s.state()))
        .map(|s| Sample {
            n,
            sandbox: s.id.clone(),
            slot,
            seconds: INTERVAL_SECS,
            cpus: s.cpus,
            memory_mib: s.memory_mib,
        })
        .collect()
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use sbx_proto::v1::State;

    #[test]
    fn only_what_holds_the_host_is_metered() {
        let s = |id: &str, state: State| Sandbox {
            id: id.into(),
            state: state.into(),
            cpus: 2,
            memory_mib: 2048,
            ..Default::default()
        };
        let got = samples_of(
            1,
            30,
            &[
                s("a", State::Running),
                s("b", State::Stopped),
                s("c", State::Starting),
            ],
        );
        assert_eq!(
            got.iter().map(|x| x.sandbox.as_str()).collect::<Vec<_>>(),
            ["a", "c"]
        );
        assert!(got.iter().all(|x| x.slot == 30 && x.seconds == 15));
    }
}
