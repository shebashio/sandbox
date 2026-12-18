//! Quota arithmetic: what a tenant has now, and whether one more sandbox,
//! or one more running, fits. Pure, so it is tested on its own; the backend
//! feeds it the tenant's own `List`.

use sbx_proto::v1::{Sandbox, State};
use serde::Serialize;

use crate::store::{Quota, str_i64, str_u64};

/// What a tenant has, counted from its sandboxes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Current {
    pub sandboxes: u32,
    pub running: u32,
    /// vCPUs of the running sandboxes.
    pub cpus: u32,
    /// Memory of the running sandboxes.
    #[serde(with = "str_u64")]
    pub memory_mib: u64,
    /// When the meter counted this (absent from a fresh count).
    #[serde(with = "str_i64")]
    pub seen_unix: i64,
}

/// A sandbox counts as running from the moment it starts until it has
/// stopped: what it holds of the host is held throughout.
pub fn holds_host(state: State) -> bool {
    matches!(state, State::Starting | State::Running | State::Stopping)
}

pub fn count(list: &[Sandbox]) -> Current {
    let mut c = Current {
        sandboxes: u32::try_from(list.len()).unwrap_or(u32::MAX),
        ..Current::default()
    };
    for s in list.iter().filter(|s| holds_host(s.state())) {
        c.running += 1;
        c.cpus = c.cpus.saturating_add(s.cpus);
        c.memory_mib = c.memory_mib.saturating_add(s.memory_mib);
    }
    c
}

/// Whether one more sandbox may be created. A sandbox that never fits the
/// running limits on its own is refused here, rather than at its first
/// start.
pub fn may_create(q: &Quota, now: &Current, cpus: u32, memory_mib: u64) -> Result<(), String> {
    if q.max_sandboxes != 0 && now.sandboxes >= q.max_sandboxes {
        return Err(limit(q.max_sandboxes, "sandbox", "sandboxes"));
    }
    if q.max_cpus != 0 && cpus > q.max_cpus {
        return Err(format!(
            "{cpus} vCPUs is more than this tenant may run ({} in all)",
            q.max_cpus
        ));
    }
    if q.max_memory_mib != 0 && memory_mib > q.max_memory_mib {
        return Err(format!(
            "{memory_mib} MiB is more than this tenant may run ({} MiB in all)",
            q.max_memory_mib
        ));
    }
    Ok(())
}

/// Whether a stopped sandbox of `cpus` and `memory_mib` may start.
pub fn may_start(q: &Quota, now: &Current, cpus: u32, memory_mib: u64) -> Result<(), String> {
    if q.max_running != 0 && now.running >= q.max_running {
        return Err(limit(q.max_running, "running sandbox", "running sandboxes"));
    }
    if q.max_cpus != 0 && now.cpus.saturating_add(cpus) > q.max_cpus {
        return Err(format!(
            "starting it would run {} vCPUs; this tenant's limit is {} (stop another sandbox first)",
            now.cpus.saturating_add(cpus),
            q.max_cpus
        ));
    }
    if q.max_memory_mib != 0 && now.memory_mib.saturating_add(memory_mib) > q.max_memory_mib {
        return Err(format!(
            "starting it would use {} MiB; this tenant's limit is {} MiB (stop another sandbox first)",
            now.memory_mib.saturating_add(memory_mib),
            q.max_memory_mib
        ));
    }
    Ok(())
}

fn limit(n: u32, one: &str, many: &str) -> String {
    format!(
        "{n} {} is this tenant's limit",
        if n == 1 { one } else { many }
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn sbx(state: State, cpus: u32, memory_mib: u64) -> Sandbox {
        Sandbox {
            state: state.into(),
            cpus,
            memory_mib,
            ..Default::default()
        }
    }

    const Q: Quota = Quota {
        max_sandboxes: 3,
        max_running: 2,
        max_cpus: 6,
        max_memory_mib: 8192,
    };

    #[test]
    fn counts_what_holds_the_host() {
        let c = count(&[
            sbx(State::Running, 2, 2048),
            sbx(State::Starting, 2, 2048),
            sbx(State::Stopped, 8, 8192),
            sbx(State::Error, 4, 4096),
        ]);
        assert_eq!(
            c,
            Current {
                sandboxes: 4,
                running: 2,
                cpus: 4,
                memory_mib: 4096,
                seen_unix: 0
            }
        );
    }

    #[test]
    fn create_counts_sandboxes_and_refuses_what_could_never_run() {
        let mut now = Current::default();
        assert!(may_create(&Q, &now, 2, 2048).is_ok());
        assert!(may_create(&Q, &now, 7, 2048).unwrap_err().contains("vCPUs"));
        assert!(may_create(&Q, &now, 2, 9000).unwrap_err().contains("MiB"));
        now.sandboxes = 3;
        assert_eq!(
            may_create(&Q, &now, 2, 2048).unwrap_err(),
            "3 sandboxes is this tenant's limit"
        );
    }

    #[test]
    fn start_counts_running_cpus_and_memory() {
        let now = count(&[sbx(State::Running, 4, 4096), sbx(State::Stopped, 2, 2048)]);
        assert!(may_start(&Q, &now, 2, 2048).is_ok());
        assert!(may_start(&Q, &now, 4, 2048).unwrap_err().contains("6"));
        assert!(
            may_start(&Q, &now, 2, 6000)
                .unwrap_err()
                .contains("8192 MiB")
        );
        let full = count(&[sbx(State::Running, 1, 512), sbx(State::Running, 1, 512)]);
        assert_eq!(
            may_start(&Q, &full, 1, 512).unwrap_err(),
            "2 running sandboxes is this tenant's limit"
        );
        let one = Quota {
            max_running: 1,
            ..Q
        };
        assert_eq!(
            may_start(&one, &count(&[sbx(State::Running, 1, 512)]), 1, 512).unwrap_err(),
            "1 running sandbox is this tenant's limit"
        );
    }

    #[test]
    fn zero_is_no_limit() {
        let none = Quota::default();
        let big = Current {
            sandboxes: 1000,
            running: 1000,
            cpus: 10_000,
            memory_mib: u64::MAX - 1,
            seen_unix: 0,
        };
        assert!(may_create(&none, &big, 64, 1 << 20).is_ok());
        assert!(may_start(&none, &big, 64, 1 << 20).is_ok());
    }
}
