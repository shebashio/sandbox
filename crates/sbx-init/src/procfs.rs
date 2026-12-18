//! Parsers for the `/proc` files behind the guest's live usage counters.
//! Pure functions over text, so they are tested on any platform.

/// Busy and total CPU time, in clock ticks, from the aggregate `cpu` line
/// of `/proc/stat`. Busy is everything but idle and iowait; guest and
/// guest_nice are already counted in user and nice, so they are left out.
pub fn cpu_ticks(proc_stat: &str) -> Option<(u64, u64)> {
    let line = proc_stat
        .lines()
        .find(|l| l.split_whitespace().next() == Some("cpu"))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    // user nice system idle iowait irq softirq steal
    if fields.len() < 4 {
        return None;
    }
    let total: u64 = fields.iter().sum();
    let idle = fields[3] + fields.get(4).copied().unwrap_or(0);
    Some((total.saturating_sub(idle), total))
}

/// `MemTotal` and `MemAvailable` from `/proc/meminfo`, in bytes.
pub fn memory_bytes(meminfo: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        meminfo.lines().find_map(|l| {
            let rest = l.strip_prefix(name)?.strip_prefix(':')?;
            let mut parts = rest.split_whitespace();
            let value: u64 = parts.next()?.parse().ok()?;
            match parts.next() {
                Some("kB") => value.checked_mul(1024),
                None => Some(value),
                Some(_) => None,
            }
        })
    };
    Some((field("MemTotal")?, field("MemAvailable")?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  4705 356 584 3699 23 0 23 0 0 0\n\
                        cpu0 1393 280 384 4110 14 0 2 0 0 0\n\
                        intr 1 2 3\n";

    #[test]
    fn cpu_counts_everything_but_idle_and_iowait() {
        let (busy, total) = cpu_ticks(STAT).unwrap();
        assert_eq!(total, 4705 + 356 + 584 + 3699 + 23 + 23);
        assert_eq!(busy, 4705 + 356 + 584 + 23);
    }

    #[test]
    fn cpu_takes_the_aggregate_line_not_a_core() {
        let only_core = "cpu0 1 2 3 4 5 6 7 8\n";
        assert_eq!(cpu_ticks(only_core), None);
    }

    #[test]
    fn cpu_rejects_malformed_lines() {
        assert_eq!(cpu_ticks("cpu 1 2 x 4\n"), None);
        assert_eq!(cpu_ticks("cpu 1 2\n"), None);
        assert_eq!(cpu_ticks(""), None);
    }

    #[test]
    fn cpu_accepts_old_kernels_with_fewer_columns() {
        assert_eq!(cpu_ticks("cpu 10 0 5 85\n"), Some((15, 100)));
    }

    #[test]
    fn memory_reads_kib_as_bytes() {
        let m = "MemTotal:        2014464 kB\nMemFree:  100 kB\nMemAvailable:    1500000 kB\n";
        assert_eq!(memory_bytes(m), Some((2_014_464 * 1024, 1_500_000 * 1024)));
    }

    #[test]
    fn memory_needs_both_fields() {
        assert_eq!(memory_bytes("MemTotal: 10 kB\n"), None);
        assert_eq!(memory_bytes("MemTotal: x kB\nMemAvailable: 1 kB\n"), None);
        assert_eq!(
            memory_bytes("MemTotalish: 1 kB\nMemAvailable: 1 kB\n"),
            None
        );
    }
}
