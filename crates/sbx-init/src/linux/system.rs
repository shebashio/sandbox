//! First-boot system setup for PID 1, and power-off.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use tracing::{info, warn};

fn mkdir(path: &str, mode: u32) {
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path);
}

/// Mounts one filesystem; an already-mounted target is fine.
fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: MsFlags,
    data: Option<&str>,
) -> nix::Result<()> {
    match mount(Some(source), target, Some(fstype), flags, data) {
        Ok(()) | Err(Errno::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

/// One filesystem to mount at boot: source, target, type, flags, options,
/// and the mode for the mount point.
type Mount = (
    &'static str,
    &'static str,
    &'static str,
    MsFlags,
    Option<&'static str>,
    u32,
);

pub fn setup() -> std::io::Result<()> {
    let nodev = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    let mounts: [Mount; 8] = [
        ("proc", "/proc", "proc", nodev, None, 0o555),
        ("sysfs", "/sys", "sysfs", nodev, None, 0o555),
        (
            "devtmpfs",
            "/dev",
            "devtmpfs",
            MsFlags::MS_NOSUID,
            Some("mode=0755"),
            0o755,
        ),
        (
            "devpts",
            "/dev/pts",
            "devpts",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("mode=0620,ptmxmode=0666,gid=5"),
            0o755,
        ),
        (
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            nodev,
            Some("mode=1777"),
            0o1777,
        ),
        (
            "tmpfs",
            "/run",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=0755"),
            0o755,
        ),
        (
            "tmpfs",
            "/tmp",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=1777"),
            0o1777,
        ),
        ("cgroup2", "/sys/fs/cgroup", "cgroup2", nodev, None, 0o555),
    ];
    for (src, target, fstype, flags, data, mode) in mounts {
        mkdir(target, mode);
        if let Err(e) = mount_fs(src, target, fstype, flags, data) {
            warn!(target, fstype, error = %e, "mount failed");
        }
    }
    if !Path::new("/dev/ptmx").exists() {
        let _ = std::os::unix::fs::symlink("pts/ptmx", "/dev/ptmx");
    }
    let _ = fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777));

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if let Some(name) = cmdline_value(&cmdline, "sbx.hostname") {
        if !crate::hosts::valid_hostname(name) {
            warn!("ignoring bad sbx.hostname");
        } else if let Err(e) = nix::unistd::sethostname(name) {
            warn!(error = %e, "cannot set hostname");
        } else if cmdline.split_ascii_whitespace().any(|arg| arg == "rw")
            && let Err(e) = install_hostname(name)
        {
            warn!(error = %e, "cannot update /etc/hosts");
        }
    }
    if let Some(dns) = cmdline_value(&cmdline, "sbx.dns") {
        match resolv_conf(dns) {
            Some(conf) => {
                if let Err(e) = super::workspace::replace("/etc/resolv.conf", &conf, 0o644) {
                    warn!(error = %e, "cannot write resolv.conf");
                }
            }
            None => warn!(dns, "ignoring bad sbx.dns"),
        }
    }
    super::state::setup(&cmdline).map_err(std::io::Error::other)?;
    info!(kernel = %kernel_release(), "system ready");
    Ok(())
}

/// The builder shares a read-only root. Only sandbox roots get a hosts entry.
fn install_hostname(name: &str) -> Result<(), String> {
    const HOSTS: &str = "/etc/hosts";
    // Never copy a template symlink's target into a world-readable file.
    let hosts = match fs::symlink_metadata(HOSTS) {
        Ok(meta) if meta.is_file() => fs::read_to_string(HOSTS).map_err(|e| e.to_string())?,
        Ok(_) => return Err("expected a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    super::workspace::replace(HOSTS, &crate::hosts::with_hostname(&hosts, name), 0o644)
}

/// `/etc/resolv.conf` naming the sandbox gateway, which answers every query:
/// one server, no search domains, and no retry against anything else.
pub fn resolv_conf(dns: &str) -> Option<String> {
    let ip: std::net::IpAddr = dns.parse().ok()?;
    Some(format!(
        "# Written by sbx-init: the sandbox gateway answers all DNS.\nnameserver {ip}\noptions attempts:2 timeout:2\n"
    ))
}

/// Value of `key=value` on the kernel command line.
pub fn cmdline_value<'a>(cmdline: &'a str, key: &str) -> Option<&'a str> {
    cmdline
        .split_ascii_whitespace()
        .find_map(|kv| kv.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
}

pub fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

pub fn uptime_ms() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|secs| (secs * 1000.0) as u64)
        .unwrap_or(0)
}

/// Live CPU and memory counters, `None` when `/proc` cannot be read.
pub fn stats() -> Option<sbx_proto::v1::GuestStats> {
    let (cpu_busy_ticks, cpu_total_ticks) =
        crate::procfs::cpu_ticks(&fs::read_to_string("/proc/stat").ok()?)?;
    let (mem_total_bytes, mem_available_bytes) =
        crate::procfs::memory_bytes(&fs::read_to_string("/proc/meminfo").ok()?)?;
    Some(sbx_proto::v1::GuestStats {
        cpu_busy_ticks,
        cpu_total_ticks,
        mem_total_bytes,
        mem_available_bytes,
    })
}

/// Sets the wall clock to `unix_nanos`. Refuses times before 2020: a
/// host clock that far off is a bug, not a time to adopt.
pub fn set_clock(unix_nanos: i64) -> Result<(), String> {
    const MIN_NANOS: i64 = 1_577_836_800 * 1_000_000_000; // 2020-01-01
    if unix_nanos < MIN_NANOS {
        return Err(format!("refusing implausible time {unix_nanos}ns"));
    }
    let secs = unix_nanos.div_euclid(1_000_000_000);
    let nsec = unix_nanos.rem_euclid(1_000_000_000);
    let ts = nix::sys::time::TimeSpec::new(secs, nsec);
    nix::time::clock_settime(nix::time::ClockId::CLOCK_REALTIME, ts).map_err(|e| e.to_string())
}

/// Flushes disks and powers the VM off.
pub fn power_off() -> ! {
    nix::unistd::sync();
    if std::process::id() == 1 {
        let _ = nix::sys::reboot::reboot(nix::sys::reboot::RebootMode::RB_POWER_OFF);
    }
    std::process::exit(0);
}

/// PID 1 must never return: if init cannot run, power the VM off so the
/// host sees it stop instead of a hung guest.
pub fn fatal() -> ! {
    eprintln!("sbx-init: fatal error, powering off");
    power_off();
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{cmdline_value, resolv_conf};

    #[test]
    fn resolv_conf_names_only_the_gateway() {
        let conf = resolv_conf("10.0.2.2").unwrap();
        assert!(conf.contains("nameserver 10.0.2.2\n"));
        assert_eq!(conf.matches("nameserver").count(), 1);
        assert!(!conf.contains("search"));
        assert_eq!(resolv_conf("10.0.2.2\nnameserver 8.8.8.8"), None);
        assert_eq!(resolv_conf("gateway"), None);
    }

    #[test]
    fn reads_cmdline_values() {
        let c = "console=hvc0 root=/dev/vda sbx.hostname=proj-base sbx.id=abc";
        assert_eq!(cmdline_value(c, "sbx.hostname"), Some("proj-base"));
        assert_eq!(cmdline_value(c, "sbx.id"), Some("abc"));
        assert_eq!(cmdline_value(c, "sbx"), None);
        assert_eq!(cmdline_value(c, "missing"), None);
    }
}
