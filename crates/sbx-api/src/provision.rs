//! Making and unmaking tenants on the host: the `sbx-api tenant` commands,
//! run as root. A tenant is a Linux system user `sbxt-<n>` (in group `kvm`)
//! with a private home `<tenant_root>/<n>`, and the service
//! `sbxd@<n>.service` (packaging/linux/server) that runs its sbxd there.
//! The server itself never does any of this: it runs unprivileged. Run as
//! root, the command does the [`Host`] operations as root and everything
//! else as the service user ([`crate::privsep`]).

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::audit::Audit;
use crate::store::{Quota, Store, Tenant, TenantState, normal_email, tenant_id};

/// The host operations: the only ones done as root, and so given nothing
/// but a tenant number. Tests use a fake.
pub trait Host: std::fmt::Debug {
    /// Makes the system user for tenant `n`, with its home; returns its uid.
    fn create_user(&self, n: i64) -> Result<u32>;
    /// Starts tenant `n`'s sbxd now and at boot.
    fn enable(&self, n: i64) -> Result<()>;
    /// Starts tenant `n`'s sbxd now (after a suspension).
    fn start(&self, n: i64) -> Result<()>;
    /// Stops tenant `n`'s sbxd (its running sandboxes are saved).
    fn stop(&self, n: i64) -> Result<()>;
    /// Stops it and no longer starts it at boot.
    fn disable(&self, n: i64) -> Result<()>;
    /// Deletes the system user, keeping its files.
    fn delete_user(&self, n: i64) -> Result<()>;
    /// Moves tenant `n`'s home aside to `<n>.removed-<now>`, owned by root
    /// so that a later user given the same uid cannot read it; returns
    /// where it went.
    fn archive_home(&self, n: i64, now: i64) -> Result<PathBuf>;
}

pub fn user_name(n: i64) -> String {
    format!("sbxt-{n}")
}

pub fn unit(n: i64) -> String {
    format!("sbxd@{n}.service")
}

/// The real host: useradd, usermod, systemctl, userdel, under
/// `tenant_root` (which must be root's alone).
#[derive(Debug)]
pub struct SystemHost {
    pub tenant_root: PathBuf,
}

impl SystemHost {
    fn home(&self, n: i64) -> PathBuf {
        self.tenant_root.join(n.to_string())
    }

    /// Homes are made and moved only in a directory nobody but root can
    /// change.
    fn check_root(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::symlink_metadata(&self.tenant_root)
            .with_context(|| format!("{}", self.tenant_root.display()))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            bail!(
                "{} must be a directory owned by root and writable by root alone",
                self.tenant_root.display()
            );
        }
        Ok(())
    }
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("running {cmd}"))?;
    if !status.success() {
        bail!("{cmd} {} failed: {status}", args.join(" "));
    }
    Ok(())
}

impl Host for SystemHost {
    fn create_user(&self, n: i64) -> Result<u32> {
        self.check_root()?;
        let home = self.home(n);
        let name = user_name(n);
        let home_s = home.to_str().context("tenant home is not UTF-8")?;
        let comment = format!("sbx tenant {}", tenant_id(n));
        run(
            "useradd",
            &[
                "--system",
                "--create-home",
                "--home-dir",
                home_s,
                "--shell",
                "/usr/sbin/nologin",
                "--user-group",
                "--comment",
                &comment,
                &name,
            ],
        )?;
        run("usermod", &["--append", "--groups", "kvm", &name])?;
        run("chmod", &["0700", home_s])?;
        let user = nix::unistd::User::from_name(&name)?
            .with_context(|| format!("{name} was not created"))?;
        Ok(user.uid.as_raw())
    }

    fn enable(&self, n: i64) -> Result<()> {
        run("systemctl", &["enable", "--now", &unit(n)])
    }

    fn start(&self, n: i64) -> Result<()> {
        run("systemctl", &["start", &unit(n)])
    }

    fn stop(&self, n: i64) -> Result<()> {
        run("systemctl", &["stop", &unit(n)])
    }

    fn disable(&self, n: i64) -> Result<()> {
        run("systemctl", &["disable", "--now", &unit(n)])
    }

    fn delete_user(&self, n: i64) -> Result<()> {
        run("userdel", &[&user_name(n)])
    }

    fn archive_home(&self, n: i64, now: i64) -> Result<PathBuf> {
        self.check_root()?;
        archive(&self.home(n), &self.tenant_root, n, now, true)
    }
}

/// Moves `home` to `<root>/<n>.removed-<now>` (if it is there), then, when
/// `to_root`, makes the kept directory root's and private.
fn archive(home: &Path, root: &Path, n: i64, now: i64, to_root: bool) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let kept = root.join(format!("{n}.removed-{now}"));
    match std::fs::symlink_metadata(home) {
        Ok(m) if m.is_dir() => {
            std::fs::rename(home, &kept)
                .with_context(|| format!("moving {} aside", home.display()))?;
            if to_root {
                std::os::unix::fs::lchown(&kept, Some(0), Some(0))?;
            }
            std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(_) => bail!("{} is not a directory; left alone", home.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(kept)
}

/// The tenant commands, over a store, a host and where homes go.
#[derive(Debug)]
pub struct Provisioner<'a, H: Host + ?Sized> {
    pub store: &'a Store,
    pub host: &'a H,
    pub audit: Option<&'a Audit>,
    /// Who is running the command, for the audit log.
    pub by: String,
}

impl<H: Host + ?Sized> Provisioner<'_, H> {
    fn record(&self, action: &str, n: i64, detail: serde_json::Value) {
        if let Some(a) = self.audit {
            a.admin(&self.by, action, &tenant_id(n), detail);
        }
    }

    fn live(&self, n: i64) -> Result<Tenant> {
        match self.store.get(n)? {
            Some(t) if t.state != TenantState::Removed => Ok(t),
            _ => bail!("no tenant {}", tenant_id(n)),
        }
    }

    /// `tenant add EMAIL`.
    pub fn add(&self, email: &str, quota: Quota, now: i64) -> Result<Tenant> {
        let email = normal_email(email)?;
        if let Some(t) = self.store.by_email(&email)? {
            bail!("{email} already has tenant {}", t.id);
        }
        let n = self.store.next_n()?;
        let uid = self.host.create_user(n)?;
        // Recorded before the service starts, so that the service's first
        // request already finds its tenant.
        let t = self.store.add(n, &email, uid, quota, now)?;
        self.host.enable(n)?;
        self.record(
            "add",
            n,
            json!({"email": email, "uid": uid, "quota": quota}),
        );
        Ok(t)
    }

    /// `tenant quota ID ...`: changes only what is given.
    pub fn quota(&self, n: i64, change: impl FnOnce(&mut Quota)) -> Result<Tenant> {
        let mut q = self.live(n)?.quota;
        change(&mut q);
        self.store.set_quota(n, q)?;
        self.record("quota", n, json!(q));
        self.live(n)
    }

    /// `tenant suspend ID`: calls are refused, and its sbxd is stopped,
    /// saving what runs.
    pub fn suspend(&self, n: i64) -> Result<Tenant> {
        self.live(n)?;
        self.store.set_state(n, TenantState::Suspended)?;
        self.host.stop(n)?;
        self.record("suspend", n, json!({}));
        self.live(n)
    }

    /// `tenant resume ID`.
    pub fn resume(&self, n: i64) -> Result<Tenant> {
        self.live(n)?;
        self.host.start(n)?;
        self.store.set_state(n, TenantState::Active)?;
        self.record("resume", n, json!({}));
        self.live(n)
    }

    /// `tenant rm ID`: the service is stopped and disabled, the user
    /// deleted, and the home moved aside (kept: an admin deletes it when
    /// sure). Its usage stays in the store.
    pub fn remove(&self, n: i64, now: i64) -> Result<PathBuf> {
        self.live(n)?;
        self.store.set_state(n, TenantState::Suspended)?;
        self.host.disable(n)?;
        self.host.delete_user(n)?;
        let kept = self.host.archive_home(n, now)?;
        self.store.set_state(n, TenantState::Removed)?;
        self.record("remove", n, json!({"kept": kept}));
        Ok(kept)
    }
}

/// `usage export`: one CSV row per metered slot.
pub fn usage_csv(store: &Store, from: i64, to: i64, out: &mut impl std::io::Write) -> Result<()> {
    let tenants: std::collections::HashMap<i64, String> =
        store.list()?.into_iter().map(|t| (t.n, t.email)).collect();
    writeln!(
        out,
        "slot_start_unix,tenant,email,sandbox,seconds,vcpus,memory_mib"
    )?;
    for s in store.samples(from, to)? {
        let email = tenants.get(&s.n).map_or("", String::as_str);
        writeln!(
            out,
            "{},{},{},{},{},{},{}",
            s.slot,
            tenant_id(s.n),
            csv(email),
            csv(&s.sandbox),
            s.seconds,
            s.cpus,
            s.memory_mib
        )?;
    }
    Ok(())
}

/// A CSV field: quoted when it needs to be, and never read as a formula
/// by a spreadsheet.
fn csv(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::cell::RefCell;

    /// Homes under `root`; everything else logged.
    #[derive(Debug, Default)]
    pub(crate) struct FakeHost {
        pub log: RefCell<Vec<String>>,
        pub root: PathBuf,
        pub fail_user: bool,
    }

    impl FakeHost {
        pub fn new(root: &Path) -> Self {
            Self {
                root: root.to_owned(),
                ..Self::default()
            }
        }
    }

    impl Host for FakeHost {
        fn create_user(&self, n: i64) -> Result<u32> {
            if self.fail_user {
                bail!("useradd failed");
            }
            std::fs::create_dir_all(self.root.join(n.to_string()))?;
            self.log.borrow_mut().push(format!("user {n}"));
            Ok(1200 + u32::try_from(n)?)
        }
        fn enable(&self, n: i64) -> Result<()> {
            self.log.borrow_mut().push(format!("enable {n}"));
            Ok(())
        }
        fn start(&self, n: i64) -> Result<()> {
            self.log.borrow_mut().push(format!("start {n}"));
            Ok(())
        }
        fn stop(&self, n: i64) -> Result<()> {
            self.log.borrow_mut().push(format!("stop {n}"));
            Ok(())
        }
        fn disable(&self, n: i64) -> Result<()> {
            self.log.borrow_mut().push(format!("disable {n}"));
            Ok(())
        }
        fn delete_user(&self, n: i64) -> Result<()> {
            self.log.borrow_mut().push(format!("userdel {n}"));
            Ok(())
        }
        fn archive_home(&self, n: i64, now: i64) -> Result<PathBuf> {
            self.log.borrow_mut().push(format!("archive {n}"));
            archive(&self.root.join(n.to_string()), &self.root, n, now, false)
        }
    }

    const Q: Quota = Quota {
        max_sandboxes: 5,
        max_running: 2,
        max_cpus: 8,
        max_memory_mib: 16384,
    };

    #[test]
    fn a_tenants_life() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::memory().unwrap();
        let host = FakeHost::new(&dir.path().join("tenants"));
        let audit = Audit::open(&dir.path().join("audit")).unwrap();
        let p = Provisioner {
            store: &store,
            host: &host,
            audit: Some(&audit),
            by: "root".into(),
        };
        let t = p.add("Pat@Example.com", Q, 100).unwrap();
        assert_eq!((t.id.as_str(), t.uid), ("t1", 1201));
        assert!(p.add("pat@example.com", Q, 100).is_err());

        let t = p.quota(1, |q| q.max_running = 4).unwrap();
        assert_eq!(t.quota.max_running, 4);
        assert_eq!(t.quota.max_sandboxes, 5);

        assert_eq!(p.suspend(1).unwrap().state, TenantState::Suspended);
        assert_eq!(p.resume(1).unwrap().state, TenantState::Active);

        let kept = p.remove(1, 200).unwrap();
        assert!(kept.ends_with("1.removed-200") && kept.is_dir());
        assert!(store.by_email("pat@example.com").unwrap().is_none());
        assert!(p.suspend(1).is_err());
        assert_eq!(
            *host.log.borrow(),
            [
                "user 1",
                "enable 1",
                "stop 1",
                "start 1",
                "disable 1",
                "userdel 1",
                "archive 1"
            ]
        );
        audit.shutdown();
        sbx_audit::verify(&dir.path().join("audit")).unwrap();
    }

    #[test]
    fn nothing_is_recorded_when_the_user_cannot_be_made() {
        let store = Store::memory().unwrap();
        let host = FakeHost {
            fail_user: true,
            ..Default::default()
        };
        let p = Provisioner {
            store: &store,
            host: &host,
            audit: None,
            by: "root".into(),
        };
        assert!(p.add("pat@example.com", Q, 1).is_err());
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn a_home_that_is_not_a_directory_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/etc", dir.path().join("7")).unwrap();
        let e = archive(&dir.path().join("7"), dir.path(), 7, 1, false).unwrap_err();
        assert!(e.to_string().contains("not a directory"), "{e}");
        assert!(dir.path().join("7").exists());
        // No home at all is fine.
        assert!(archive(&dir.path().join("8"), dir.path(), 8, 1, false).is_ok());
    }

    #[test]
    fn usage_csv_is_safe_for_spreadsheets() {
        let store = Store::memory().unwrap();
        store.add(1, "pat@example.com", 1201, Q, 0).unwrap();
        store
            .record(&[crate::store::Sample {
                n: 1,
                sandbox: "=cmd|calc".into(),
                slot: 15,
                seconds: 15,
                cpus: 2,
                memory_mib: 2048,
            }])
            .unwrap();
        let mut out = Vec::new();
        usage_csv(&store, 0, 30, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "slot_start_unix,tenant,email,sandbox,seconds,vcpus,memory_mib\n\
             15,t1,pat@example.com,'=cmd|calc,15,2,2048\n"
        );
        assert_eq!(csv("a,b"), "\"a,b\"");
        assert_eq!(csv("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
