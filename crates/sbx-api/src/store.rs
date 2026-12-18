//! The tenant store: one SQLite file (`/var/lib/sbx-api/sbx-api.db`) with
//! tenants, their quotas, and metered usage. The schema is set by numbered
//! migrations (SQLite's `user_version`), applied in order on open.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("tenant store: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("tenant store: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
    #[error("tenant store: task failed: {0}")]
    Join(String),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Each entry moves the schema from version `i` to `i + 1`.
const MIGRATIONS: &[&str] = &[
    // 1: tenants with their quotas, and usage per 15 s slot.
    "CREATE TABLE tenants (
        n INTEGER PRIMARY KEY,
        email TEXT NOT NULL,
        uid INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('active', 'suspended', 'removed')),
        created_unix INTEGER NOT NULL,
        max_sandboxes INTEGER NOT NULL DEFAULT 0,
        max_running INTEGER NOT NULL DEFAULT 0,
        max_cpus INTEGER NOT NULL DEFAULT 0,
        max_memory_mib INTEGER NOT NULL DEFAULT 0
    );
    -- One live tenant per email; a removed tenant frees its email.
    CREATE UNIQUE INDEX tenants_email ON tenants (email COLLATE NOCASE)
        WHERE state != 'removed';
    CREATE TABLE usage (
        n INTEGER NOT NULL REFERENCES tenants (n),
        sandbox TEXT NOT NULL,
        slot INTEGER NOT NULL,
        seconds INTEGER NOT NULL,
        cpus INTEGER NOT NULL,
        memory_mib INTEGER NOT NULL,
        PRIMARY KEY (n, sandbox, slot)
    ) WITHOUT ROWID;
    CREATE INDEX usage_slot ON usage (slot);",
];

/// Whether a tenant may use the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TenantState {
    Active,
    Suspended,
    /// Gone: its email may be given to a new tenant; its usage is kept.
    Removed,
}

impl TenantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Removed => "removed",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "removed" => Ok(Self::Removed),
            other => Err(StoreError::Invalid(format!(
                "unknown tenant state {other:?}"
            ))),
        }
    }
}

/// What a tenant may use at once. `0` is no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quota {
    /// Sandboxes in all, running or not.
    pub max_sandboxes: u32,
    /// Sandboxes running at once.
    pub max_running: u32,
    /// vCPUs of the running sandboxes, together.
    pub max_cpus: u32,
    /// Memory of the running sandboxes, together.
    #[serde(with = "str_u64")]
    pub max_memory_mib: u64,
}

/// A tenant: one person's own sbxd, Linux user and quota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tenant {
    /// `t<n>`.
    pub id: String,
    #[serde(skip)]
    pub n: i64,
    pub email: String,
    #[serde(skip)]
    pub uid: u32,
    pub state: TenantState,
    #[serde(with = "str_i64")]
    pub created_unix: i64,
    pub quota: Quota,
}

/// Usage summed over a period.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    #[serde(with = "str_i64")]
    pub running_seconds: i64,
    #[serde(with = "str_i64")]
    pub cpu_seconds: i64,
    #[serde(with = "str_i64")]
    pub mib_seconds: i64,
}

/// One metered slot of one running sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub n: i64,
    pub sandbox: String,
    /// The slot's start, a multiple of the meter's interval.
    pub slot: i64,
    pub seconds: i64,
    pub cpus: u32,
    pub memory_mib: u64,
}

/// A tenant's id from its number.
pub fn tenant_id(n: i64) -> String {
    format!("t{n}")
}

/// A tenant's number from its id (`t3` → 3).
pub fn tenant_n(id: &str) -> Option<i64> {
    id.strip_prefix('t')?.parse().ok().filter(|n| *n > 0)
}

/// Lower-cased, and checked enough to be an email Access would sign.
pub fn normal_email(email: &str) -> Result<String> {
    let e = email.trim().to_ascii_lowercase();
    let ok = e.len() <= 320
        && e.split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !e.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(e)
    } else {
        Err(StoreError::Invalid(format!(
            "{email:?} is not an email address"
        )))
    }
}

#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens (creating) the store at `path` and brings its schema up to
    /// date. The file must be the opener's own, private, and not a link.
    /// Only the service user opens it: the server, and the `tenant`
    /// commands, which drop to that user to do so (`crate::privsep`).
    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let m = std::fs::symlink_metadata(path)?;
        let me = nix::unistd::geteuid().as_raw();
        if !m.file_type().is_file() || m.uid() != me || m.mode() & 0o077 != 0 {
            return Err(StoreError::Invalid(format!(
                "{} must be a plain file owned by uid {me} with mode 0600 (it is uid {}, mode {:o})",
                path.display(),
                m.uid(),
                m.mode() & 0o7777
            )));
        }
        Self::with(Connection::open(path)?)
    }

    /// An in-memory store (tests).
    pub fn memory() -> Result<Self> {
        Self::with(Connection::open_in_memory()?)
    }

    fn with(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The schema version (tests, and `sbx-api tenant` output).
    pub fn version(&self) -> Result<i64> {
        Ok(self
            .conn()
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// The number the next tenant will get.
    pub fn next_n(&self) -> Result<i64> {
        Ok(self
            .conn()
            .query_row("SELECT COALESCE(MAX(n), 0) + 1 FROM tenants", [], |r| {
                r.get(0)
            })?)
    }

    /// Records tenant `n` for `email`, served by Linux user `uid`.
    pub fn add(&self, n: i64, email: &str, uid: u32, quota: Quota, now: i64) -> Result<Tenant> {
        let email = normal_email(email)?;
        let c = self.conn();
        c.execute(
            "INSERT INTO tenants (n, email, uid, state, created_unix,
                max_sandboxes, max_running, max_cpus, max_memory_mib)
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8)",
            params![
                n,
                email,
                uid,
                now,
                quota.max_sandboxes,
                quota.max_running,
                quota.max_cpus,
                i64::try_from(quota.max_memory_mib).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Invalid(format!("{email} already has a tenant, or t{n} is taken"))
            }
            e => e.into(),
        })?;
        drop(c);
        self.get(n)?
            .ok_or_else(|| StoreError::Invalid(format!("t{n} vanished")))
    }

    /// Tenant `n`, whatever its state.
    pub fn get(&self, n: i64) -> Result<Option<Tenant>> {
        self.conn()
            .query_row(&format!("{SELECT} WHERE n = ?1"), [n], row)
            .optional()?
            .transpose()
    }

    /// The live (not removed) tenant of `email`.
    pub fn by_email(&self, email: &str) -> Result<Option<Tenant>> {
        let Ok(email) = normal_email(email) else {
            return Ok(None);
        };
        self.conn()
            .query_row(
                &format!("{SELECT} WHERE email = ?1 COLLATE NOCASE AND state != 'removed'"),
                [email],
                row,
            )
            .optional()?
            .transpose()
    }

    /// Every tenant that is not removed, oldest first.
    pub fn list(&self) -> Result<Vec<Tenant>> {
        let c = self.conn();
        let mut st = c.prepare(&format!("{SELECT} WHERE state != 'removed' ORDER BY n"))?;
        let rows = st.query_map([], row)?;
        rows.map(|r| r?).collect()
    }

    pub fn set_quota(&self, n: i64, q: Quota) -> Result<()> {
        let changed = self.conn().execute(
            "UPDATE tenants SET max_sandboxes = ?2, max_running = ?3, max_cpus = ?4,
                max_memory_mib = ?5 WHERE n = ?1 AND state != 'removed'",
            params![
                n,
                q.max_sandboxes,
                q.max_running,
                q.max_cpus,
                i64::try_from(q.max_memory_mib).unwrap_or(i64::MAX)
            ],
        )?;
        one(changed, n)
    }

    pub fn set_state(&self, n: i64, state: TenantState) -> Result<()> {
        let changed = self.conn().execute(
            "UPDATE tenants SET state = ?2 WHERE n = ?1 AND state != 'removed'",
            params![n, state.as_str()],
        )?;
        one(changed, n)
    }

    /// Records metered slots. A slot already recorded is left as it was, so
    /// a meter that runs twice for one slot (a restart) counts it once.
    pub fn record(&self, samples: &[Sample]) -> Result<usize> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let mut added = 0;
        {
            let mut st = tx.prepare(
                "INSERT OR IGNORE INTO usage (n, sandbox, slot, seconds, cpus, memory_mib)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for s in samples {
                added += st.execute(params![
                    s.n,
                    s.sandbox,
                    s.slot,
                    s.seconds,
                    s.cpus,
                    i64::try_from(s.memory_mib).unwrap_or(i64::MAX)
                ])?;
            }
        }
        tx.commit()?;
        Ok(added)
    }

    /// Each tenant's usage in slots starting at or after `from` and before
    /// `to`, for every tenant that has any.
    pub fn usage(&self, from: i64, to: i64) -> Result<Vec<(i64, Usage)>> {
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT n, SUM(seconds), SUM(seconds * cpus), SUM(seconds * memory_mib)
             FROM usage WHERE slot >= ?1 AND slot < ?2 GROUP BY n ORDER BY n",
        )?;
        let rows = st.query_map([from, to], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                Usage {
                    running_seconds: r.get(1)?,
                    cpu_seconds: r.get(2)?,
                    mib_seconds: r.get(3)?,
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every metered slot in `[from, to)`, for export.
    pub fn samples(&self, from: i64, to: i64) -> Result<Vec<Sample>> {
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT n, sandbox, slot, seconds, cpus, memory_mib FROM usage
             WHERE slot >= ?1 AND slot < ?2 ORDER BY slot, n, sandbox",
        )?;
        let rows = st.query_map([from, to], |r| {
            Ok(Sample {
                n: r.get(0)?,
                sandbox: r.get(1)?,
                slot: r.get(2)?,
                seconds: r.get(3)?,
                cpus: r.get(4)?,
                memory_mib: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Runs `f` on the store off the async runtime's threads.
pub async fn blocking<T: Send + 'static>(
    store: &Arc<Store>,
    f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
) -> Result<T> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || f(&store))
        .await
        .map_err(|e| StoreError::Join(e.to_string()))?
}

const SELECT: &str = "SELECT n, email, uid, state, created_unix,
    max_sandboxes, max_running, max_cpus, max_memory_mib FROM tenants";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Tenant>> {
    let n: i64 = r.get(0)?;
    let state: String = r.get(3)?;
    let memory: i64 = r.get(8)?;
    Ok(TenantState::parse(&state).map(|state| Tenant {
        id: tenant_id(n),
        n,
        email: r.get(1).unwrap_or_default(),
        uid: r.get(2).unwrap_or_default(),
        state,
        created_unix: r.get(4).unwrap_or_default(),
        quota: Quota {
            max_sandboxes: r.get(5).unwrap_or_default(),
            max_running: r.get(6).unwrap_or_default(),
            max_cpus: r.get(7).unwrap_or_default(),
            max_memory_mib: u64::try_from(memory).unwrap_or(0),
        },
    }))
}

fn one(changed: usize, n: i64) -> Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::Invalid(format!("no tenant t{n}")))
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let have: usize = conn
        .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?
        .try_into()
        .unwrap_or(0);
    if have > MIGRATIONS.len() {
        return Err(StoreError::Invalid(format!(
            "the tenant store is at schema {have}, newer than this sbx-api knows ({}); upgrade sbx-api",
            MIGRATIONS.len()
        )));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(
            None,
            "user_version",
            i64::try_from(i + 1).unwrap_or(i64::MAX),
        )?;
        tx.commit()?;
    }
    Ok(())
}

/// 64-bit integers as JSON strings, as proto3 JSON writes them; numbers are
/// read too.
pub(crate) mod str_u64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum N {
            Num(u64),
            Str(String),
        }
        match N::deserialize(d)? {
            N::Num(n) => Ok(n),
            N::Str(s) => s.parse().map_err(D::Error::custom),
        }
    }
}

pub(crate) mod str_i64 {
    use serde::Serializer;

    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const Q: Quota = Quota {
        max_sandboxes: 5,
        max_running: 2,
        max_cpus: 8,
        max_memory_mib: 16384,
    };

    #[test]
    fn migrations_run_once_and_a_newer_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let s = Store::open(&path).unwrap();
        assert_eq!(s.version().unwrap(), MIGRATIONS.len() as i64);
        s.add(1, "a@example.com", 1201, Q, 10).unwrap();
        drop(s);
        // Reopening keeps the data and applies nothing again.
        let s = Store::open(&path).unwrap();
        assert_eq!(s.list().unwrap().len(), 1);
        s.conn().pragma_update(None, "user_version", 99).unwrap();
        drop(s);
        let e = Store::open(&path).unwrap_err();
        assert!(e.to_string().contains("newer"), "{e}");
    }

    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        drop(Store::open(&path).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::open(&path).is_err());
    }

    #[test]
    fn one_live_tenant_per_email_case_insensitively() {
        let s = Store::memory().unwrap();
        let t = s
            .add(s.next_n().unwrap(), "Pat@Example.com", 1201, Q, 10)
            .unwrap();
        assert_eq!(t.id, "t1");
        assert_eq!(t.email, "pat@example.com");
        assert!(s.add(2, "pat@EXAMPLE.com", 1202, Q, 10).is_err());
        assert_eq!(s.by_email("PAT@example.com").unwrap().unwrap().n, 1);

        // Removing frees the email; a removed tenant cannot be changed.
        s.set_state(1, TenantState::Removed).unwrap();
        assert!(s.set_state(1, TenantState::Active).is_err());
        assert!(s.by_email("pat@example.com").unwrap().is_none());
        let t2 = s
            .add(s.next_n().unwrap(), "pat@example.com", 1202, Q, 11)
            .unwrap();
        assert_eq!(t2.id, "t2");
        assert_eq!(s.list().unwrap(), vec![t2]);
    }

    #[test]
    fn quota_and_state_changes() {
        let s = Store::memory().unwrap();
        s.add(1, "a@example.com", 1201, Q, 10).unwrap();
        let q = Quota {
            max_running: 4,
            ..Q
        };
        s.set_quota(1, q).unwrap();
        s.set_state(1, TenantState::Suspended).unwrap();
        let t = s.get(1).unwrap().unwrap();
        assert_eq!(t.quota, q);
        assert_eq!(t.state, TenantState::Suspended);
        assert!(s.set_quota(9, q).is_err());
    }

    #[test]
    fn a_slot_counts_once() {
        let s = Store::memory().unwrap();
        s.add(1, "a@example.com", 1201, Q, 10).unwrap();
        s.add(2, "b@example.com", 1202, Q, 10).unwrap();
        let sample = |n, sandbox: &str, slot| Sample {
            n,
            sandbox: sandbox.into(),
            slot,
            seconds: 15,
            cpus: 2,
            memory_mib: 2048,
        };
        let batch = [sample(1, "x", 0), sample(1, "x", 15), sample(2, "y", 15)];
        assert_eq!(s.record(&batch).unwrap(), 3);
        assert_eq!(s.record(&batch).unwrap(), 0);
        let u = s.usage(0, 30).unwrap();
        assert_eq!(
            u,
            vec![
                (
                    1,
                    Usage {
                        running_seconds: 30,
                        cpu_seconds: 60,
                        mib_seconds: 61440
                    }
                ),
                (
                    2,
                    Usage {
                        running_seconds: 15,
                        cpu_seconds: 30,
                        mib_seconds: 30720
                    }
                ),
            ]
        );
        assert_eq!(s.usage(15, 30).unwrap()[0].1.running_seconds, 15);
        assert_eq!(s.samples(0, 15).unwrap().len(), 1);
    }

    #[test]
    fn quota_json_takes_numbers_or_strings_and_nothing_else() {
        let q: Quota = serde_json::from_str(
            r#"{"maxSandboxes":5,"maxRunning":2,"maxCpus":8,"maxMemoryMib":"16384"}"#,
        )
        .unwrap();
        assert_eq!(q, Q);
        let q2: Quota = serde_json::from_str(
            r#"{"maxSandboxes":5,"maxRunning":2,"maxCpus":8,"maxMemoryMib":16384}"#,
        )
        .unwrap();
        assert_eq!(q2, Q);
        assert!(
            serde_json::from_str::<Quota>(
                r#"{"maxSandboxes":5,"maxRunning":2,"maxCpus":8,"maxMemoryMib":1,"x":1}"#
            )
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(Q).unwrap()["maxMemoryMib"],
            serde_json::json!("16384")
        );
    }

    #[test]
    fn emails_and_ids() {
        assert_eq!(normal_email(" A@B.co ").unwrap(), "a@b.co");
        assert!(normal_email("nobody").is_err());
        assert!(normal_email("a@b").is_err());
        assert!(normal_email("a b@c.d").is_err());
        assert_eq!(tenant_n("t12"), Some(12));
        assert_eq!(tenant_n("t0"), None);
        assert_eq!(tenant_n("12"), None);
        assert_eq!(tenant_id(3), "t3");
    }
}
