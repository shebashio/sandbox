//! Persistent sandbox records. Runtime state (running, stopped) comes from the
//! driver; this file holds only what must survive a daemon restart.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub name: String,
    pub workspace: PathBuf,
    pub template: String,
    /// What the template resolved to when the sandbox was made (an image
    /// manifest digest). Empty for records from before templates were images.
    #[serde(default)]
    pub image: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub created_at_unix: i64,
    /// Extra workspaces, fixed at creation. Empty for older records.
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// The workspace is cloned into the sandbox, not mounted (`--clone`).
    #[serde(default)]
    pub git_clone: bool,
    /// Host ports forwarded into the sandbox while it runs.
    #[serde(default)]
    pub ports: Vec<crate::ports::Port>,
    /// Idle auto-stop; the daemon's default for older records.
    #[serde(default)]
    pub idle_stop: crate::idle::Setting,
}

/// An extra workspace: a host directory and where the guest sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub host_path: PathBuf,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no sandbox matches {0:?}")]
    NotFound(String),
    #[error("{query:?} matches several sandboxes: {matches}")]
    Ambiguous { query: String, matches: String },
    #[error("reading or writing sandbox state: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandbox state file is corrupt: {0}")]
    Corrupt(#[from] serde_json::Error),
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct File {
    version: u32,
    sandboxes: Vec<Record>,
}

const FILE_VERSION: u32 = 1;
/// Shortest id prefix accepted when resolving a sandbox reference.
const MIN_PREFIX: usize = 4;

#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    records: Mutex<Vec<Record>>,
}

impl Store {
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let records = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<File>(&bytes)?.sandboxes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            records: Mutex::new(records),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Record>> {
        self.records.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn list(&self) -> Vec<Record> {
        self.lock().clone()
    }

    pub fn get(&self, id: &str) -> Option<Record> {
        self.lock().iter().find(|r| r.id == id).cloned()
    }

    pub fn name_taken(&self, name: &str, except_id: &str) -> bool {
        self.lock()
            .iter()
            .any(|r| r.name == name && r.id != except_id)
    }

    /// Resolves an exact id, an exact name, or a unique id prefix.
    pub fn resolve(&self, query: &str) -> Result<Record, StoreError> {
        let records = self.lock();
        // An exact id first, then an exact name: a sandbox may be named like
        // another's id, and the id must still mean that other sandbox.
        if let Some(r) = records.iter().find(|r| r.id == query) {
            return Ok(r.clone());
        }
        if let Some(r) = records.iter().find(|r| r.name == query) {
            return Ok(r.clone());
        }
        if query.len() >= MIN_PREFIX {
            let hits: Vec<&Record> = records.iter().filter(|r| r.id.starts_with(query)).collect();
            match hits.as_slice() {
                [one] => return Ok((*one).clone()),
                [] => {}
                many => {
                    return Err(StoreError::Ambiguous {
                        query: query.to_owned(),
                        matches: many
                            .iter()
                            .map(|r| r.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", "),
                    });
                }
            }
        }
        Err(StoreError::NotFound(query.to_owned()))
    }

    pub fn insert(&self, rec: Record) -> Result<(), StoreError> {
        let mut records = self.lock();
        records.retain(|r| r.id != rec.id);
        records.push(rec);
        records.sort_by(|a, b| a.name.cmp(&b.name));
        persist(&self.path, &records)
    }

    pub fn remove(&self, id: &str) -> Result<(), StoreError> {
        let mut records = self.lock();
        records.retain(|r| r.id != id);
        persist(&self.path, &records)
    }
}

fn persist(path: &Path, records: &[Record]) -> Result<(), StoreError> {
    write_json_atomic(
        path,
        &File {
            version: FILE_VERSION,
            sandboxes: records.to_vec(),
        },
    )
}

/// Writes `value` as JSON atomically, private to the user: temp file in the
/// same directory (0600), fsync, rename.
pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<(), StoreError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn rec(id: &str, name: &str) -> Record {
        Record {
            id: id.into(),
            name: name.into(),
            workspace: "/w".into(),
            template: "base".into(),
            image: String::new(),
            cpus: 2,
            memory_mib: 2048,
            created_at_unix: 0,
            mounts: vec![Mount {
                host_path: "/data".into(),
                target: "/opt/data".into(),
                read_only: true,
            }],
            git_clone: false,
            ports: Vec::new(),
            idle_stop: crate::idle::Setting::Default,
        }
    }

    #[test]
    fn records_from_before_mounts_load() {
        let r: Record = serde_json::from_str(
            r#"{"id":"abcdef123456","name":"p","workspace":"/w","template":"base",
                "image":"","cpus":2,"memory_mib":2048,"created_at_unix":0}"#,
        )
        .unwrap();
        assert!(r.mounts.is_empty());
        assert_eq!(r.idle_stop, crate::idle::Setting::Default);
    }

    #[test]
    fn persists_and_reloads() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("s.json");
        let s = Store::load(&path).unwrap();
        s.insert(rec("abcdef123456", "proj-base")).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let s2 = Store::load(&path).unwrap();
        assert_eq!(s2.list(), vec![rec("abcdef123456", "proj-base")]);
        s2.remove("abcdef123456").unwrap();
        assert!(Store::load(&path).unwrap().list().is_empty());
    }

    #[test]
    fn an_id_beats_a_sandbox_named_like_it() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::load(&t.path().join("s.json")).unwrap();
        // A sandbox named "ffffffffffff" sorts before "zz-target", whose id that is.
        s.insert(rec("ffffffffffff", "zz-target")).unwrap();
        s.insert(rec("aaaaaaaaaaaa", "ffffffffffff")).unwrap();
        assert_eq!(s.resolve("ffffffffffff").unwrap().name, "zz-target");
        // Its own name still works when no id equals it.
        assert_eq!(s.resolve("zz-target").unwrap().id, "ffffffffffff");
        assert_eq!(s.resolve("aaaaaaaaaaaa").unwrap().name, "ffffffffffff");
    }

    #[test]
    fn resolves_id_name_and_prefix() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::load(&t.path().join("s.json")).unwrap();
        s.insert(rec("abcdef123456", "one")).unwrap();
        s.insert(rec("abcd99999999", "two")).unwrap();
        assert_eq!(s.resolve("one").unwrap().id, "abcdef123456");
        assert_eq!(s.resolve("abcd99999999").unwrap().name, "two");
        assert_eq!(s.resolve("abcde").unwrap().name, "one");
        assert!(matches!(
            s.resolve("abcd"),
            Err(StoreError::Ambiguous { .. })
        ));
        assert!(
            matches!(s.resolve("abc"), Err(StoreError::NotFound(_))),
            "prefixes under 4 chars are not accepted"
        );
        assert!(matches!(s.resolve("zzzz"), Err(StoreError::NotFound(_))));
    }

    #[test]
    fn corrupt_file_is_an_error_not_an_empty_store() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("s.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(Store::load(&path), Err(StoreError::Corrupt(_))));
    }
}
