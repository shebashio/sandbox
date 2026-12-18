//! Checkpoints: snapshots of a stopped sandbox's disks (and its saved VM,
//! if it has one) that it can be rolled back to.
//!
//! A checkpoint is a directory `checkpoints/<id>/` inside the sandbox's own
//! directory, so `sbx rm` deletes it with the sandbox. It holds copies of
//! `root.img`, `state.img` and, when the sandbox was stopped with a saved VM,
//! `vm.state` and `vm.state.spec`, plus `checkpoint.json` (id, label, time).
//!
//! Every copy is made with [`crate::disk::copy`] to a name that does not
//! exist yet. On APFS that is `fclonefileat`, and on btrfs or XFS a reflink:
//! a copy-on-write clone, instant whatever the disk's size, that costs space
//! only as the two copies diverge. Elsewhere only the disk's data is copied;
//! its holes stay holes.
//!
//! Nothing is ever left half made: a checkpoint is built under a temporary
//! name and renamed into place, and a restore clones every file to a
//! temporary name before renaming each over the sandbox's own. Ids are made
//! here and are the only names used in paths; labels are data.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sbx_driver::VmStatus;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::daemon::{
    Daemon, Error, ROOT_DISK, Result, STATE_DISK, VM_STATE, VM_STATE_SPEC, discard_saved,
};
use crate::store::Record;

/// The sandbox's checkpoints, inside its directory.
pub const DIR: &str = "checkpoints";
/// A checkpoint's own record, inside its directory.
const META: &str = "checkpoint.json";
/// Prefix of a checkpoint being made or removed; never listed, and cleared
/// before the next one is made.
const TMP_PREFIX: &str = ".tmp-";
/// Prefix of a file being restored, inside the sandbox's directory.
const STAGE_PREFIX: &str = ".restore-";
/// Hex digits in a checkpoint id.
pub const ID_LEN: usize = 8;
/// Longest label, in characters.
pub const MAX_LABEL: usize = 200;

/// A sandbox's files a checkpoint holds, in the order a restore puts them
/// back: the disks first, the saved VM's spec last (a saved VM without its
/// spec is never resumed).
const FILES: [&str; 4] = [ROOT_DISK, STATE_DISK, VM_STATE, VM_STATE_SPEC];

/// One checkpoint, as recorded in its `checkpoint.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub id: String,
    /// Free text from the user; empty when none was given.
    #[serde(default)]
    pub label: String,
    pub created_at_unix: i64,
    /// Nanoseconds past `created_at_unix`, to order checkpoints made in
    /// the same second.
    #[serde(default)]
    pub created_at_nanos: u32,
    /// It holds a saved VM, so the first start after restoring it resumes.
    #[serde(default)]
    pub vm_state: bool,
    /// Space its files take (blocks allocated). Clones share blocks with
    /// the sandbox's disks, so the space it really costs is at most this.
    #[serde(skip)]
    pub size_bytes: u64,
}

/// An id sbxd could have made: [`ID_LEN`] lowercase hex digits. Anything
/// else is never joined onto a path.
pub fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks a label and trims the space around it: at most [`MAX_LABEL`]
/// characters, and no control characters (it is printed in tables and
/// written to the audit log).
pub fn validate_label(label: &str) -> Result<String> {
    let label = label.trim();
    if label.chars().count() > MAX_LABEL {
        return Err(Error::Invalid(format!(
            "a checkpoint label is at most {MAX_LABEL} characters"
        )));
    }
    if label.chars().any(char::is_control) {
        return Err(Error::Invalid(
            "a checkpoint label cannot contain control characters (newlines, tabs, escapes)".into(),
        ));
    }
    Ok(label.to_owned())
}

fn io(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let context = context.into();
    move |source| Error::Io { context, source }
}

/// Time since the Unix epoch; zero if the clock is before it.
fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// A fresh id, not used by any checkpoint in `root`.
fn new_id(root: &Path) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let nanos = since_epoch().as_nanos();
        let mut h = Sha256::new();
        h.update(format!(
            "{nanos} {} {}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let id = hex::encode(&h.finalize()[..ID_LEN / 2]);
        if !root.join(&id).exists() && !root.join(format!("{TMP_PREFIX}{id}")).exists() {
            return id;
        }
    }
}

fn mkdir_private(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Makes renames and new entries in `dir` durable.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    crate::disk::remove_item(path)
}

/// Clears what an interrupted create or remove left behind.
fn clear_leftovers(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        if e.file_name().to_string_lossy().starts_with(TMP_PREFIX)
            && let Err(err) = std::fs::remove_dir_all(e.path())
        {
            warn!(path = %e.path().display(), error = %err, "cannot clear a leftover checkpoint");
        }
    }
}

/// Checkpoints the sandbox whose directory is `dir` at `now` (since the
/// Unix epoch). The sandbox must be stopped.
pub fn create(dir: &Path, label: &str, now: Duration) -> Result<Checkpoint> {
    if !dir.join(ROOT_DISK).is_file() {
        return Err(Error::Precondition(format!(
            "{} has no root disk to checkpoint",
            dir.display()
        )));
    }
    let root = dir.join(DIR);
    mkdir_private(&root).map_err(io("creating the checkpoints directory"))?;
    clear_leftovers(&root);
    let id = new_id(&root);
    let tmp = root.join(format!("{TMP_PREFIX}{id}"));
    mkdir_private(&tmp).map_err(io("creating the checkpoint"))?;
    // A saved VM is a file or a directory, depending on the driver.
    let vm_state = dir.join(VM_STATE).exists() && dir.join(VM_STATE_SPEC).is_file();
    let cp = Checkpoint {
        id: id.clone(),
        label: label.to_owned(),
        created_at_unix: i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
        created_at_nanos: now.subsec_nanos(),
        vm_state,
        size_bytes: 0,
    };
    let built = (|| {
        for f in FILES {
            let saved_vm = f == VM_STATE || f == VM_STATE_SPEC;
            if (saved_vm && !vm_state) || !dir.join(f).exists() {
                continue;
            }
            crate::disk::copy_item(&dir.join(f), &tmp.join(f))
                .map_err(io(format!("copying {f}")))?;
        }
        let meta = serde_json::to_vec_pretty(&cp).map_err(|e| Error::Io {
            context: "recording the checkpoint".into(),
            source: e.into(),
        })?;
        write_private(&tmp.join(META), &meta).map_err(io("recording the checkpoint"))?;
        sync_dir(&tmp).map_err(io("saving the checkpoint"))?;
        std::fs::rename(&tmp, root.join(&id)).map_err(io("saving the checkpoint"))?;
        sync_dir(&root).map_err(io("saving the checkpoint"))
    })();
    if let Err(e) = built {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    Ok(Checkpoint {
        size_bytes: crate::disk::allocated(&root.join(&id)),
        ..cp
    })
}

/// The sandbox's checkpoints, oldest first. One whose record cannot be
/// read is left out (and logged).
pub fn list(dir: &Path) -> Result<Vec<Checkpoint>> {
    let root = dir.join(DIR);
    let entries = match std::fs::read_dir(&root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("listing checkpoints")(e)),
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !valid_id(&name) || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = e.path();
        let meta = std::fs::read(path.join(META))
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<Checkpoint>(&b).map_err(|e| e.to_string()));
        match meta {
            Ok(cp) if cp.id == name => out.push(Checkpoint {
                size_bytes: crate::disk::allocated(&path),
                ..cp
            }),
            Ok(_) => warn!(checkpoint = %path.display(), "checkpoint record names another id"),
            Err(error) => warn!(checkpoint = %path.display(), %error, "unreadable checkpoint"),
        }
    }
    out.sort_by(|a, b| {
        (a.created_at_unix, a.created_at_nanos, &a.id).cmp(&(
            b.created_at_unix,
            b.created_at_nanos,
            &b.id,
        ))
    });
    Ok(out)
}

/// The checkpoint `query` names, by exact id, else exact label, else unique
/// id prefix. `sandbox` is its name, for messages.
pub fn resolve(all: &[Checkpoint], query: &str, sandbox: &str) -> Result<Checkpoint> {
    if query.is_empty() {
        return Err(Error::Invalid(format!(
            "name a checkpoint (see `sbx checkpoint ls {sandbox}`)"
        )));
    }
    if let Some(cp) = all.iter().find(|c| c.id == query) {
        return Ok(cp.clone());
    }
    let ids = |v: &[&Checkpoint]| {
        v.iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let labelled: Vec<&Checkpoint> = all.iter().filter(|c| c.label == query).collect();
    match labelled.as_slice() {
        [one] => return Ok((*one).clone()),
        [] => {}
        many => {
            return Err(Error::Invalid(format!(
                "{} checkpoints of {sandbox} are labelled {query:?}; name one by id: {}",
                many.len(),
                ids(many)
            )));
        }
    }
    let prefixed: Vec<&Checkpoint> = all.iter().filter(|c| c.id.starts_with(query)).collect();
    match prefixed.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(Error::NotFound(format!(
            "sandbox {sandbox} has no checkpoint {query:?} (see `sbx checkpoint ls {sandbox}`)"
        ))),
        many => Err(Error::Invalid(format!(
            "{query:?} matches several checkpoints of {sandbox}: {}",
            ids(many)
        ))),
    }
}

/// The directory of checkpoint `id`; refuses an id sbxd could not have made.
fn checkpoint_dir(dir: &Path, id: &str) -> Result<PathBuf> {
    if !valid_id(id) {
        return Err(Error::Invalid(format!("{id:?} is not a checkpoint id")));
    }
    Ok(dir.join(DIR).join(id))
}

/// Puts the sandbox whose directory is `dir` back to checkpoint `cp`: its
/// disks, and its saved VM if the checkpoint has one. Any saved VM the
/// sandbox has now is discarded: it belongs to the disks being replaced.
/// The sandbox must be stopped.
pub fn restore(dir: &Path, cp: &Checkpoint) -> Result<()> {
    let src = checkpoint_dir(dir, &cp.id)?;
    if !src.join(ROOT_DISK).is_file() {
        return Err(Error::Precondition(format!(
            "checkpoint {} has no root disk; it cannot be restored",
            cp.id
        )));
    }
    let has_vm = src.join(VM_STATE).exists() && src.join(VM_STATE_SPEC).is_file();
    let wanted: Vec<&str> = FILES
        .into_iter()
        .filter(|f| {
            let saved_vm = *f == VM_STATE || *f == VM_STATE_SPEC;
            (!saved_vm || has_vm) && src.join(f).exists()
        })
        .collect();

    // Clone everything first, so a failure leaves the sandbox as it was.
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let cloned = wanted.iter().try_for_each(|f| {
        let tmp = dir.join(format!("{STAGE_PREFIX}{f}"));
        remove_if_exists(&tmp).map_err(io(format!("clearing {}", tmp.display())))?;
        staged.push((tmp.clone(), dir.join(f)));
        crate::disk::copy_item(&src.join(f), &tmp)
            .map_err(io(format!("copying {f} from the checkpoint")))
    });
    if let Err(e) = cloned {
        for (tmp, _) in &staged {
            let _ = crate::disk::remove_item(tmp);
        }
        return Err(e);
    }

    discard_saved(dir);
    for (tmp, dst) in &staged {
        if let Err(e) = std::fs::rename(tmp, dst) {
            for (tmp, _) in &staged {
                let _ = crate::disk::remove_item(tmp);
            }
            // The saved VM is gone, so whatever disks are in place boot.
            return Err(io(format!(
                "replacing {} (the sandbox may be partly restored; restore it again)",
                dst.display()
            ))(e));
        }
    }
    sync_dir(dir).map_err(io("saving the restored disks"))
}

/// Deletes checkpoint `cp` of the sandbox whose directory is `dir`. It is
/// renamed out of the list first, so it is either listed whole or gone.
pub fn remove(dir: &Path, cp: &Checkpoint) -> Result<()> {
    let src = checkpoint_dir(dir, &cp.id)?;
    let doomed = dir.join(DIR).join(format!("{TMP_PREFIX}rm-{}", cp.id));
    let _ = std::fs::remove_dir_all(&doomed);
    std::fs::rename(&src, &doomed).map_err(io("removing the checkpoint"))?;
    std::fs::remove_dir_all(&doomed).map_err(io("removing the checkpoint"))
}

/// The API form of a checkpoint of `rec`.
pub fn to_proto(rec: &Record, cp: Checkpoint) -> sbx_proto::v1::Checkpoint {
    sbx_proto::v1::Checkpoint {
        id: cp.id,
        label: cp.label,
        created_at_unix: cp.created_at_unix,
        size_bytes: cp.size_bytes,
        vm_state: cp.vm_state,
        sandbox_id: rec.id.clone(),
        sandbox_name: rec.name.clone(),
    }
}

/// Runs file work off the async runtime: a copy is a real copy where the
/// filesystem cannot clone.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Unavailable(format!("checkpoint task failed: {e}")))?
}

impl Daemon {
    /// Refuses a sandbox that is not stopped.
    async fn ensure_stopped(&self, rec: &Record) -> Result<()> {
        match self.driver.status(&rec.id).await? {
            VmStatus::Stopped | VmStatus::Error(_) => Ok(()),
            s => Err(Error::Precondition(format!(
                "sandbox {} is {}; stop it first (`sbx stop {}`)",
                rec.name,
                format!("{s:?}").to_lowercase(),
                rec.name
            ))),
        }
    }

    /// The sandbox `query` names, locked against other lifecycle changes.
    async fn locked(&self, query: &str) -> Result<(Record, tokio::sync::OwnedMutexGuard<()>)> {
        let rec = self.record(query)?;
        let guard = self.lock_for(&rec.id).lock_owned().await;
        // It may have been removed while we waited.
        Ok((self.record(&rec.id)?, guard))
    }

    /// Checkpoints a stopped sandbox (`sbx checkpoint`).
    pub async fn checkpoint(&self, query: &str, label: &str) -> Result<(Record, Checkpoint)> {
        let label = validate_label(label)?;
        let (rec, _guard) = self.locked(query).await?;
        self.ensure_stopped(&rec).await?;
        let dir = self.paths.sandbox_dir(&rec.id);
        let cp = blocking(move || create(&dir, &label, since_epoch())).await?;
        info!(event = "sandbox.checkpoint", sandbox = %rec.id, checkpoint = %cp.id, label = %cp.label, vm_state = cp.vm_state);
        Ok((rec, cp))
    }

    /// A sandbox's checkpoints, oldest first.
    pub async fn checkpoints(&self, query: &str) -> Result<(Record, Vec<Checkpoint>)> {
        let rec = self.record(query)?;
        let dir = self.paths.sandbox_dir(&rec.id);
        let all = blocking(move || list(&dir)).await?;
        Ok((rec, all))
    }

    /// Rolls a stopped sandbox back to a checkpoint (`sbx restore`).
    pub async fn restore_checkpoint(
        &self,
        query: &str,
        checkpoint: &str,
    ) -> Result<(Record, Checkpoint)> {
        let (rec, _guard) = self.locked(query).await?;
        self.ensure_stopped(&rec).await?;
        let dir = self.paths.sandbox_dir(&rec.id);
        let (name, checkpoint) = (rec.name.clone(), checkpoint.to_owned());
        let cp = blocking(move || {
            let cp = resolve(&list(&dir)?, &checkpoint, &name)?;
            restore(&dir, &cp)?;
            Ok(cp)
        })
        .await?;
        info!(event = "sandbox.restore", sandbox = %rec.id, checkpoint = %cp.id, label = %cp.label, vm_state = cp.vm_state);
        Ok((rec, cp))
    }

    /// Deletes a checkpoint (`sbx checkpoint rm`). The sandbox may be
    /// running: its own disks are not touched.
    pub async fn remove_checkpoint(
        &self,
        query: &str,
        checkpoint: &str,
    ) -> Result<(Record, Checkpoint)> {
        let (rec, _guard) = self.locked(query).await?;
        let dir = self.paths.sandbox_dir(&rec.id);
        let (name, checkpoint) = (rec.name.clone(), checkpoint.to_owned());
        let cp = blocking(move || {
            let cp = resolve(&list(&dir)?, &checkpoint, &name)?;
            remove(&dir, &cp)?;
            Ok(cp)
        })
        .await?;
        info!(event = "sandbox.checkpoint_remove", sandbox = %rec.id, checkpoint = %cp.id, label = %cp.label);
        Ok((rec, cp))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A stopped sandbox's directory with disks (and a saved VM if `vm`).
    fn sandbox(vm: bool) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(ROOT_DISK), b"root v1").unwrap();
        std::fs::write(t.path().join(STATE_DISK), b"state v1").unwrap();
        std::fs::write(t.path().join("machine-id"), b"mid").unwrap();
        if vm {
            std::fs::write(t.path().join(VM_STATE), b"memory v1").unwrap();
            std::fs::write(t.path().join(VM_STATE_SPEC), b"fp v1").unwrap();
        }
        t
    }

    fn read(dir: &Path, f: &str) -> String {
        std::fs::read_to_string(dir.join(f)).unwrap()
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn cp(id: &str, label: &str, at: i64) -> Checkpoint {
        Checkpoint {
            id: id.into(),
            label: label.into(),
            created_at_unix: at,
            created_at_nanos: 0,
            vm_state: false,
            size_bytes: 0,
        }
    }

    #[test]
    fn ids_are_short_hex_and_fresh() {
        let t = tempfile::tempdir().unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let id = new_id(t.path());
            assert!(valid_id(&id), "{id}");
            assert!(seen.insert(id));
        }
        // An id in use is never handed out again.
        let taken = new_id(t.path());
        std::fs::create_dir(t.path().join(&taken)).unwrap();
        for _ in 0..50 {
            assert_ne!(new_id(t.path()), taken);
        }
    }

    #[test]
    fn only_generated_ids_are_valid() {
        assert!(valid_id("0123abcd"));
        for bad in [
            "",
            "0123abc",
            "0123abcde",
            "0123ABCD",
            "../../x",
            "..",
            "0123abc/",
            ".tmp-abc",
            "0123abcg",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
        let t = tempfile::tempdir().unwrap();
        assert!(checkpoint_dir(t.path(), "../../etc").is_err());
    }

    #[test]
    fn labels_are_checked_text() {
        assert_eq!(
            validate_label("  before refactor ").unwrap(),
            "before refactor"
        );
        assert_eq!(validate_label("").unwrap(), "");
        assert_eq!(
            validate_label("../../etc/passwd").unwrap(),
            "../../etc/passwd"
        );
        assert_eq!(validate_label("ünïcode ✓").unwrap(), "ünïcode ✓");
        assert!(validate_label(&"x".repeat(MAX_LABEL)).is_ok());
        assert!(validate_label(&"x".repeat(MAX_LABEL + 1)).is_err());
        for bad in ["a\nb", "a\tb", "\u{1b}[31mred", "nul\0"] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn create_copies_disks_and_lists_them() {
        let t = sandbox(false);
        let a = create(t.path(), "first", secs(100)).unwrap();
        assert!(valid_id(&a.id));
        assert!(!a.vm_state);
        let cdir = t.path().join(DIR).join(&a.id);
        assert_eq!(read(&cdir, ROOT_DISK), "root v1");
        assert_eq!(read(&cdir, STATE_DISK), "state v1");
        assert!(!cdir.join(VM_STATE).exists());
        assert!(!cdir.join("machine-id").exists());
        // A label is data: never a path.
        let b = create(t.path(), "../../escape", secs(50)).unwrap();
        assert!(t.path().join(DIR).join(&b.id).is_dir());
        assert!(!t.path().join("escape").exists());

        let all = list(t.path()).unwrap();
        assert_eq!(
            all.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            [b.id.as_str(), a.id.as_str()],
            "oldest first"
        );
        assert_eq!(all[1].label, "first");
        // Made in the same second, they are listed in the order made.
        let c = create(t.path(), "", Duration::new(100, 2)).unwrap();
        let d = create(t.path(), "", Duration::new(100, 1)).unwrap();
        let ids: Vec<String> = list(t.path()).unwrap().into_iter().map(|c| c.id).collect();
        assert_eq!(ids, [b.id.clone(), a.id.clone(), d.id, c.id]);
        assert!(all[1].size_bytes > 0);
    }

    #[test]
    fn create_takes_a_saved_vm_only_whole() {
        let t = sandbox(true);
        let c = create(t.path(), "", secs(1)).unwrap();
        assert!(c.vm_state);
        let cdir = t.path().join(DIR).join(&c.id);
        assert_eq!(read(&cdir, VM_STATE), "memory v1");
        assert_eq!(read(&cdir, VM_STATE_SPEC), "fp v1");

        // A state without its spec is not a saved VM.
        std::fs::remove_file(t.path().join(VM_STATE_SPEC)).unwrap();
        let c = create(t.path(), "", secs(2)).unwrap();
        assert!(!c.vm_state);
        assert!(!t.path().join(DIR).join(&c.id).join(VM_STATE).exists());
    }

    #[test]
    fn create_needs_a_root_disk_and_leaves_nothing_on_failure() {
        let t = tempfile::tempdir().unwrap();
        assert!(create(t.path(), "", secs(1)).is_err());
        assert!(list(t.path()).unwrap().is_empty());
    }

    #[test]
    fn leftovers_are_never_listed_and_are_cleared() {
        let t = sandbox(false);
        let root = t.path().join(DIR);
        std::fs::create_dir_all(root.join(".tmp-0123abcd")).unwrap();
        std::fs::write(root.join(".tmp-0123abcd").join(ROOT_DISK), b"half").unwrap();
        // Not an id, and an id whose record is missing or names another.
        std::fs::create_dir_all(root.join("not-an-id")).unwrap();
        std::fs::create_dir_all(root.join("deadbeef")).unwrap();
        std::fs::create_dir_all(root.join("feedface")).unwrap();
        std::fs::write(
            root.join("feedface").join(META),
            serde_json::to_vec(&cp("deadbeef", "", 1)).unwrap(),
        )
        .unwrap();
        assert!(list(t.path()).unwrap().is_empty());
        let c = create(t.path(), "", secs(1)).unwrap();
        assert!(!root.join(".tmp-0123abcd").exists());
        assert_eq!(list(t.path()).unwrap(), [c]);
    }

    #[test]
    fn restore_puts_the_disks_back() {
        let t = sandbox(false);
        let c = create(t.path(), "", secs(1)).unwrap();
        std::fs::write(t.path().join(ROOT_DISK), b"root v2").unwrap();
        std::fs::write(t.path().join(STATE_DISK), b"state v2").unwrap();
        restore(t.path(), &c).unwrap();
        assert_eq!(read(t.path(), ROOT_DISK), "root v1");
        assert_eq!(read(t.path(), STATE_DISK), "state v1");
        // The checkpoint itself is untouched and can be restored again.
        std::fs::write(t.path().join(ROOT_DISK), b"root v3").unwrap();
        restore(t.path(), &c).unwrap();
        assert_eq!(read(t.path(), ROOT_DISK), "root v1");
        // Nothing staged is left behind.
        let stray: Vec<_> = std::fs::read_dir(t.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(STAGE_PREFIX))
            .collect();
        assert!(stray.is_empty(), "{stray:?}");
    }

    #[test]
    fn restore_swaps_the_saved_vm_with_the_disks() {
        // A checkpoint with a saved VM brings it back...
        let t = sandbox(true);
        let with_vm = create(t.path(), "", secs(1)).unwrap();
        discard_saved(t.path());
        restore(t.path(), &with_vm).unwrap();
        assert_eq!(read(t.path(), VM_STATE), "memory v1");
        assert_eq!(read(t.path(), VM_STATE_SPEC), "fp v1");

        // ...and one without discards the sandbox's: it belongs to other
        // disks.
        discard_saved(t.path());
        let without = create(t.path(), "", secs(2)).unwrap();
        std::fs::write(t.path().join(VM_STATE), b"memory v2").unwrap();
        std::fs::write(t.path().join(VM_STATE_SPEC), b"fp v2").unwrap();
        restore(t.path(), &without).unwrap();
        assert!(!t.path().join(VM_STATE).exists());
        assert!(!t.path().join(VM_STATE_SPEC).exists());
    }

    #[test]
    fn a_saved_vm_may_be_a_directory() {
        // Cloud Hypervisor saves a directory of files, not one file.
        let t = sandbox(false);
        let state = t.path().join(VM_STATE);
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("memory-ranges"), b"memory v1").unwrap();
        std::fs::write(state.join("state.json"), b"{}").unwrap();
        std::fs::write(t.path().join(VM_STATE_SPEC), b"fp v1").unwrap();
        let c = create(t.path(), "", secs(1)).unwrap();
        assert!(c.vm_state);
        assert!(c.size_bytes > 0);
        let cstate = t.path().join(DIR).join(&c.id).join(VM_STATE);
        assert_eq!(read(&cstate, "memory-ranges"), "memory v1");

        // Restoring replaces whatever saved VM is there with the copy.
        discard_saved(t.path());
        assert!(!state.exists());
        std::fs::write(&state, b"a file from another driver").unwrap();
        restore(t.path(), &c).unwrap();
        assert_eq!(read(&state, "memory-ranges"), "memory v1");
        assert_eq!(read(&state, "state.json"), "{}");
        assert_eq!(read(t.path(), VM_STATE_SPEC), "fp v1");
    }

    #[test]
    fn a_failed_restore_changes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = sandbox(true);
        let c = create(t.path(), "", secs(1)).unwrap();
        let cdir = t.path().join(DIR).join(&c.id);
        std::fs::write(t.path().join(ROOT_DISK), b"root v2").unwrap();
        std::fs::write(t.path().join(VM_STATE), b"memory v2").unwrap();
        std::fs::write(t.path().join(VM_STATE_SPEC), b"fp v2").unwrap();

        // The saved VM cannot be read: the disks before it are already
        // staged when the copy fails.
        let mode = |m| std::fs::Permissions::from_mode(m);
        std::fs::set_permissions(cdir.join(VM_STATE), mode(0o000)).unwrap();
        // (Root reads it anyway; then there is nothing to test.)
        if std::fs::read(cdir.join(VM_STATE)).is_err() {
            assert!(restore(t.path(), &c).is_err());
            assert_eq!(read(t.path(), ROOT_DISK), "root v2");
            assert_eq!(read(t.path(), VM_STATE), "memory v2");
            assert_eq!(read(t.path(), VM_STATE_SPEC), "fp v2");
            let staged = std::fs::read_dir(t.path())
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(STAGE_PREFIX));
            assert!(!staged, "staged files left behind");
        }
        std::fs::set_permissions(cdir.join(VM_STATE), mode(0o600)).unwrap();

        // A checkpoint without its root disk is refused outright.
        std::fs::remove_file(cdir.join(ROOT_DISK)).unwrap();
        assert!(matches!(restore(t.path(), &c), Err(Error::Precondition(_))));
        assert_eq!(read(t.path(), ROOT_DISK), "root v2");
    }

    #[test]
    fn resolve_by_id_label_or_prefix() {
        let all = [
            cp("aaaa1111", "base", 1),
            cp("aaaa2222", "twice", 2),
            cp("bbbb3333", "twice", 3),
            cp("cccc4444", "aaaa2222", 4),
        ];
        let id = |q: &str| resolve(&all, q, "s").map(|c| c.id);
        assert_eq!(id("aaaa1111").unwrap(), "aaaa1111");
        // An exact id beats a label that looks like one.
        assert_eq!(id("aaaa2222").unwrap(), "aaaa2222");
        assert_eq!(id("base").unwrap(), "aaaa1111");
        assert_eq!(id("bbbb").unwrap(), "bbbb3333");
        assert!(matches!(id("twice"), Err(Error::Invalid(m)) if m.contains("aaaa2222, bbbb3333")));
        assert!(matches!(id("aaaa"), Err(Error::Invalid(_))));
        assert!(matches!(id("dddd"), Err(Error::NotFound(m)) if m.contains("sbx checkpoint ls s")));
        assert!(matches!(id("../aaaa1111"), Err(Error::NotFound(_))));
        assert!(matches!(id(""), Err(Error::Invalid(_))));
    }

    #[test]
    fn remove_deletes_only_that_checkpoint() {
        let t = sandbox(false);
        let a = create(t.path(), "a", secs(1)).unwrap();
        let b = create(t.path(), "b", secs(2)).unwrap();
        remove(t.path(), &a).unwrap();
        assert_eq!(list(t.path()).unwrap(), std::slice::from_ref(&b));
        assert!(remove(t.path(), &a).is_err());
        assert!(remove(t.path(), &cp("../../x", "", 0)).is_err());
        // The sandbox's own disks are untouched.
        assert_eq!(read(t.path(), ROOT_DISK), "root v1");
        let leftovers: Vec<_> = std::fs::read_dir(t.path().join(DIR))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from(&b.id)]);
    }
}
