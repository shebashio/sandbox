//! Copies a directory tree with modes and ownership, never following
//! symlinks. Used to seed a state-disk directory from the image's copy the
//! first time it is mounted.

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
use std::path::Path;

/// Copies the contents of `src` into `dst` (which must exist). Directories,
/// regular files and symlinks are copied; device nodes, FIFOs and sockets are
/// skipped. Returns the number of entries copied.
pub fn copy_contents(src: &Path, dst: &Path) -> io::Result<u64> {
    let mut copied = 0;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from)?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
        } else if kind.is_dir() {
            fs::create_dir(&to)?;
            copied += copy_contents(&from, &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        } else if kind.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        } else {
            continue;
        }
        own(&to, &meta)?;
        copied += 1;
    }
    Ok(copied)
}

/// Gives `path` the owner of `meta`. Only root may change owners; anyone else
/// (tests) keeps their own, which is what the copy has already.
fn own(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    match lchown(path, Some(meta.uid()), Some(meta.gid())) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn copies_files_dirs_and_symlinks_without_following() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        let dst = t.path().join("dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir(&dst).unwrap();
        fs::write(src.join(".profile"), "export A=1\n").unwrap();
        fs::set_permissions(src.join(".profile"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(src.join("sub/f"), "x").unwrap();
        std::os::unix::fs::symlink("/etc", src.join("link")).unwrap();

        assert_eq!(copy_contents(&src, &dst).unwrap(), 4);
        assert_eq!(
            fs::read_to_string(dst.join(".profile")).unwrap(),
            "export A=1\n"
        );
        let mode = fs::metadata(dst.join(".profile")).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(dst.join("sub/f")).unwrap(), "x");
        assert_eq!(fs::read_link(dst.join("link")).unwrap(), Path::new("/etc"));
        assert!(
            fs::symlink_metadata(dst.join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
