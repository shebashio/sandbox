//! Copying disk images.
//!
//! Sandbox disks are large sparse files (a 20 GiB state disk may hold a few
//! MiB), so a copy must neither take long nor fill the holes in. On APFS
//! `std::fs::copy` clones the file. On Linux it would read every hole back as
//! zeros and write them out, so [`copy`] walks the file's data extents
//! (`SEEK_DATA` / `SEEK_HOLE`) and copies only those with
//! `copy_file_range`, which shares the extents instead (a reflink) on
//! filesystems that can, such as btrfs and XFS.

use std::io;
use std::path::Path;

/// Copies `src` to `dst` (created, or truncated if it exists) with `src`'s
/// permissions, keeping holes and cloning where the filesystem can.
pub fn copy(src: &Path, dst: &Path) -> io::Result<()> {
    imp::copy(src, dst)
}

/// Copies `src`, a file or a directory of files, to `dst`. A saved VM is
/// either: one file from Virtualization.framework, a directory from Cloud
/// Hypervisor. A directory is copied into a new private directory at `dst`
/// (which must not exist), each file as [`copy`] does.
pub fn copy_item(src: &Path, dst: &Path) -> io::Result<()> {
    if !std::fs::symlink_metadata(src)?.is_dir() {
        return copy(src, dst);
    }
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new().mode(0o700).create(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        copy_item(&entry.path(), &dst.join(entry.file_name()))?;
    }
    Ok(())
}

/// Removes `path`, a file or a directory with what it holds; one that is
/// not there is no error.
pub fn remove_item(path: &Path) -> io::Result<()> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) => Err(e),
    };
    match removed {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Space `path` takes on disk: a file's allocated blocks, or the sum over a
/// directory's contents.
pub fn allocated(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.blocks().saturating_mul(512);
    }
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().map(|e| allocated(&e.path())).sum())
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::path::Path;

    pub fn copy(src: &Path, dst: &Path) -> io::Result<()> {
        // On APFS this is `fclonefileat`: instant and copy-on-write.
        std::fs::copy(src, dst).map(drop)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::unistd::{Whence, lseek};

    /// Largest single `copy_file_range` request.
    const CHUNK: usize = 1 << 30;

    pub fn copy(src: &Path, dst: &Path) -> io::Result<()> {
        let input = File::open(src)?;
        let meta = input.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", src.display()),
            ));
        }
        let mode = meta.permissions().mode() & 0o7777;
        let output = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(dst)?;
        // An existing file keeps its mode through open(2): set it as copy does.
        output.set_permissions(std::fs::Permissions::from_mode(mode))?;
        let len = meta.len();
        for (start, end) in data_ranges(&input, len)? {
            copy_range(&input, &output, start, end)?;
        }
        // Holes at the end are not written: the length makes them.
        output.set_len(len)?;
        Ok(())
    }

    /// The `[start, end)` byte ranges of `file` that hold data. A filesystem
    /// without `SEEK_DATA` reports the whole file as one range.
    pub(super) fn data_ranges(file: &File, len: u64) -> io::Result<Vec<(u64, u64)>> {
        let len = i64::try_from(len).map_err(|_| io::Error::other("file too large"))?;
        let mut ranges = Vec::new();
        let mut pos = 0i64;
        while pos < len {
            let start = match lseek(file, pos, Whence::SeekData) {
                Ok(s) => s,
                // No data after `pos`: the rest is a hole.
                Err(Errno::ENXIO) => break,
                Err(Errno::EINVAL | Errno::EOPNOTSUPP) if pos == 0 => {
                    return Ok(vec![(0, len as u64)]);
                }
                Err(e) => return Err(e.into()),
            };
            let end = lseek(file, start, Whence::SeekHole)?.min(len);
            if end > start {
                ranges.push((start as u64, end as u64));
            }
            pos = end;
        }
        Ok(ranges)
    }

    /// Copies `[start, end)` in the kernel, falling back to read/write where
    /// `copy_file_range` cannot be used (an old kernel, some filesystems).
    fn copy_range(input: &File, output: &File, start: u64, end: u64) -> io::Result<()> {
        let mut off_in = start as i64;
        let mut off_out = start as i64;
        let end = end as i64;
        while off_in < end {
            let want = usize::try_from(end - off_in).unwrap_or(CHUNK).min(CHUNK);
            match nix::fcntl::copy_file_range(
                input,
                Some(&mut off_in),
                output,
                Some(&mut off_out),
                want,
            ) {
                // The source shrank under us: nothing left to copy.
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(Errno::EINTR) => {}
                Err(Errno::ENOSYS | Errno::EXDEV | Errno::EOPNOTSUPP | Errno::EINVAL) => {
                    return copy_range_slow(input, output, off_in as u64, end as u64);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn copy_range_slow(input: &File, output: &File, start: u64, end: u64) -> io::Result<()> {
        let (mut input, mut output) = (input.try_clone()?, output.try_clone()?);
        input.seek(SeekFrom::Start(start))?;
        output.seek(SeekFrom::Start(start))?;
        let copied = io::copy(&mut (&mut input).take(end - start), &mut output)?;
        if copied != end - start {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the source file shrank while it was copied",
            ));
        }
        output.flush()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn items_are_files_or_directories() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("vm.state");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("config.json"), b"{}").unwrap();
        std::fs::create_dir(src.join("nested")).unwrap();
        std::fs::write(src.join("nested").join("x"), b"x").unwrap();
        let dst = dir.path().join("copy");
        copy_item(&src, &dst).unwrap();
        assert_eq!(std::fs::read(dst.join("config.json")).unwrap(), b"{}");
        assert_eq!(std::fs::read(dst.join("nested").join("x")).unwrap(), b"x");
        let mode = std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(allocated(&dst) > 0);

        let file = dir.path().join("one");
        std::fs::write(&file, b"one").unwrap();
        copy_item(&file, &dir.path().join("two")).unwrap();
        assert_eq!(std::fs::read(dir.path().join("two")).unwrap(), b"one");

        remove_item(&dst).unwrap();
        remove_item(&file).unwrap();
        assert!(!dst.exists() && !file.exists());
        // Already gone is fine.
        remove_item(&dst).unwrap();
    }

    /// A 64 MiB file with data at 0, 20 MiB and in its last bytes.
    fn sparse_image(path: &Path) -> Vec<(u64, Vec<u8>)> {
        let parts = vec![
            (0, b"root".repeat(1024)),
            (20 * MIB, b"state".repeat(4096)),
            (64 * MIB - 8, b"the end!".to_vec()),
        ];
        let mut f = std::fs::File::create(path).unwrap();
        f.set_len(64 * MIB).unwrap();
        for (at, bytes) in &parts {
            f.seek(SeekFrom::Start(*at)).unwrap();
            f.write_all(bytes).unwrap();
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        parts
    }

    #[test]
    fn copies_the_contents_length_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (dir.path().join("a.img"), dir.path().join("b.img"));
        let parts = sparse_image(&src);
        copy(&src, &dst).unwrap();
        let got = std::fs::read(&dst).unwrap();
        assert_eq!(got.len() as u64, 64 * MIB);
        for (at, bytes) in parts {
            let at = at as usize;
            assert_eq!(&got[at..at + bytes.len()], &bytes[..]);
        }
        assert!(got[1024 * 1024..2 * 1024 * 1024].iter().all(|b| *b == 0));
        let mode = std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn keeps_holes() {
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (dir.path().join("a.img"), dir.path().join("b.img"));
        sparse_image(&src);
        copy(&src, &dst).unwrap();
        let src_blocks = std::fs::metadata(&src).unwrap().blocks();
        let dst_blocks = std::fs::metadata(&dst).unwrap().blocks();
        // 512-byte blocks; a filled-in copy would be 131072 of them.
        assert!(
            dst_blocks <= src_blocks.max(1) * 4,
            "src {src_blocks} dst {dst_blocks}"
        );
        assert!(
            dst_blocks < 64 * MIB / 512 / 4,
            "the copy filled its holes: {dst_blocks}"
        );
    }

    #[test]
    fn overwrites_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (dir.path().join("a.img"), dir.path().join("b.img"));
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dst, b"an older and longer file").unwrap();
        copy(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"new");
    }

    #[test]
    fn copies_an_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let (src, dst) = (dir.path().join("a.img"), dir.path().join("b.img"));
        std::fs::write(&src, b"").unwrap();
        copy(&src, &dst).unwrap();
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_the_data_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.img");
        sparse_image(&src);
        let f = std::fs::File::open(&src).unwrap();
        let ranges = imp::data_ranges(&f, 64 * MIB).unwrap();
        // Filesystems round to their own block size, and tmpfs may report one
        // range per page; what matters is that the hole at 1-19 MiB is skipped
        // and every written byte is covered.
        for at in [0, 20 * MIB, 64 * MIB - 1] {
            assert!(
                ranges.iter().any(|(s, e)| *s <= at && at < *e),
                "{at} not covered: {ranges:?}"
            );
        }
        assert!(
            !ranges.iter().any(|(s, e)| *s <= 10 * MIB && 10 * MIB < *e),
            "{ranges:?}"
        );
    }
}
