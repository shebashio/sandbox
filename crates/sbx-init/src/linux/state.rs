//! The sandbox's state disk: one ext4 volume, kept across stop/start and
//! separate from the root disk, holding the directories that should persist.
//!
//! sbxd passes the device as `sbx.state=/dev/vdX`. It is mounted at
//! [`STATE_MOUNT`]; each persisted path gets a directory there, seeded from
//! the image's copy the first time, and is bind-mounted over the path.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use nix::mount::{MsFlags, mount};
use tracing::info;

use super::system::cmdline_value;
use crate::tree;

pub(crate) const STATE_MOUNT: &str = "/.sbx/state";

/// Paths kept on the state disk: (directory on the disk, path in the guest,
/// seed from the image on first use).
const PERSISTED: &[(&str, &str, bool)] = &[
    ("root", "/root", true),
    ("home", "/home", true),
    ("docker", "/var/lib/docker", false),
];

/// Mounts the state disk if the kernel command line names one. An error means
/// the sandbox would run without its state, so the caller stops the boot.
pub fn setup(cmdline: &str) -> Result<(), String> {
    let Some(device) = cmdline_value(cmdline, "sbx.state") else {
        return Ok(());
    };
    if !device.starts_with("/dev/vd") || device.contains("..") {
        return Err(format!("refusing state device {device:?}"));
    }
    mkdir(STATE_MOUNT, 0o700)?;
    mount(
        Some(device),
        STATE_MOUNT,
        Some("ext4"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        None::<&str>,
    )
    .map_err(|e| format!("cannot mount state disk {device}: {e}"))?;

    for (name, target, seed) in PERSISTED {
        let dir = Path::new(STATE_MOUNT).join(name);
        if !dir.exists() {
            // Seed into a temporary directory and rename, so a crash halfway
            // leaves no half-seeded directory that looks finished.
            let tmp = Path::new(STATE_MOUNT).join(format!(".{name}.tmp"));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir(&tmp).map_err(|e| format!("creating {}: {e}", tmp.display()))?;
            let mut copied = 0;
            if *seed && Path::new(target).is_dir() {
                copied = tree::copy_contents(Path::new(target), &tmp)
                    .map_err(|e| format!("seeding {name} from {target}: {e}"))?;
                copy_mode_and_owner(Path::new(target), &tmp)?;
            }
            fs::rename(&tmp, &dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
            info!(dir = %name, entries = copied, "state directory created");
        }
        mkdir(target, 0o700)?;
        mount(
            Some(&dir),
            *target,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| format!("cannot bind {} on {target}: {e}", dir.display()))?;
    }
    info!(device, "state disk mounted");
    Ok(())
}

fn mkdir(path: &str, mode: u32) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(|e| format!("creating {path}: {e}"))
}

fn copy_mode_and_owner(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::metadata(from).map_err(|e| format!("{}: {e}", from.display()))?;
    fs::set_permissions(to, fs::Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| format!("{}: {e}", to.display()))?;
    std::os::unix::fs::chown(to, Some(meta.uid()), Some(meta.gid()))
        .map_err(|e| format!("{}: {e}", to.display()))
}
