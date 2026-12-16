//! The agent user and the sandbox's workspaces.
//!
//! sbxd sends `PrepareWorkspaces` after every boot. The agent user gets the
//! host user's uid and gid: Virtualization.framework's virtio-fs has no id
//! mapping, so that is what lets the agent write the user's files and makes
//! what it writes the user's. Each workspace is a virtio-fs tag mounted at
//! its target. Everything here is idempotent within one boot.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use nix::mount::{MsFlags, mount};
use sbx_proto::v1::GuestMount;
use sbx_proto::workspace::{AGENT_HOME, AGENT_USER, check_target};
use tracing::info;

use crate::accounts;

const PASSWD: &str = "/etc/passwd";
const GROUP: &str = "/etc/group";
const SHADOW: &str = "/etc/shadow";
const SUDOERS_DIR: &str = "/etc/sudoers.d";
const SUDOERS_FILE: &str = "/etc/sudoers.d/sbx-agent";

/// Sets up the agent user, its home and sudo rule, then mounts `mounts`.
pub fn prepare(uid: u32, gid: u32, mounts: &[GuestMount]) -> Result<(), String> {
    if uid == 0 || gid == 0 {
        return Err("the agent user cannot have uid or gid 0".into());
    }
    check_mounts(mounts)?;
    setup_user(uid, gid)?;
    for m in mounts {
        mount_one(m)?;
    }
    info!(uid, gid, mounts = mounts.len(), "workspaces ready");
    Ok(())
}

/// Every target valid, tags well-formed, no target repeated or nested in
/// another (a share mounted inside another would create directories on the
/// host through the outer one).
fn check_mounts(mounts: &[GuestMount]) -> Result<(), String> {
    for (i, m) in mounts.iter().enumerate() {
        check_target(&m.target)?;
        let ok_tag = !m.tag.is_empty()
            && m.tag.len() <= 36
            && m.tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_tag {
            return Err(format!("bad share tag {:?}", m.tag));
        }
        for other in &mounts[..i] {
            let nested = |a: &str, b: &str| a == b || a.starts_with(&format!("{b}/"));
            if nested(&m.target, &other.target) || nested(&other.target, &m.target) {
                return Err(format!(
                    "workspaces {} and {} overlap",
                    other.target, m.target
                ));
            }
        }
    }
    Ok(())
}

fn setup_user(uid: u32, gid: u32) -> Result<(), String> {
    let shell = if Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let passwd = read(PASSWD)?;
    replace(
        PASSWD,
        &accounts::set_user(&passwd, AGENT_USER, uid, gid, AGENT_HOME, shell)?,
        0o644,
    )?;
    replace(
        GROUP,
        &accounts::ensure_group(&read(GROUP)?, AGENT_USER, gid),
        0o644,
    )?;
    if Path::new(SHADOW).exists() {
        replace(
            SHADOW,
            &accounts::set_shadow(&read(SHADOW)?, AGENT_USER),
            0o640,
        )?;
    }

    // /home is on the state disk, so the home survives stop/start.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(AGENT_HOME)
        .map_err(|e| format!("creating {AGENT_HOME}: {e}"))?;
    std::os::unix::fs::chown(AGENT_HOME, Some(uid), Some(gid))
        .map_err(|e| format!("chown {AGENT_HOME}: {e}"))?;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(SUDOERS_DIR)
        .map_err(|e| format!("creating {SUDOERS_DIR}: {e}"))?;
    replace(
        SUDOERS_FILE,
        &format!("{AGENT_USER} ALL=(ALL:ALL) NOPASSWD: ALL\n"),
        0o440,
    )
}

fn read(path: &str) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("reading {path}: {e}")),
    }
}

/// Writes `contents` to `path` through a temporary file and a rename, so a
/// crash never leaves a truncated account database. Owner root.
fn replace(path: &str, contents: &str, mode: u32) -> Result<(), String> {
    if fs::read_to_string(path).is_ok_and(|old| old == contents) {
        return Ok(());
    }
    let tmp = format!("{path}.sbx-tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("creating {tmp}: {e}"))?;
    f.write_all(contents.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("writing {tmp}: {e}"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {tmp}: {e}"))?;
    std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| format!("chown {tmp}: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("replacing {path}: {e}"))
}

fn mount_one(m: &GuestMount) -> Result<(), String> {
    if is_mounted(&m.target, &m.tag)? {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&m.target)
        .map_err(|e| format!("creating {}: {e}", m.target))?;
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    if m.read_only {
        flags |= MsFlags::MS_RDONLY;
    }
    mount(
        Some(m.tag.as_str()),
        m.target.as_str(),
        Some("virtiofs"),
        flags,
        None::<&str>,
    )
    .map_err(|e| format!("cannot mount workspace {} on {}: {e}", m.tag, m.target))?;
    info!(tag = %m.tag, target = %m.target, read_only = m.read_only, "workspace mounted");
    Ok(())
}

/// Whether `target` already has a virtiofs mount of `tag` (a repeated call
/// on the same boot).
fn is_mounted(target: &str, tag: &str) -> Result<bool, String> {
    let info = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("reading mountinfo: {e}"))?;
    let want = escape(target);
    Ok(info.lines().any(|line| {
        let (pre, post) = line.split_once(" - ").unwrap_or((line, ""));
        let point = pre.split(' ').nth(4);
        let mut post = post.split(' ');
        point == Some(want.as_str()) && post.next() == Some("virtiofs") && post.next() == Some(tag)
    }))
}

/// mountinfo's octal escaping of space, tab, newline and backslash.
fn escape(path: &str) -> String {
    path.replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn m(tag: &str, target: &str) -> GuestMount {
        GuestMount {
            tag: tag.into(),
            target: target.into(),
            read_only: false,
        }
    }

    #[test]
    fn mounts_must_not_overlap() {
        assert!(check_mounts(&[m("ws0", "/a/app"), m("ws1", "/a/lib")]).is_ok());
        assert!(check_mounts(&[m("ws0", "/a"), m("ws1", "/a/lib")]).is_err());
        assert!(check_mounts(&[m("ws0", "/a/lib"), m("ws1", "/a")]).is_err());
        assert!(check_mounts(&[m("ws0", "/a"), m("ws1", "/a")]).is_err());
        assert!(check_mounts(&[m("Bad Tag", "/a")]).is_err());
        assert!(check_mounts(&[m("ws0", "/etc/x")]).is_err());
    }

    #[test]
    fn mountinfo_escaping() {
        assert_eq!(escape("/a b\\c"), "/a\\040b\\134c");
    }
}
