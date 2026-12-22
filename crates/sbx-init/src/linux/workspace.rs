//! The agent user and the sandbox's workspaces.
//!
//! sbxd sends `PrepareWorkspaces` after every boot. The agent user gets the
//! host user's uid and gid: Virtualization.framework's virtio-fs has no id
//! mapping, so that is what lets the agent write the user's files and makes
//! what it writes the user's. Each workspace is a virtio-fs tag mounted at
//! its target.
//!
//! With `--clone`, the first share is the host repository: it is mounted
//! read-only at [`CLONE_SOURCE`], cloned once (as the agent) onto the state
//! disk, and the clone is bind-mounted at the workspace's path, so the agent
//! works on its own copy and the host repository cannot change under it.
//!
//! Everything here is idempotent within a boot and across boots.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use nix::mount::{MsFlags, mount};
use sbx_proto::v1::{GuestMount, PrepareWorkspacesRequest};
use sbx_proto::workspace::{AGENT_HOME, AGENT_USER, CLONE_SOURCE, check_target};

use super::process::DEFAULT_PATH;
use super::reaper::Registration;
use super::state::STATE_MOUNT;
use tracing::info;

use crate::accounts;

const PASSWD: &str = "/etc/passwd";
const GROUP: &str = "/etc/group";
const SHADOW: &str = "/etc/shadow";
const SUDOERS_DIR: &str = "/etc/sudoers.d";
const SUDOERS_FILE: &str = "/etc/sudoers.d/sbx-agent";
/// The agent's clone of a `--clone` workspace, on the state disk.
const CLONE_DIR: &str = "/.sbx/state/workspace";
const CLONE_TMP: &str = "/.sbx/state/.workspace.tmp";

/// Sets up the agent user, its home and sudo rule, then the workspaces.
pub fn prepare(req: &PrepareWorkspacesRequest) -> Result<(), String> {
    let (uid, gid) = (req.uid, req.gid);
    if uid == 0 || gid == 0 {
        return Err("the agent user cannot have uid or gid 0".into());
    }
    check_mounts(&req.mounts)?;
    if !req.ca_pem.is_empty() {
        install_ca(&req.ca_pem)?;
    }
    let mounts = if req.git_clone {
        match req.mounts.split_first() {
            Some((source, rest)) if source.read_only => {
                setup_user(uid, gid)?;
                clone_workspace(source, uid, gid)?;
                rest
            }
            Some(_) => return Err("a repository to clone must be shared read-only".into()),
            None => return Err("git_clone set but no repository shared".into()),
        }
    } else {
        setup_user(uid, gid)?;
        &req.mounts[..]
    };
    for m in mounts {
        mount_one(m)?;
    }
    info!(
        uid,
        gid,
        mounts = req.mounts.len(),
        git_clone = req.git_clone,
        "workspaces ready"
    );
    Ok(())
}

/// Where the sandbox CA goes, and the system bundle it is added to.
const CA_FILE: &str = "/etc/sbx/ca.pem";
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Trusts the sandbox's CA: written on its own (for `NODE_EXTRA_CA_CERTS`)
/// and added to the system bundle (for curl, git, Python, Go...).
fn install_ca(pem: &str) -> Result<(), String> {
    if !crate::trust::is_certificate(pem) {
        return Err("the sandbox CA is not a PEM certificate".into());
    }
    write_public(CA_FILE, pem.as_bytes())?;
    let bundle = match fs::read_to_string(CA_BUNDLE) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("reading {CA_BUNDLE}: {e}")),
    };
    let updated = crate::trust::with_ca(&bundle, pem);
    if updated != bundle {
        write_public(CA_BUNDLE, updated.as_bytes())?;
        info!(bundle = CA_BUNDLE, "sandbox CA trusted");
    }
    Ok(())
}

/// Writes a world-readable file atomically, making its directory.
fn write_public(path: &str, data: &[u8]) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(dir) = p.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let tmp = p.with_extension("sbx-tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, p).map_err(|e| format!("replacing {path}: {e}"))
}

/// Mounts the host repository read-only, clones it onto the state disk the
/// first time, and bind-mounts the clone at the workspace's path.
fn clone_workspace(source: &GuestMount, uid: u32, gid: u32) -> Result<(), String> {
    mount_one(&GuestMount {
        tag: source.tag.clone(),
        target: CLONE_SOURCE.into(),
        read_only: true,
    })?;
    if mounts_at(STATE_MOUNT)?.is_empty() {
        return Err("--clone needs the state disk, and none is mounted".into());
    }
    if !Path::new(CLONE_DIR).join(".git").is_dir() {
        // Clone into a scratch directory and rename, so an interrupted clone
        // is redone on the next boot instead of looking finished.
        match fs::remove_dir_all(CLONE_TMP) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("clearing {CLONE_TMP}: {e}")),
        }
        fs::DirBuilder::new()
            .mode(0o755)
            .create(CLONE_TMP)
            .map_err(|e| format!("creating {CLONE_TMP}: {e}"))?;
        std::os::unix::fs::chown(CLONE_TMP, Some(uid), Some(gid))
            .map_err(|e| format!("chown {CLONE_TMP}: {e}"))?;
        git_clone_as_agent(uid, gid)?;
        fs::rename(CLONE_TMP, CLONE_DIR)
            .map_err(|e| format!("moving the clone into place: {e}"))?;
        info!(source = CLONE_SOURCE, "workspace cloned");
    }
    if mounts_at(&source.target)?.is_empty() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&source.target)
            .map_err(|e| format!("creating {}: {e}", source.target))?;
        let bind = |flags| {
            mount(
                Some(CLONE_DIR),
                source.target.as_str(),
                None::<&str>,
                flags,
                None::<&str>,
            )
        };
        bind(MsFlags::MS_BIND)
            .and_then(|()| {
                bind(
                    MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                )
            })
            .map_err(|e| format!("cannot bind the clone on {}: {e}", source.target))?;
        info!(target = %source.target, "clone mounted");
    }
    Ok(())
}

/// `git clone` of [`CLONE_SOURCE`] into [`CLONE_TMP`], as the agent, with a
/// clean environment. Checks out whatever the host repository has checked
/// out; its `origin` stays the read-only source, so `git fetch origin` in
/// the sandbox picks up new host commits.
fn git_clone_as_agent(uid: u32, gid: u32) -> Result<(), String> {
    let mut git = Command::new("git");
    git.args(["clone", "--quiet", "--", CLONE_SOURCE, CLONE_TMP])
        .env_clear()
        .env("PATH", DEFAULT_PATH)
        .env("HOME", AGENT_HOME)
        .env("USER", AGENT_USER)
        .env("LANG", "C.UTF-8")
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(AGENT_HOME)
        .uid(uid)
        .gid(gid);
    run_clone(&mut git)
}

/// Runs on the workspace blocking thread. PID 1 is the only waiter, even
/// when Git exits before we finish reading its diagnostics.
fn run_clone(git: &mut Command) -> Result<(), String> {
    let registration = Registration::lock();
    let mut child = git
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "--clone needs git in the template".to_owned(),
            _ => format!("running git clone: {e}"),
        })?;
    let pid = i32::try_from(child.id()).map_err(|e| format!("git clone pid: {e}"))?;
    let exit = registration.register(pid);
    // Drain before waiting so a full pipe cannot stall Git. Keep enough
    // bytes for the last 500 UTF-8 characters even for a noisy repository.
    let mut pipe = child.stderr.take().ok_or("missing git clone stderr")?;
    let mut diagnostics = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("reading git clone stderr: {e}")),
        };
        diagnostics.extend_from_slice(&chunk[..n]);
        diagnostics.drain(..diagnostics.len().saturating_sub(2000));
    }
    let status = exit
        .blocking_recv()
        .map_err(|e| format!("waiting for git clone: {e}"))?;
    if status.code != 0 || status.signal != 0 {
        let stderr = String::from_utf8_lossy(&diagnostics);
        let stderr = stderr.trim();
        // The last 500 characters: git puts the reason at the end.
        let start = stderr.char_indices().rev().nth(499).map_or(0, |(i, _)| i);
        let tail = &stderr[start..];
        let reason = if status.signal != 0 {
            format!("signal: {}", status.signal)
        } else {
            format!("exit status: {}", status.code)
        };
        return Err(format!(
            "git clone of the workspace failed ({reason}): {tail}"
        ));
    }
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
pub(crate) fn replace(path: &str, contents: &str, mode: u32) -> Result<(), String> {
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
    let virtiofs = |(fstype, source): &(String, String)| fstype == "virtiofs" && *source == m.tag;
    if mounts_at(&m.target)?.iter().any(virtiofs) {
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

/// The (filesystem type, source) of every mount at `target`, so a repeated
/// call can tell what is already in place.
fn mounts_at(target: &str) -> Result<Vec<(String, String)>, String> {
    let info = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("reading mountinfo: {e}"))?;
    Ok(parse_mounts_at(&info, target))
}

fn parse_mounts_at(mountinfo: &str, target: &str) -> Vec<(String, String)> {
    let want = escape(target);
    mountinfo
        .lines()
        .filter_map(|line| {
            let (pre, post) = line.split_once(" - ")?;
            if pre.split(' ').nth(4) != Some(want.as_str()) {
                return None;
            }
            let mut post = post.split(' ');
            Some((post.next()?.to_owned(), post.next()?.to_owned()))
        })
        .collect()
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

    #[tokio::test]
    async fn clone_status_comes_from_pid_one_even_when_git_exits_before_pipe_eof() {
        crate::linux::reaper::start().unwrap();
        tokio::task::spawn_blocking(|| {
            let run = |script: &str| run_clone(Command::new("/bin/sh").args(["-c", script]));
            // Keep stderr open after the shell exits, giving the reaper
            // time to collect its status before the reader sees EOF.
            run("sleep 0.1 & exit 0").unwrap();
            let error = run("head -c 262144 /dev/zero >&2; echo reason >&2; exit 42").unwrap_err();
            assert!(error.contains("exit status: 42"));
            assert!(error.ends_with("reason"));
            assert!(error.len() < 600);
            assert!(run("kill -TERM $$").unwrap_err().contains("signal: 15"));
        })
        .await
        .unwrap();
    }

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
    fn finds_mounts_at_a_path() {
        let info = "36 1 0:30 / /Users/a/app rw,nosuid - virtiofs ws0 rw\n\
                    37 1 254:16 /workspace /Users/a/b\\040c rw - ext4 /dev/vdb rw\n";
        assert_eq!(
            parse_mounts_at(info, "/Users/a/app"),
            vec![("virtiofs".to_owned(), "ws0".to_owned())]
        );
        assert_eq!(
            parse_mounts_at(info, "/Users/a/b c"),
            vec![("ext4".to_owned(), "/dev/vdb".to_owned())]
        );
        assert!(parse_mounts_at(info, "/Users/a").is_empty());
    }

    #[test]
    fn mountinfo_escaping() {
        assert_eq!(escape("/a b\\c"), "/a\\040b\\134c");
    }
}
