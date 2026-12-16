//! The host side of `--clone`: the `sandbox-<name>` remote in the host
//! repository that fetches the agent's commits through `git-remote-sbx`.
//!
//! git is run with an argument vector, never a shell, and only ever in the
//! sandbox's own workspace.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use sbx_proto::workspace::{remote_name, remote_url};

fn git(repo: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("running git (is it installed?)")
}

/// The URL of remote `remote` in `repo`, if it exists.
fn remote_url_of(repo: &Path, remote: &str) -> Result<Option<String>> {
    let key = format!("remote.{remote}.url");
    let out = git(repo, &["config", "--get", &key])?;
    // Exit 1: the key is not set.
    match out.status.code() {
        Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())),
        Some(1) => Ok(None),
        _ => bail!(
            "git config in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

fn run(repo: &Path, args: &[&str]) -> Result<()> {
    let out = git(repo, args)?;
    if !out.status.success() {
        bail!(
            "git {} in {}: {}",
            args.join(" "),
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Points `sandbox-<name>` in `repo` at sandbox `name`. Returns whether the
/// remote was added (rather than already there).
pub fn ensure_remote(repo: &Path, name: &str) -> Result<bool> {
    let (remote, url) = (remote_name(name), remote_url(name));
    match remote_url_of(repo, &remote)? {
        Some(have) if have == url => Ok(false),
        Some(have) => bail!(
            "{} already has a remote {remote} pointing at {have}; rename or remove it",
            repo.display()
        ),
        None => {
            run(repo, &["remote", "add", &remote, &url])?;
            Ok(true)
        }
    }
}

/// Removes `sandbox-<name>` from `repo` if it is ours (points at the
/// sandbox). A remote of that name pointing elsewhere is left alone.
pub fn remove_remote(repo: &Path, name: &str) -> Result<bool> {
    let remote = remote_name(name);
    if remote_url_of(repo, &remote)?.as_deref() != Some(remote_url(name).as_str()) {
        return Ok(false);
    }
    run(repo, &["remote", "remove", &remote])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn repo() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        run(t.path(), &["init", "--quiet"]).unwrap();
        t
    }

    #[test]
    fn adds_once_and_removes_only_its_own() {
        let r = repo();
        assert!(ensure_remote(r.path(), "app-base").unwrap());
        assert!(!ensure_remote(r.path(), "app-base").unwrap());
        assert_eq!(
            remote_url_of(r.path(), "sandbox-app-base")
                .unwrap()
                .as_deref(),
            Some("sbx::app-base")
        );
        assert!(remove_remote(r.path(), "app-base").unwrap());
        assert!(!remove_remote(r.path(), "app-base").unwrap());
        assert_eq!(remote_url_of(r.path(), "sandbox-app-base").unwrap(), None);
    }

    #[test]
    fn leaves_a_foreign_remote_alone() {
        let r = repo();
        run(
            r.path(),
            &[
                "remote",
                "add",
                "sandbox-app-base",
                "https://example.invalid/x.git",
            ],
        )
        .unwrap();
        assert!(ensure_remote(r.path(), "app-base").is_err());
        assert!(!remove_remote(r.path(), "app-base").unwrap());
        assert!(
            remote_url_of(r.path(), "sandbox-app-base")
                .unwrap()
                .is_some()
        );
    }
}
