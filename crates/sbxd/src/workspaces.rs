//! Which host directories a sandbox may see, and where they appear in it.
//!
//! The primary workspace appears at its own absolute path; extra workspaces
//! at their own path or a chosen target, optionally read-only. Only named
//! directories are ever shared: never `/`, the home directory or anything
//! above it, credential directories, or the Docker socket's directory.

use std::path::{Path, PathBuf};

use sbx_driver::Share;
use sbx_proto::v1::{self, GuestMount, PrepareWorkspacesRequest};
use sbx_proto::workspace::check_target;

use crate::daemon::{Error, Result};
use crate::store::{Mount, Record};

/// Directories under the home directory that hold credentials or the user's
/// whole configuration. A workspace may not be one of them or inside one.
const HOME_SECRETS: &[&str] = &[
    ".aws", ".azure", ".config", ".docker", ".gnupg", ".kube", ".ssh", "Library",
];

/// Absolute directories that hold the Docker socket or other daemons'
/// sockets. A workspace may not be one of them, inside one, or above one.
const SOCKET_DIRS: &[&str] = &["/var/run", "/private/var/run", "/run"];

/// Tag of the primary workspace's share; extras are `ws1`, `ws2`, ….
const PRIMARY_TAG: &str = "ws0";

/// Most extra workspaces one sandbox may have.
pub const MAX_EXTRA: usize = 16;

/// Canonicalises a host directory and applies the sharing rules. `what` names
/// it in errors ("workspace", "extra workspace").
pub fn validate_dir(raw: &str, what: &str) -> Result<PathBuf> {
    validate_dir_with_home(raw, what, home().as_deref())
}

fn home() -> Option<PathBuf> {
    std::env::home_dir().and_then(|h| h.canonicalize().ok())
}

fn validate_dir_with_home(raw: &str, what: &str, home: Option<&Path>) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(Error::Invalid(format!("{what} path is required")));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(Error::Invalid(format!(
            "{what} {raw:?} must be an absolute path"
        )));
    }
    let canon = p
        .canonicalize()
        .map_err(|e| Error::Invalid(format!("{what} {raw:?}: {e}")))?;
    if !canon.is_dir() {
        return Err(Error::Invalid(format!(
            "{what} {} is not a directory; only directories can be shared",
            canon.display()
        )));
    }
    if canon.parent().is_none() {
        return Err(Error::Invalid(format!(
            "the filesystem root cannot be a {what}"
        )));
    }
    if let Some(home) = home {
        if canon == home {
            return Err(Error::Invalid(format!(
                "your home directory cannot be a {what}; pick a project folder"
            )));
        }
        if home.starts_with(&canon) {
            return Err(Error::Invalid(format!(
                "{} contains your home directory and cannot be a {what}",
                canon.display()
            )));
        }
        for s in HOME_SECRETS {
            if canon.starts_with(home.join(s)) {
                return Err(Error::Invalid(format!(
                    "{} is inside ~/{s}, which holds credentials; it cannot be a {what}",
                    canon.display()
                )));
            }
        }
    }
    for s in SOCKET_DIRS {
        let s = Path::new(s);
        if canon.starts_with(s) || s.starts_with(&canon) {
            return Err(Error::Invalid(format!(
                "{} would expose {} (daemon sockets); it cannot be a {what}",
                canon.display(),
                s.display()
            )));
        }
    }
    Ok(canon)
}

/// Guest path of a host directory shown at its own path.
fn same_path(host: &Path) -> Result<String> {
    host.to_str().map(str::to_owned).ok_or_else(|| {
        Error::Invalid(format!(
            "{} is not valid UTF-8; give it a target",
            host.display()
        ))
    })
}

/// Validates the primary workspace's guest path and the extra workspaces,
/// returning the extras as stored: canonical host paths, explicit targets,
/// none repeated or nested in another (the primary included).
pub fn resolve(primary: &Path, extras: &[v1::Mount]) -> Result<Vec<Mount>> {
    if extras.len() > MAX_EXTRA {
        return Err(Error::Invalid(format!(
            "at most {MAX_EXTRA} extra workspaces are allowed"
        )));
    }
    let primary_target = same_path(primary)?;
    check_target(&primary_target).map_err(Error::Invalid)?;
    let mut out: Vec<Mount> = Vec::with_capacity(extras.len());
    for m in extras {
        let host_path = validate_dir(&m.host_path, "extra workspace")?;
        let target = if m.target.is_empty() {
            same_path(&host_path)?
        } else {
            m.target.clone()
        };
        check_target(&target).map_err(Error::Invalid)?;
        out.push(Mount {
            host_path,
            target,
            read_only: m.read_only,
        });
    }
    let targets: Vec<&str> = std::iter::once(primary_target.as_str())
        .chain(out.iter().map(|m| m.target.as_str()))
        .collect();
    for (i, a) in targets.iter().enumerate() {
        for b in &targets[..i] {
            if a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/")) {
                return Err(Error::Invalid(format!(
                    "workspaces at {b} and {a} overlap; each needs its own path"
                )));
            }
        }
    }
    Ok(out)
}

/// The VM's shares: the primary workspace, then each extra.
/// `--clone` takes a repository's main checkout: `.git` must be a directory.
/// A worktree's or submodule's `.git` is a file pointing outside the folder,
/// which the guest could not reach.
pub fn check_clone_source(workspace: &Path) -> Result<()> {
    let git = workspace.join(".git");
    match std::fs::symlink_metadata(&git) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(Error::Invalid(format!(
            "{} is a git worktree or submodule; --clone needs the repository's main checkout",
            workspace.display()
        ))),
        Err(_) => Err(Error::Invalid(format!(
            "{} is not a git repository; --clone needs one (or leave out --clone to mount it)",
            workspace.display()
        ))),
    }
}

/// The VM's virtio-fs shares. A `--clone` sandbox gets its repository
/// read-only: the agent works on its own clone.
pub fn shares(rec: &Record) -> Vec<Share> {
    std::iter::once(Share {
        tag: PRIMARY_TAG.into(),
        host_path: rec.workspace.clone(),
        read_only: rec.git_clone,
    })
    .chain(rec.mounts.iter().enumerate().map(|(i, m)| Share {
        tag: format!("ws{}", i + 1),
        host_path: m.host_path.clone(),
        read_only: m.read_only,
    }))
    .collect()
}

/// Where the guest mounts each share. Mirrors [`shares`].
/// What the guest needs to set up the agent user and the workspaces.
pub fn guest_request(rec: &Record, uid: u32, gid: u32) -> PrepareWorkspacesRequest {
    PrepareWorkspacesRequest {
        uid,
        gid,
        mounts: guest_mounts(rec),
        git_clone: rec.git_clone,
        ca_pem: String::new(),
    }
}

fn guest_mounts(rec: &Record) -> Vec<GuestMount> {
    std::iter::once(GuestMount {
        tag: PRIMARY_TAG.into(),
        target: rec.workspace.to_string_lossy().into_owned(),
        read_only: rec.git_clone,
    })
    .chain(rec.mounts.iter().enumerate().map(|(i, m)| GuestMount {
        tag: format!("ws{}", i + 1),
        target: m.target.clone(),
        read_only: m.read_only,
    }))
    .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn extra(p: &Path, target: &str, ro: bool) -> v1::Mount {
        v1::Mount {
            host_path: p.to_string_lossy().into_owned(),
            target: target.into(),
            read_only: ro,
        }
    }

    #[test]
    fn directory_rules() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap().join("home");
        let proj = home.join("src/app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(home.join(".ssh/keys")).unwrap();
        std::fs::create_dir_all(home.join("Library/Keychains")).unwrap();
        std::fs::write(home.join("file"), b"").unwrap();
        let check =
            |p: &Path| validate_dir_with_home(p.to_str().unwrap(), "workspace", Some(&home));

        assert_eq!(check(&proj).unwrap(), proj);
        assert!(validate_dir_with_home("", "workspace", Some(&home)).is_err());
        assert!(validate_dir_with_home("rel/path", "workspace", Some(&home)).is_err());
        assert!(validate_dir_with_home("/", "workspace", Some(&home)).is_err());
        assert!(check(&home).is_err(), "home itself");
        assert!(check(home.parent().unwrap()).is_err(), "above home");
        assert!(check(&home.join(".ssh")).is_err());
        assert!(check(&home.join(".ssh/keys")).is_err());
        assert!(check(&home.join("Library/Keychains")).is_err());
        let e = check(&home.join("file")).unwrap_err().to_string();
        assert!(e.contains("only directories"), "{e}");
        assert!(check(&home.join("missing")).is_err());
    }

    #[test]
    fn resolve_targets() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (app, lib, docs) = (root.join("app"), root.join("lib"), root.join("docs"));
        for d in [&app, &lib, &docs] {
            std::fs::create_dir_all(d).unwrap();
        }
        let got = resolve(
            &app,
            &[
                extra(&lib, "", true),
                extra(&docs, "/workspace/docs", false),
            ],
        )
        .unwrap();
        assert_eq!(got[0].target, lib.to_str().unwrap());
        assert!(got[0].read_only);
        assert_eq!(got[1].target, "/workspace/docs");

        // Overlaps with the primary or each other, and bad targets, refused.
        assert!(resolve(&app, &[extra(&lib, app.to_str().unwrap(), false)]).is_err());
        assert!(
            resolve(
                &app,
                &[extra(&lib, &format!("{}/sub", app.display()), false)]
            )
            .is_err()
        );
        assert!(resolve(&app, &[extra(&lib, "/x", false), extra(&docs, "/x", false)]).is_err());
        assert!(resolve(&app, &[extra(&lib, "/etc/lib", false)]).is_err());
        assert!(resolve(&app, &[extra(&lib, "relative", false)]).is_err());
        let many: Vec<_> = (0..=MAX_EXTRA)
            .map(|i| extra(&lib, &format!("/w/{i}"), true))
            .collect();
        assert!(resolve(&app, &many).is_err());
    }

    #[test]
    fn shares_and_guest_mounts_line_up() {
        let rec = Record {
            id: "abc".into(),
            name: "n".into(),
            workspace: "/Users/a/app".into(),
            template: "base".into(),
            image: String::new(),
            cpus: 1,
            memory_mib: 512,
            created_at_unix: 0,
            mounts: vec![Mount {
                host_path: "/Users/a/lib".into(),
                target: "/workspace/lib".into(),
                read_only: true,
            }],
            git_clone: false,
            ports: Vec::new(),
            idle_stop: Default::default(),
        };
        let s = shares(&rec);
        let req = guest_request(&rec, 501, 20);
        let g = &req.mounts;
        assert_eq!((req.uid, req.gid, req.git_clone), (501, 20, false));
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].tag.as_str(), g[0].target.as_str()),
            ("ws0", "/Users/a/app")
        );
        assert!(!s[0].read_only && !g[0].read_only);
        assert_eq!((s[1].tag.as_str(), g[1].tag.as_str()), ("ws1", "ws1"));
        assert!(s[1].read_only && g[1].read_only);
        assert_eq!(g[1].target, "/workspace/lib");

        // --clone: the repository is shared read-only and marked for cloning.
        let rec = Record {
            git_clone: true,
            ports: Vec::new(),
            ..rec
        };
        let req = guest_request(&rec, 501, 20);
        assert!(shares(&rec)[0].read_only && req.mounts[0].read_only && req.git_clone);
    }

    #[test]
    fn clone_source_must_be_a_main_checkout() {
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(check_clone_source(&repo).is_ok());
        let worktree = t.path().join("wt");
        std::fs::create_dir(&worktree).unwrap();
        std::fs::write(worktree.join(".git"), "gitdir: ../repo/.git/worktrees/wt\n").unwrap();
        let err = check_clone_source(&worktree).unwrap_err().to_string();
        assert!(err.contains("worktree"), "{err}");
        let plain = t.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        let err = check_clone_source(&plain).unwrap_err().to_string();
        assert!(err.contains("not a git repository"), "{err}");
    }
}
