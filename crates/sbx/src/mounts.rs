//! Workspace arguments of `sbx run`: `PATH[:TARGET][:ro]`.
//!
//! The first path is the primary workspace, mounted read-write at its own
//! absolute path. Every other path is an extra mount: at its own path unless
//! a TARGET is given, read-only with `:ro`. Host paths are canonicalized
//! here so the daemon sees the folder the person meant, not a symlink.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use sbx_proto::v1::Mount;

/// One parsed `PATH[:TARGET][:ro]` argument, before canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub path: String,
    pub target: Option<String>,
    pub read_only: bool,
}

/// Parses `PATH[:TARGET][:ro]`. Paths containing `:` are not supported:
/// the guest refuses such targets anyway.
pub fn parse(arg: &str) -> Result<Spec> {
    let mut parts: Vec<&str> = arg.split(':').collect();
    let read_only = parts.len() > 1 && parts.last() == Some(&"ro");
    if read_only {
        parts.pop();
    }
    let (path, target) = match parts.as_slice() {
        [path] => (*path, None),
        [path, target] => (*path, Some((*target).to_owned())),
        _ => bail!("`{arg}`: expected PATH[:TARGET][:ro]"),
    };
    if path.is_empty() {
        bail!("`{arg}`: the host path is empty");
    }
    if target.as_deref() == Some("") {
        bail!("`{arg}`: the target is empty");
    }
    Ok(Spec {
        path: path.to_owned(),
        target,
        read_only,
    })
}

/// The canonical primary workspace and the extra mounts for `args`
/// (default: the current directory).
pub fn resolve(args: &[String]) -> Result<(PathBuf, Vec<Mount>)> {
    let Some((first, rest)) = args.split_first() else {
        return Ok((canonical(".")?, Vec::new()));
    };
    let primary = parse(first)?;
    if primary.target.is_some() || primary.read_only {
        bail!(
            "`{first}`: the primary workspace is mounted read-write at its own path; \
             TARGET and :ro apply to extra paths only"
        );
    }
    let workspace = canonical(&primary.path)?;
    let mounts = rest
        .iter()
        .map(|arg| {
            let spec = parse(arg)?;
            Ok(Mount {
                host_path: canonical(&spec.path)?.to_string_lossy().into_owned(),
                target: spec.target.unwrap_or_default(),
                read_only: spec.read_only,
            })
        })
        .collect::<Result<_>>()?;
    Ok((workspace, mounts))
}

fn canonical(path: impl AsRef<Path>) -> Result<PathBuf> {
    let path = path.as_ref();
    let canonical = path
        .canonicalize()
        .with_context(|| format!("workspace {}", path.display()))?;
    if !canonical.is_dir() {
        return Err(anyhow!(
            "{}: only directories can be shared",
            path.display()
        ));
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn spec(path: &str, target: Option<&str>, read_only: bool) -> Spec {
        Spec {
            path: path.to_owned(),
            target: target.map(str::to_owned),
            read_only,
        }
    }

    #[test]
    fn parses_every_form() {
        assert_eq!(parse("../lib").unwrap(), spec("../lib", None, false));
        assert_eq!(parse("../lib:ro").unwrap(), spec("../lib", None, true));
        assert_eq!(
            parse("../lib:/opt/lib").unwrap(),
            spec("../lib", Some("/opt/lib"), false)
        );
        assert_eq!(
            parse("../lib:/opt/lib:ro").unwrap(),
            spec("../lib", Some("/opt/lib"), true)
        );
        // A lone "ro" is a path, not a flag.
        assert_eq!(parse("ro").unwrap(), spec("ro", None, false));
    }

    #[test]
    fn refuses_malformed() {
        for bad in ["", ":ro", ":/x", "a:", "a::ro", "a:/b:/c", "a:/b:rw"] {
            assert!(parse(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn resolves_primary_and_extras() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let a_path = a.path().to_string_lossy().into_owned();
        let b_path = b.path().to_string_lossy().into_owned();
        let (ws, mounts) = resolve(&[a_path.clone(), format!("{b_path}:/opt/b:ro")]).unwrap();
        assert_eq!(ws, a.path().canonicalize().unwrap());
        assert_eq!(mounts.len(), 1);
        assert_eq!(
            mounts[0].host_path,
            b.path().canonicalize().unwrap().to_string_lossy()
        );
        assert_eq!(mounts[0].target, "/opt/b");
        assert!(mounts[0].read_only);
    }

    #[test]
    fn primary_takes_no_target_or_ro() {
        let a = tempfile::tempdir().unwrap();
        let a_path = a.path().to_string_lossy().into_owned();
        assert!(resolve(&[format!("{a_path}:ro")]).is_err());
        assert!(resolve(&[format!("{a_path}:/x")]).is_err());
    }

    #[test]
    fn refuses_files_and_missing_paths() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, "").unwrap();
        assert!(resolve(&[file.to_string_lossy().into_owned()]).is_err());
        assert!(resolve(&[d.path().join("nope").to_string_lossy().into_owned()]).is_err());
    }
}
