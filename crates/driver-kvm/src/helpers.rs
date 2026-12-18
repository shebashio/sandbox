//! Finding the helper programs: `cloud-hypervisor` and `virtiofsd`.
//!
//! In order: an explicit override (`SBX_CH`, `SBX_VIRTIOFSD`); the copies a
//! package installs beside sbxd (`<prefix>/libexec/sbx/`); then the
//! distribution's own (`PATH`, and `/usr/libexec`, where Debian, Ubuntu
//! and Fedora put `virtiofsd`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// One helper program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Helper {
    CloudHypervisor,
    Virtiofsd,
}

impl Helper {
    pub fn program(self) -> &'static str {
        match self {
            Helper::CloudHypervisor => "cloud-hypervisor",
            Helper::Virtiofsd => "virtiofsd",
        }
    }
    pub fn env(self) -> &'static str {
        match self {
            Helper::CloudHypervisor => "SBX_CH",
            Helper::Virtiofsd => "SBX_VIRTIOFSD",
        }
    }
}

/// Where to look, given sbxd's own path and the environment.
pub fn candidates(
    helper: Helper,
    exe: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = env(helper.env()).filter(|v| !v.is_empty()) {
        // An override is the only answer: a typo must not fall back quietly.
        return vec![PathBuf::from(p)];
    }
    if let Some(prefix) = exe.and_then(Path::parent).and_then(Path::parent) {
        out.push(prefix.join("libexec/sbx").join(helper.program()));
    }
    if let Some(path) = env("PATH") {
        for dir in std::env::split_paths(&path) {
            out.push(dir.join(helper.program()));
        }
    }
    for dir in ["/usr/libexec", "/usr/lib/qemu", "/usr/local/libexec"] {
        out.push(Path::new(dir).join(helper.program()));
    }
    out
}

/// The first candidate that is an executable file.
pub fn find(helper: Helper, exe: Option<&Path>) -> Option<PathBuf> {
    candidates(helper, exe, |k| std::env::var_os(k))
        .into_iter()
        .find(|p| is_executable(p))
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn the_override_wins_alone() {
        let c = candidates(
            Helper::CloudHypervisor,
            Some(Path::new("/usr/bin/sbxd")),
            |k| (k == "SBX_CH").then(|| "/opt/ch".into()),
        );
        assert_eq!(c, [PathBuf::from("/opt/ch")]);
    }

    #[test]
    fn the_packaged_copy_comes_before_the_distributions() {
        let c = candidates(Helper::Virtiofsd, Some(Path::new("/usr/bin/sbxd")), |k| {
            (k == "PATH").then(|| "/usr/local/bin:/usr/bin".into())
        });
        assert_eq!(c[0], PathBuf::from("/usr/libexec/sbx/virtiofsd"));
        assert_eq!(c[1], PathBuf::from("/usr/local/bin/virtiofsd"));
        assert_eq!(c[2], PathBuf::from("/usr/bin/virtiofsd"));
        assert!(c.contains(&PathBuf::from("/usr/libexec/virtiofsd")));
    }
}
