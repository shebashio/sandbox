//! Where sbxd keeps its state. Everything lives under one home directory
//! (mode 0700), so the API socket inside it is reachable only by this user.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// File names of the guest assets inside the guest directory.
pub const KERNEL_FILE: &str = if cfg!(target_arch = "x86_64") {
    // Cloud Hypervisor boots x86_64 from the ELF image (PVH entry).
    "vmlinux"
} else {
    "Image"
};
/// Root disk of the builder VM that turns template images into disks.
pub const BUILDER_DISK_FILE: &str = "builder.img";
/// The guest init binary injected into every template disk.
pub const INIT_FILE: &str = "sbx-init";

#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub socket: PathBuf,
    pub state_file: PathBuf,
    pub sandboxes: PathBuf,
    pub guest: PathBuf,
    /// OCI blob store.
    pub images: PathBuf,
    /// Finished template disks, by key.
    pub templates: PathBuf,
    /// Scratch space for template builds.
    pub builds: PathBuf,
    /// Trust rules for template signers (optional; JSON).
    pub trust_file: PathBuf,
    /// Egress policy (JSON, written by sbxd only).
    pub policy_file: PathBuf,
    /// Secrets, when they are kept in a file rather than the keychain
    /// (mode 0600).
    pub secrets_file: PathBuf,
    /// Custom secrets' records: hosts, variable, headers, placeholder;
    /// never their values (mode 0600).
    pub custom_secrets_file: PathBuf,
    /// Hash-chained audit log (`sbx-audit`).
    pub audit: PathBuf,
}

/// Default home: `$SBX_HOME`, else the platform data dir + `sbx`
/// (`~/Library/Application Support/sbx` on macOS, `~/.local/share/sbx` on Linux).
pub fn default_home() -> Result<PathBuf> {
    sbx_proto::local::default_home().context("cannot find the user data directory; set SBX_HOME")
}

/// The guest directory when `--guest-dir` is not given: `<home>/guest` if it
/// exists (`make guest-install`), else the one installed beside sbxd
/// (`<prefix>/share/sbx/guest` for `<prefix>/bin/sbxd`, as the `.pkg` and
/// Homebrew install it), else `<home>/guest`.
fn default_guest(home: &Path, exe: Option<&Path>) -> PathBuf {
    let own = home.join("guest");
    if own.is_dir() {
        return own;
    }
    exe.and_then(|e| std::fs::canonicalize(e).ok())
        .and_then(|e| Some(e.parent()?.parent()?.join("share/sbx/guest")))
        .filter(|d| d.is_dir())
        .unwrap_or(own)
}

impl Paths {
    pub fn new(home: PathBuf, guest: Option<PathBuf>) -> Self {
        Self {
            socket: sbx_proto::local::socket_path(&home),
            state_file: home.join("sandboxes.json"),
            sandboxes: home.join("sandboxes"),
            images: home.join("images"),
            templates: home.join("templates"),
            builds: home.join("templates").join("builds"),
            trust_file: home.join("trust.json"),
            policy_file: home.join("policy.json"),
            secrets_file: home.join("secrets.json"),
            custom_secrets_file: home.join("custom-secrets.json"),
            audit: home.join("audit"),
            guest: guest
                .unwrap_or_else(|| default_guest(&home, std::env::current_exe().ok().as_deref())),
            home,
        }
    }

    /// A short, private directory for the VMs' sockets (unix socket paths
    /// are limited to 107 bytes): `$XDG_RUNTIME_DIR/sbx-<hash of home>`, a
    /// per-user tmpfs on systemd hosts, else `<home>/run`.
    pub fn run_dir(&self) -> PathBuf {
        run_dir_for(&self.home, std::env::var_os("XDG_RUNTIME_DIR"))
    }

    /// Creates the directories with owner-only permissions, and refuses a
    /// home another user can read or write.
    pub fn ensure(&self) -> Result<()> {
        for dir in [
            &self.home,
            &self.sandboxes,
            &self.images,
            &self.templates,
            &self.builds,
        ] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        let mode = fs::metadata(&self.home)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is mode {mode:o}; it must be private to you (chmod 700)",
                self.home.display()
            );
        }
        // Unix socket paths are limited to 104 bytes on macOS, 108 on Linux.
        if self.socket.as_os_str().len() > 100 {
            bail!(
                "socket path {} is too long for a unix socket; use a shorter SBX_HOME",
                self.socket.display()
            );
        }
        Ok(())
    }

    /// Where a VMM that cannot write the daemon's own paths (Cloud
    /// Hypervisor, under Landlock) stages a saved VM. Beside the sandboxes,
    /// so the snapshot moves into a sandbox's directory by a rename.
    pub fn vmm_saves(&self) -> PathBuf {
        self.home.join("vmm-saves")
    }

    pub fn sandbox_dir(&self, id: &str) -> PathBuf {
        self.sandboxes.join(id)
    }

    pub fn kernel(&self) -> PathBuf {
        self.guest.join(KERNEL_FILE)
    }

    pub fn builder_disk(&self) -> PathBuf {
        self.guest.join(BUILDER_DISK_FILE)
    }

    pub fn guest_init(&self) -> PathBuf {
        self.guest.join(INIT_FILE)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ensure_creates_private_dirs() {
        let t = tempfile::tempdir().unwrap();
        let p = Paths::new(t.path().join("h"), None);
        p.ensure().unwrap();
        let mode = fs::metadata(&p.home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(p.sandboxes.is_dir());
    }

    #[test]
    fn guest_dir_prefers_home_then_the_installed_one() {
        let t = tempfile::tempdir().unwrap();
        let (home, prefix) = (t.path().join("h"), t.path().join("prefix"));
        let exe = prefix.join("bin/sbxd");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, "").unwrap();
        assert_eq!(default_guest(&home, Some(&exe)), home.join("guest"));
        let installed = prefix.join("share/sbx/guest");
        fs::create_dir_all(&installed).unwrap();
        assert_eq!(
            default_guest(&home, Some(&exe)),
            installed.canonicalize().unwrap()
        );
        fs::create_dir_all(home.join("guest")).unwrap();
        assert_eq!(default_guest(&home, Some(&exe)), home.join("guest"));
        assert_eq!(default_guest(&home, None), home.join("guest"));
    }

    #[test]
    fn ensure_refuses_shared_home() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("h");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Paths::new(home, None).ensure().is_err());
    }
}

fn run_dir_for(home: &Path, runtime: Option<std::ffi::OsString>) -> PathBuf {
    use sha2::Digest as _;
    match runtime.filter(|r| !r.is_empty()).map(PathBuf::from) {
        Some(r) if r.is_absolute() => {
            let h = sha2::Sha256::digest(home.as_os_str().as_encoded_bytes());
            r.join(format!("sbx-{}", hex::encode(&h[..4])))
        }
        _ => home.join("run"),
    }
}

#[cfg(test)]
mod run_dir_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn run_dir_is_per_home_under_the_runtime_dir() {
        let a = run_dir_for(
            Path::new("/home/a/.local/share/sbx"),
            Some("/run/user/1000".into()),
        );
        let b = run_dir_for(Path::new("/tmp/other"), Some("/run/user/1000".into()));
        assert!(a.starts_with("/run/user/1000"));
        assert_ne!(a, b);
        assert_eq!(a.file_name().unwrap().len(), "sbx-".len() + 8);
        assert_eq!(run_dir_for(Path::new("/h"), None), PathBuf::from("/h/run"));
        assert_eq!(
            run_dir_for(Path::new("/h"), Some("rel".into())),
            PathBuf::from("/h/run")
        );
    }
}
