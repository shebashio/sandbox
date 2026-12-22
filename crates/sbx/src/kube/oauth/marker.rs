//! The transport choice survives credential loss. Only a missing marker is
//! the legacy default. A damaged or inaccessible marker must never select SSH.
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

use anyhow::{Context, Result, bail, ensure};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat, renameat},
    sys::stat::Mode,
    unistd::{Uid, UnlinkatFlags, User, unlinkat},
};

const NAME: &str = ".sbx-cluster-mode";
const ACTIVE: &[u8] = b"cluster-v1\n";
const SIGNED_OUT: &[u8] = b"signed-out-v1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultMode {
    Local,
    Cluster,
    SignedOut,
}

pub(super) struct Marker(File);

impl Marker {
    pub(super) fn current() -> Result<Self> {
        // Neither environment variables nor daemon state paths establish trust.
        let user = User::from_uid(Uid::effective())?.context("cannot identify SBX user")?;
        Self::at(&user.dir).context("cannot open the account home for SBX configuration")
    }

    fn at(home: &Path) -> Result<Self> {
        ensure!(
            home.is_absolute() && home.parent().is_some(),
            "invalid account home"
        );
        let mut dir = File::open("/")?;
        for part in home.components().skip(1) {
            let Component::Normal(name) = part else {
                bail!("invalid account home")
            };
            dir = openat(
                &dir,
                name,
                OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )?
            .into();
        }
        Ok(Self(dir))
    }

    fn check_home(&self) -> Result<()> {
        let meta = self.0.metadata()?;
        ensure!(
            meta.uid() == Uid::effective().as_raw() && meta.mode() & 0o022 == 0,
            "unsafe account home ownership or permissions"
        );
        Ok(())
    }

    fn read(&self) -> Result<DefaultMode> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let file = match openat(&self.0, NAME, flags, Mode::empty()) {
            Err(Errno::ENOENT) => return Ok(DefaultMode::Local),
            result => File::from(result.context("cannot read SBX cluster mode")?),
        };
        self.check_home()?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == Uid::effective().as_raw()
                && meta.mode() & 0o7777 == 0o600,
            "unsafe SBX cluster mode file"
        );
        let mut bytes = Vec::new();
        file.take(32).read_to_end(&mut bytes)?;
        match bytes.as_slice() {
            ACTIVE => Ok(DefaultMode::Cluster),
            SIGNED_OUT => Ok(DefaultMode::SignedOut),
            _ => bail!("invalid SBX cluster mode file"),
        }
    }

    // Stage a private file in the pinned directory. Publish it atomically only
    // after the keyring accepts the first login. No credentials enter this file.
    fn publish(&self, contents: &[u8], before_publish: impl FnOnce() -> Result<()>) -> Result<()> {
        self.check_home()?;
        let nonce = sbx_web::auth::random_hex(16)
            .map_err(|_| anyhow::anyhow!("cannot generate marker filename"))?;
        let temp = format!("{NAME}.{nonce}");
        let mut file = File::from(openat(
            &self.0,
            temp.as_str(),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        let result = (|| -> Result<()> {
            file.write_all(contents)?;
            file.sync_all()?;
            before_publish()?;
            renameat(&self.0, temp.as_str(), &self.0, NAME)?;
            self.0.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = unlinkat(&self.0, temp.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        result
    }

    pub(super) fn login(&self, save: impl FnOnce() -> Result<()>) -> Result<()> {
        match self.read()? {
            DefaultMode::Cluster => save(),
            _ => self.publish(ACTIVE, save),
        }
    }

    pub(super) fn logout(&self, clear: impl FnOnce() -> Result<()>) -> Result<bool> {
        match self.read()? {
            DefaultMode::Local => return Ok(false),
            DefaultMode::Cluster => self.publish(SIGNED_OUT, || Ok(()))?,
            DefaultMode::SignedOut => {}
        }
        // Even a locked keyring must not revive the session after logout.
        clear()?;
        Ok(true)
    }
}

impl DefaultMode {
    pub fn current() -> Result<Self> {
        Marker::current()?
            .read()
            .context("cannot determine SBX mode. Use --local for explicit local access")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn only_successful_login_changes_default_and_logout_stays_signed_out() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join(NAME);
        let marker = Marker::at(&root)?;
        assert_eq!(marker.read()?, DefaultMode::Local);
        assert!(!marker.logout(|| panic!("unconfigured logout touched keyring"))?);
        assert!(marker.login(|| bail!("keyring locked")).is_err());
        assert_eq!(marker.read()?, DefaultMode::Local);
        assert_eq!(fs::read_dir(&root)?.count(), 0);
        marker.login(|| {
            assert!(!path.exists());
            Ok(())
        })?;
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path)?, ACTIVE);
        let reopened = Marker::at(&root)?;
        assert_eq!(reopened.read()?, DefaultMode::Cluster);
        assert!(reopened.login(|| bail!("keyring lost")).is_err());
        assert_eq!(reopened.read()?, DefaultMode::Cluster);
        assert!(reopened.logout(|| bail!("keyring locked")).is_err());
        assert_eq!(marker.read()?, DefaultMode::SignedOut);
        assert!(marker.logout(|| Ok(()))?);
        assert_eq!(fs::read(&path)?, SIGNED_OUT);
        assert!(marker.login(|| bail!("keyring locked")).is_err());
        assert_eq!(marker.read()?, DefaultMode::SignedOut);
        marker.login(|| Ok(()))?;
        assert_eq!(reopened.read()?, DefaultMode::Cluster);
        Ok(())
    }

    #[test]
    fn rejects_relative_paths_links_insecure_modes_and_corrupt_markers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join(NAME);
        let marker = Marker::at(&root)?;
        assert!(Marker::at(Path::new("relative")).is_err());
        assert!(Marker::at(&root.join("../other")).is_err());
        symlink(&root, root.join("alias"))?;
        assert!(Marker::at(&root.join("alias")).is_err());
        let target = root.join("untouched");
        symlink(&target, &path)?;
        assert!(marker.read().is_err());
        assert!(
            marker
                .login(|| panic!("unsafe marker reached keyring"))
                .is_err()
        );
        assert!(!target.exists());
        fs::remove_file(&path)?;
        marker.login(|| Ok(()))?;
        fs::hard_link(&path, &target)?;
        assert!(marker.read().is_err());
        fs::remove_file(&target)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(marker.read().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::write(&path, b"cluster-v1\ntrailing")?;
        assert!(marker.read().is_err());
        Ok(())
    }
}
