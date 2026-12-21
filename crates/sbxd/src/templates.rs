//! Template disks. A template is an OCI image; its disk is made once per
//! (image, sbx-init, disk format) and cloned for every sandbox.
//!
//! Conversion: `sbx-image` pulls the layers and flattens them into one tar on
//! the host (pure Rust, nothing unpacked here), with `sbx-init` injected. A
//! short-lived builder VM then formats an empty disk with `mkfs.ext4` and
//! extracts the tar onto it, so GPL filesystem tools stay in the guest and the
//! host needs no packages. The builder sees the tar read-only and its own root
//! read-only; its only writable disk is the one being made.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sbx_driver::{Disk, Driver, VmSpec};
use sbx_image::{Inject, Limits, Policy, Progress, Store, Verifier};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::daemon::{Error, Result};
use crate::guest;
use crate::paths::Paths;

/// The image behind the agent templates, built from `templates/agent`. They
/// follow its `latest` tag, as Docker Sandboxes' agent templates follow
/// theirs, so Docker and Node.js fixes reach new sandboxes without an sbx
/// release. The tag is resolved once per create, that digest's signature is
/// checked against the built-in trust rule, and it is recorded on the sandbox.
pub const AGENT_IMAGE: &str = "ghcr.io/shebashio/sandbox/agent:latest";

/// Built-in template names and the images they stand for. Both images are
/// built by `.github/workflows/templates.yml`; `base` is pinned by digest.
/// The agent templates are described in [`crate::agents`].
pub const BUILTIN: &[(&str, &str)] = &[
    (
        "base",
        "ghcr.io/shebashio/sandbox/base@sha256:5e7256083e0b2ddf03e623f822df7fbfb0e8e3f8c745ee531928616913f20c2b",
    ),
    ("claude", AGENT_IMAGE),
    ("codex", AGENT_IMAGE),
    ("gemini", AGENT_IMAGE),
];

/// Bumped whenever the disk layout below changes, so old disks are rebuilt.
const DISK_FORMAT: &str = "ext4-8g-v1";
/// Template root disks are sparse; this is their apparent size.
const DISK_BYTES: u64 = 8 << 30;
const BUILDER_CPUS: u32 = 2;
const BUILDER_MEMORY_MIB: u64 = 1024;
const BUILDER_BOOT_TIMEOUT: Duration = Duration::from_secs(30);
const CONVERT_TIMEOUT: Duration = Duration::from_secs(600);

/// Runs in the builder: /dev/vdb is the flattened tar, /dev/vdc the new disk.
/// The tar never writes through a symlink (`sbx_image::flatten` drops such
/// entries), and anything else it could reach is inside a disposable VM.
const CONVERT_SCRIPT: &str = "set -eu
mkfs.ext4 -q -F -L sbx-root -E lazy_itable_init=1,lazy_journal_init=1 /dev/vdc
mkdir -p /run/target
/.sbx/sbx-init mount ext4 /dev/vdc /run/target
tar -xpf /dev/vdb -C /run/target
/.sbx/sbx-init umount /run/target
e2fsck -fn /dev/vdc >/dev/null
sync";

/// Bumped whenever the state disk layout changes. Existing sandboxes keep
/// the state disk they were made with.
const STATE_FORMAT: &str = "ext4-64g-v1";
/// State disks are sparse; this is their apparent size.
const STATE_BYTES: u64 = 64 << 30;

/// Runs in the builder: /dev/vdb is the new, empty state disk.
const STATE_SCRIPT: &str = "set -eu
mkfs.ext4 -q -F -L sbx-state -E lazy_itable_init=1,lazy_journal_init=1 /dev/vdb
e2fsck -fn /dev/vdb >/dev/null
sync";

/// A template's bootable root disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateDisk {
    /// Disk to clone for a new sandbox.
    pub path: PathBuf,
    /// What the template resolved to: an image manifest digest, or a
    /// description for templates that are not OCI images.
    pub image: String,
}

/// Where template disks come from.
#[async_trait::async_trait]
pub trait Templates: Send + Sync + fmt::Debug {
    /// Checks a template name or reference without fetching anything.
    fn validate(&self, template: &str) -> Result<()>;
    /// Returns the template's disk, making it first if needed.
    async fn disk(&self, template: &str) -> Result<TemplateDisk>;
    /// Report image downloads when the provider needs to pull a disk.
    /// Prebuilt disks have no download to report.
    async fn disk_with_progress(
        &self,
        template: &str,
        _progress: Option<Progress>,
    ) -> Result<TemplateDisk> {
        self.disk(template).await
    }
    /// Returns the disk of the image `digest` from `template`'s repository,
    /// as a sandbox made from it then would get now (with the current guest
    /// init), making it first if needed. For `sbx upgrade`.
    async fn disk_for_image(&self, template: &str, digest: &str) -> Result<TemplateDisk> {
        let _ = digest;
        self.disk(template).await
    }
    /// Returns the empty state disk new sandboxes clone, making it first if
    /// needed.
    async fn state_disk(&self) -> Result<PathBuf>;
}

/// Templates from OCI registries, converted in a builder VM.
pub struct OciTemplates {
    paths: Paths,
    driver: Arc<dyn Driver>,
    store: Store,
    policy: Policy,
    verifier: Verifier,
    allow_unverified: bool,
    /// Template names set with `sbxd --template NAME=REF`, over the built-ins.
    aliases: BTreeMap<String, String>,
    /// One build at a time per disk key.
    builds: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl fmt::Debug for OciTemplates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciTemplates")
            .field("dir", &self.paths.templates)
            .finish_non_exhaustive()
    }
}

/// The image reference a template name or reference stands for: an alias,
/// else a built-in name, else the reference itself.
pub fn resolve(template: &str, aliases: &BTreeMap<String, String>) -> Result<String> {
    if let Some(reference) = aliases.get(template) {
        return Ok(reference.clone());
    }
    if let Some((_, reference)) = BUILTIN.iter().find(|(name, _)| *name == template) {
        return Ok((*reference).to_owned());
    }
    if !template.contains('/') {
        let mut names: Vec<&str> = BUILTIN.iter().map(|(n, _)| *n).collect();
        names.extend(aliases.keys().map(String::as_str));
        return Err(Error::Invalid(format!(
            "unknown template {template:?}: use one of {} or an image reference such as \
             registry.example/team/image@sha256:…",
            names.join(", ")
        )));
    }
    sbx_image::parse_reference(template)
        .map(|r| r.whole)
        .map_err(|e| Error::Invalid(e.to_string()))
}

/// Parses `sbxd --template NAME=REF`: a template name (as `sbx run` takes
/// it, no `/`) for an image reference. A built-in name may be redirected,
/// e.g. to a mirror; its trust rule still applies to the new reference.
pub fn parse_alias(s: &str) -> std::result::Result<(String, String), String> {
    let (name, reference) = s
        .split_once('=')
        .ok_or_else(|| format!("{s:?}: expected NAME=REFERENCE"))?;
    let valid = name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err(format!(
            "template name {name:?}: use lowercase letters, digits and '-'"
        ));
    }
    let parsed = sbx_image::parse_reference(reference).map_err(|e| e.to_string())?;
    Ok((name.to_owned(), parsed.whole))
}

impl OciTemplates {
    /// `policy` decides which signers each repository needs. With
    /// `allow_unverified`, images no rule covers are used unsigned (logged);
    /// images a rule covers are always verified.
    pub fn new(
        paths: Paths,
        driver: Arc<dyn Driver>,
        policy: Policy,
        allow_unverified: bool,
    ) -> Self {
        let store = Store::new(&paths.images);
        let verifier = Verifier::new(paths.home.join("sigstore"));
        Self {
            paths,
            driver,
            store,
            policy,
            verifier,
            allow_unverified,
            aliases: BTreeMap::new(),
            builds: Mutex::new(HashMap::new()),
        }
    }

    /// Adds template names (`sbxd --template NAME=REF`).
    #[must_use]
    pub fn with_aliases(mut self, aliases: BTreeMap<String, String>) -> Self {
        self.aliases = aliases;
        self
    }

    /// Reaches these registries over plain HTTP (`sbxd --insecure-registry`).
    #[must_use]
    pub fn with_insecure_registries(mut self, registries: Vec<String>) -> Self {
        self.store = self.store.with_insecure_registries(registries);
        self
    }

    /// Whether images from `repository` may be used at all: a trust rule
    /// covers it, or unverified images are allowed. Checked before any
    /// network access.
    fn admit(&self, repository: &str) -> Result<()> {
        if self.policy.rules_for(repository).is_empty() && !self.allow_unverified {
            return Err(Error::Precondition(format!(
                "no trust rule covers {repository}: add one to {} (or start sbxd with \
                 --allow-unverified-templates for local testing)",
                self.paths.trust_file.display()
            )));
        }
        Ok(())
    }

    /// Checks `repository@digest` against the trust policy.
    async fn verify(&self, repository: &str, digest: &str) -> Result<()> {
        let rules = self.policy.rules_for(repository);
        if rules.is_empty() {
            warn!(event = "template.unverified", image = %format!("{repository}@{digest}"), "no trust rule covers this image; using it unverified");
            return Ok(());
        }
        self.verifier
            .verify(repository, digest, &rules)
            .await
            .map(|_| ())
            .map_err(|e| match e {
                sbx_image::Error::Verification(_) | sbx_image::Error::Untrusted(_) => {
                    Error::Precondition(format!("refusing {repository}@{digest}: {e}"))
                }
                other => {
                    Error::Unavailable(format!("cannot verify {repository}@{digest}: {other}"))
                }
            })
    }

    fn build_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut builds = self.builds.lock().unwrap_or_else(|p| p.into_inner());
        builds.entry(key.to_owned()).or_default().clone()
    }

    /// Disk key: the image digest, the sbx-init build and the disk format.
    fn key(&self, digest: &str, init_sha256: &str) -> String {
        let mut h = Sha256::new();
        for part in [DISK_FORMAT, digest, init_sha256] {
            h.update(part.as_bytes());
            h.update(b"\n");
        }
        hex::encode(h.finalize())
    }

    fn init_binary(&self) -> Result<(Vec<u8>, String)> {
        let path = self.paths.guest_init();
        let data = std::fs::read(&path).map_err(|e| {
            Error::Precondition(format!(
                "cannot read {} ({e}); run `make guest-install`",
                path.display()
            ))
        })?;
        let digest = hex::encode(Sha256::digest(&data));
        Ok((data, digest))
    }

    async fn build(
        &self,
        image: &sbx_image::Image,
        init: &[u8],
        key: &str,
        dest: &Path,
    ) -> Result<()> {
        let builds = &self.paths.builds;
        std::fs::create_dir_all(builds).map_err(|e| io(e, builds))?;
        let tar = builds.join(format!("{key}.tar"));
        let disk = builds.join(format!("{key}.img"));
        let console = builds.join(format!("{key}.console.log"));

        // Flatten on a blocking thread: it reads and writes whole images.
        let layers = image.layers.clone();
        let init = init.to_vec();
        let tar_path = tar.clone();
        let stats = tokio::task::spawn_blocking(move || -> Result<sbx_image::Stats> {
            let file = std::fs::File::create(&tar_path).map_err(|e| io(e, &tar_path))?;
            let stats = sbx_image::flatten(
                &layers,
                &[Inject {
                    path: sbx_proto::GUEST_INIT,
                    mode: 0o755,
                    data: &init,
                }],
                std::io::BufWriter::new(&file),
            )
            .map_err(|e| Error::Invalid(format!("cannot flatten image: {e}")))?;
            // Block devices are read in whole sectors; pad to 1 MiB.
            let len = file.metadata().map_err(|e| io(e, &tar_path))?.len();
            file.set_len(len.div_ceil(1 << 20) * (1 << 20))
                .map_err(|e| io(e, &tar_path))?;
            Ok(stats)
        })
        .await
        .map_err(|e| Error::Unavailable(format!("flatten task failed: {e}")))??;
        if stats.bytes > DISK_BYTES / 2 {
            return Err(Error::Invalid(format!(
                "image holds {} bytes; template disks are {DISK_BYTES} bytes",
                stats.bytes
            )));
        }

        let file = std::fs::File::create(&disk).map_err(|e| io(e, &disk))?;
        file.set_len(DISK_BYTES).map_err(|e| io(e, &disk))?;
        drop(file);

        info!(event = "template.build", key = %key, image = %image.manifest_digest, entries = stats.entries, bytes = stats.bytes, skipped = stats.skipped);
        let result = self
            .run_builder(
                &key[..12],
                vec![Disk::read_only(tar.clone()), Disk::read_write(disk.clone())],
                CONVERT_SCRIPT,
                &console,
            )
            .await;
        let _ = std::fs::remove_file(&tar);
        if let Err(e) = result {
            let _ = std::fs::remove_file(&disk);
            return Err(e);
        }
        std::fs::rename(&disk, dest).map_err(|e| io(e, dest))?;
        info!(event = "template.ready", key = %key, disk = %dest.display());
        Ok(())
    }

    /// Boots a builder VM with `disks` after its own read-only root (so they
    /// are /dev/vdb, /dev/vdc, …), runs `script`, and powers it off. The
    /// console log is removed on success and kept on failure.
    async fn run_builder(
        &self,
        name: &str,
        disks: Vec<Disk>,
        script: &str,
        console: &Path,
    ) -> Result<()> {
        let id = format!("build-{name}");
        let mut all = vec![Disk::read_only(self.paths.builder_disk())];
        all.extend(disks);
        let spec = VmSpec {
            id: id.clone(),
            cpus: BUILDER_CPUS,
            memory_mib: BUILDER_MEMORY_MIB,
            kernel: self.paths.kernel(),
            cmdline: crate::daemon::cmdline(&id, "sbx-builder", false),
            disks: all,
            shares: Vec::new(),
            console_log: console.to_owned(),
            // Builds pull nothing: the image is already unpacked.
            network: false,
            machine_id: None,
        };
        self.driver.create(&spec).await?;
        let result = async {
            self.driver.start(&id).await?;
            guest::wait_ready(&self.driver, &id, BUILDER_BOOT_TIMEOUT).await?;
            let out = guest::run(
                &self.driver,
                &id,
                &["/bin/sh", "-c", script],
                CONVERT_TIMEOUT,
            )
            .await?;
            if out.code != 0 {
                return Err(Error::Unavailable(format!(
                    "builder VM failed to make the disk (exit {}): {}",
                    out.code,
                    out.output.trim()
                )));
            }
            guest::power_off(&self.driver, &id, Duration::from_secs(10)).await?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = self.driver.stop(&id, sbx_driver::StopMode::Force).await;
        }
        let _ = self.driver.delete(&id).await;
        match result {
            Ok(()) => {
                let _ = std::fs::remove_file(console);
                Ok(())
            }
            Err(e) => {
                warn!(vm = %id, console = %console.display(), "builder VM failed");
                Err(e)
            }
        }
    }

    /// Makes the empty state disk every sandbox's state disk is cloned from.
    async fn build_state(&self, dest: &Path) -> Result<()> {
        let builds = &self.paths.builds;
        std::fs::create_dir_all(builds).map_err(|e| io(e, builds))?;
        let disk = builds.join("state.img");
        let console = builds.join("state.console.log");
        let file = std::fs::File::create(&disk).map_err(|e| io(e, &disk))?;
        file.set_len(STATE_BYTES).map_err(|e| io(e, &disk))?;
        drop(file);
        info!(event = "state.build", bytes = STATE_BYTES);
        let result = self
            .run_builder(
                "state",
                vec![Disk::read_write(disk.clone())],
                STATE_SCRIPT,
                &console,
            )
            .await;
        if let Err(e) = result {
            let _ = std::fs::remove_file(&disk);
            return Err(e);
        }
        std::fs::rename(&disk, dest).map_err(|e| io(e, dest))?;
        info!(event = "state.ready", disk = %dest.display());
        Ok(())
    }
}

#[async_trait::async_trait]
impl Templates for OciTemplates {
    fn validate(&self, template: &str) -> Result<()> {
        resolve(template, &self.aliases).map(|_| ())
    }

    async fn disk_for_image(&self, template: &str, digest: &str) -> Result<TemplateDisk> {
        if sbx_image::sha256_hex(digest).is_err() {
            return Err(Error::Precondition(format!(
                "it was not made from an image digest ({digest:?}); recreate it"
            )));
        }
        let reference = resolve(template, &self.aliases)?;
        let parsed =
            sbx_image::parse_reference(&reference).map_err(|e| Error::Invalid(e.to_string()))?;
        self.disk(&format!("{}@{digest}", parsed.repository)).await
    }

    async fn disk(&self, template: &str) -> Result<TemplateDisk> {
        self.disk_with_progress(template, None).await
    }

    async fn disk_with_progress(
        &self,
        template: &str,
        progress: Option<Progress>,
    ) -> Result<TemplateDisk> {
        let reference = resolve(template, &self.aliases)?;
        for asset in [self.paths.kernel(), self.paths.builder_disk()] {
            if !asset.is_file() {
                return Err(Error::Precondition(format!(
                    "guest image not installed ({} is missing); run `make guest-install`",
                    asset.display()
                )));
            }
        }
        let (init, init_sha256) = self.init_binary()?;
        std::fs::create_dir_all(&self.paths.templates).map_err(|e| io(e, &self.paths.templates))?;

        let parsed =
            sbx_image::parse_reference(&reference).map_err(|e| Error::Invalid(e.to_string()))?;
        // A reference pinned by digest names its content, so a disk made from
        // it before (and verified then) can be used without the network.
        if let Some(digest) = &parsed.digest {
            let dest = self
                .paths
                .templates
                .join(format!("{}.img", self.key(digest, &init_sha256)));
            if dest.is_file() {
                return Ok(TemplateDisk {
                    path: dest,
                    image: digest.clone(),
                });
            }
        }

        self.admit(&parsed.repository)?;
        // Resolve once, then verify and pull that exact digest.
        let digest = self
            .store
            .resolve_digest(&reference)
            .await
            .map_err(|e| Error::Unavailable(format!("cannot resolve {reference}: {e}")))?;
        let key = self.key(&digest, &init_sha256);
        let dest = self.paths.templates.join(format!("{key}.img"));
        let lock = self.build_lock(&key);
        let _guard = lock.lock().await;
        if !dest.is_file() {
            self.verify(&parsed.repository, &digest).await?;
            let pinned = format!("{}@{digest}", parsed.repository);
            let image = self
                .store
                .pull_with_progress(&pinned, Limits::default(), progress)
                .await
                .map_err(|e| Error::Unavailable(format!("cannot pull {pinned}: {e}")))?;
            self.build(&image, &init, &key, &dest).await?;
        }
        Ok(TemplateDisk {
            path: dest,
            image: digest,
        })
    }

    async fn state_disk(&self) -> Result<PathBuf> {
        let dest = self
            .paths
            .templates
            .join(format!("state-{STATE_FORMAT}.img"));
        if dest.is_file() {
            return Ok(dest);
        }
        std::fs::create_dir_all(&self.paths.templates).map_err(|e| io(e, &self.paths.templates))?;
        let lock = self.build_lock("state");
        let _guard = lock.lock().await;
        if !dest.is_file() {
            self.build_state(&dest).await?;
        }
        Ok(dest)
    }
}

fn io(source: std::io::Error, path: &Path) -> Error {
    Error::Io {
        context: path.display().to_string(),
        source,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn setup(t: &tempfile::TempDir) -> Paths {
        let paths = Paths::new(t.path().join("h"), Some(t.path().join("guest")));
        paths.ensure().unwrap();
        std::fs::create_dir_all(&paths.guest).unwrap();
        for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
            std::fs::write(asset, b"asset").unwrap();
        }
        paths
    }

    #[tokio::test]
    async fn images_without_a_trust_rule_are_refused_before_any_network() {
        let t = tempfile::tempdir().unwrap();
        let templates = OciTemplates::new(
            setup(&t),
            Arc::new(sbx_driver::fake::FakeDriver::new()),
            Policy::builtin(),
            false,
        );
        // An unroutable registry: reaching the network would fail differently.
        let err = templates
            .disk("registry.invalid/acme/agent:1")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Precondition(m) if m.contains("no trust rule covers registry.invalid/acme/agent")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn allow_unverified_lets_uncovered_images_through_to_the_registry() {
        let t = tempfile::tempdir().unwrap();
        let templates = OciTemplates::new(
            setup(&t),
            Arc::new(sbx_driver::fake::FakeDriver::new()),
            Policy::builtin(),
            true,
        );
        let err = templates
            .disk("registry.invalid/acme/agent:1")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Unavailable(m) if m.contains("cannot resolve")),
            "{err}"
        );
    }

    #[test]
    fn builtin_templates_are_pinned_and_trusted_by_the_builtin_policy() {
        let policy = sbx_image::Policy::builtin();
        for (name, reference) in BUILTIN {
            let parsed = sbx_image::parse_reference(reference).unwrap();
            // Only the agent image may follow a tag (see AGENT_IMAGE).
            assert!(
                parsed.digest.is_some() || *reference == AGENT_IMAGE,
                "{name} is not pinned by digest"
            );
            assert!(
                !policy.rules_for(&parsed.repository).is_empty(),
                "{name}: no built-in trust rule covers {}",
                parsed.repository
            );
        }
    }

    #[test]
    fn names_and_references_resolve() {
        let none = BTreeMap::new();
        assert!(
            resolve("base", &none)
                .unwrap()
                .starts_with("ghcr.io/shebashio/sandbox/base@sha256:")
        );
        assert_eq!(resolve("claude", &none).unwrap(), AGENT_IMAGE);
        assert_eq!(
            resolve("ghcr.io/acme/agent:1.2", &none).unwrap(),
            "ghcr.io/acme/agent:1.2"
        );
        assert!(matches!(resolve("nope", &none), Err(Error::Invalid(_))));
        assert!(matches!(
            resolve("ghcr.io/Bad Ref", &none),
            Err(Error::Invalid(_))
        ));
        let aliases = BTreeMap::from([
            ("claude".to_owned(), "localhost:5000/agent:dev".to_owned()),
            ("mine".to_owned(), "ghcr.io/acme/agent:2".to_owned()),
        ]);
        assert_eq!(
            resolve("claude", &aliases).unwrap(),
            "localhost:5000/agent:dev"
        );
        assert_eq!(resolve("mine", &aliases).unwrap(), "ghcr.io/acme/agent:2");
        let Err(Error::Invalid(msg)) = resolve("nope", &aliases) else {
            panic!("expected Invalid")
        };
        assert!(msg.contains("mine"), "{msg}");
    }

    #[test]
    fn parses_template_aliases() {
        assert_eq!(
            parse_alias("claude=localhost:5000/sandbox/agent:dev").unwrap(),
            (
                "claude".to_owned(),
                "localhost:5000/sandbox/agent:dev".to_owned()
            )
        );
        for bad in [
            "claude",
            "Claude=ghcr.io/a/b",
            "a/b=ghcr.io/a/b",
            "=ghcr.io/a/b",
            "x=ghcr.io/Bad Ref",
        ] {
            assert!(parse_alias(bad).is_err(), "{bad}");
        }
    }
}
