//! OCI template images: pull by reference, store blobs by verified digest, and
//! flatten layers into one tar for the builder VM to turn into a disk.

mod flatten;
mod limited;
pub mod trust;

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::manifest::{
    IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE, IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE,
    IMAGE_LAYER_GZIP_MEDIA_TYPE, IMAGE_LAYER_MEDIA_TYPE, ImageIndexEntry, OciDescriptor,
};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use sha2::{Digest, Sha256};
use tracing::info;

pub use flatten::{Compression, Inject, LayerSource, Stats, flatten};
pub use trust::{Policy, Rule, Verified, Verifier};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid image reference {reference:?}: {reason}")]
    Reference { reference: String, reason: String },
    #[error("registry: {0}")]
    Registry(String),
    #[error("image has no linux/{0} variant")]
    NoPlatform(&'static str),
    #[error("unsupported layer media type {0:?} (gzip and uncompressed tar are supported)")]
    MediaType(String),
    #[error("invalid digest {0:?}")]
    Digest(String),
    #[error("blob {digest} does not match its digest (got {actual})")]
    DigestMismatch { digest: String, actual: String },
    #[error("image exceeds a limit: {0}")]
    Limit(String),
    #[error("layer {layer}: {reason}")]
    Layer { layer: usize, reason: String },
    #[error("unsafe path in image: {0:?}")]
    UnsafePath(String),
    #[error("trust policy: {0}")]
    Policy(String),
    #[error("no trust rule covers {0}; add one to the trust policy to use its images")]
    Untrusted(String),
    #[error("signature verification failed: {0}")]
    Verification(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Successful writes of registry layer bytes, reported as (downloaded, total)
/// before decompression. Cached blobs and repeated digests do not add bytes.
pub type Progress = std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>;

/// A parsed image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReference {
    /// Normalised form, e.g. `docker.io/library/alpine:3` or `…@sha256:…`.
    pub whole: String,
    /// `registry/repository`, no tag or digest, e.g. `docker.io/library/alpine`.
    pub repository: String,
    /// The digest, when the reference is pinned by one.
    pub digest: Option<String>,
}

/// Parses and normalises an image reference. A digest, if present, must be sha256.
pub fn parse_reference(reference: &str) -> Result<ParsedReference> {
    let parsed: Reference =
        reference
            .parse()
            .map_err(|e: oci_client::ParseError| Error::Reference {
                reference: reference.to_owned(),
                reason: e.to_string(),
            })?;
    let digest = parsed.digest().map(str::to_owned);
    if let Some(d) = &digest {
        sha256_hex(d)?;
    }
    let repository = format!("{}/{}", parsed.registry(), parsed.repository());
    Ok(ParsedReference {
        whole: parsed.whole(),
        repository,
        digest,
    })
}

/// Caps on what a pull may download.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_layers: usize,
    pub max_layer_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_layers: 128,
            max_layer_bytes: 8 << 30,
            max_total_bytes: 16 << 30,
        }
    }
}

/// One stored layer blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    pub digest: String,
    pub size: u64,
    pub compression: Compression,
    pub path: PathBuf,
}

impl LayerSource for Layer {
    fn compression(&self) -> Compression {
        self.compression
    }
    fn open(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(io::BufReader::new(File::open(&self.path)?)))
    }
}

/// A pulled image: its platform manifest digest and layers, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The reference as given, normalised (`registry/repo:tag` or `@digest`).
    pub reference: String,
    /// Digest of the linux/<arch> image manifest; identifies the content.
    pub manifest_digest: String,
    /// Digest of the image index, when the reference named a multi-platform one.
    pub index_digest: Option<String>,
    pub layers: Vec<Layer>,
}

/// Content-addressed blob store: `<root>/blobs/sha256/<hex>`.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    arch: &'static str,
    /// Registries reached over plain HTTP (`host:port`, as in a reference).
    insecure: Vec<String>,
}

/// Keep the full manifest order and size for the image and its limits.
/// Only the first occurrence of each uncached digest needs a download.
struct PullPlan {
    layers: Vec<Layer>,
    total: u64,
    missing: Vec<usize>,
    download_bytes: u64,
}

impl Store {
    /// A store for guests of the host's architecture.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            arch: oci_arch(),
            insecure: Vec::new(),
        }
    }

    /// Talks plain HTTP to these registries (`host:port`), as Docker's
    /// `insecure-registries` does: for a local registry in development.
    /// Signatures are still checked wherever a trust rule applies.
    #[must_use]
    pub fn with_insecure_registries(mut self, registries: Vec<String>) -> Self {
        self.insecure = registries;
        self
    }

    fn client_config(&self) -> ClientConfig {
        ClientConfig {
            protocol: if self.insecure.is_empty() {
                ClientProtocol::Https
            } else {
                ClientProtocol::HttpsExcept(self.insecure.clone())
            },
            ..ClientConfig::default()
        }
    }

    fn blob_dir(&self) -> PathBuf {
        self.root.join("blobs").join("sha256")
    }

    /// Where a blob lives once stored. Errors on anything but `sha256:<64 hex>`,
    /// so a registry cannot pick the file name.
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        Ok(self.blob_dir().join(sha256_hex(digest)?))
    }

    /// The digest `reference` currently points at (a tag is resolved; a
    /// digest reference returns its own digest). Ask once, then verify and
    /// pull by that digest, so the tag cannot move in between.
    pub async fn resolve_digest(&self, reference: &str) -> Result<String> {
        let parsed: Reference =
            reference
                .parse()
                .map_err(|e: oci_client::ParseError| Error::Reference {
                    reference: reference.to_owned(),
                    reason: e.to_string(),
                })?;
        if let Some(d) = parsed.digest() {
            sha256_hex(d)?;
            return Ok(d.to_owned());
        }
        let digest = Client::new(self.client_config())
            .fetch_manifest_digest(&parsed, &RegistryAuth::Anonymous)
            .await
            .map_err(|e| Error::Registry(e.to_string()))?;
        sha256_hex(&digest)?;
        Ok(digest)
    }

    /// Pulls `reference` anonymously and stores any layers not already held.
    pub async fn pull(&self, reference: &str, limits: Limits) -> Result<Image> {
        self.pull_with_progress(reference, limits, None).await
    }

    /// Like [Self::pull], reporting the size once known and cumulative bytes as writes succeed.
    /// A fully cached pull makes no calls. The last write precedes digest
    /// verification, so only the returned result signals success.
    pub async fn pull_with_progress(
        &self,
        reference: &str,
        limits: Limits,
        progress: Option<Progress>,
    ) -> Result<Image> {
        let parsed: Reference =
            reference
                .parse()
                .map_err(|e: oci_client::ParseError| Error::Reference {
                    reference: reference.to_owned(),
                    reason: e.to_string(),
                })?;
        let arch = self.arch;
        let client = Client::new(ClientConfig {
            platform_resolver: Some(Box::new(move |m: &[ImageIndexEntry]| resolve(m, arch))),
            ..self.client_config()
        });

        let (manifest, manifest_digest, index_digest) = client
            .pull_image_manifest_and_list_digest(&parsed, &RegistryAuth::Anonymous)
            .await
            .map_err(|e| match e {
                oci_client::errors::OciDistributionError::ImageIndexParsingNoPlatformResolverError => {
                    Error::NoPlatform(arch)
                }
                other if other.to_string().contains("platform") => Error::NoPlatform(arch),
                other => Error::Registry(other.to_string()),
            })?;
        sha256_hex(&manifest_digest)?;

        let PullPlan {
            layers,
            total,
            missing,
            download_bytes,
        } = self.plan(&manifest.layers, limits)?;
        std::fs::create_dir_all(self.blob_dir())?;
        if download_bytes > 0
            && let Some(report) = &progress
        {
            report(0, download_bytes);
        }
        let mut download = limited::Download::new(download_bytes, progress);
        for i in missing {
            self.fetch(
                &client,
                &parsed,
                &manifest.layers[i],
                &layers[i],
                &mut download,
            )
            .await?;
        }
        info!(
            event = "image.pulled",
            reference = %parsed.whole(),
            manifest = %manifest_digest,
            layers = layers.len(),
            bytes = total
        );
        Ok(Image {
            reference: parsed.whole(),
            manifest_digest,
            index_digest,
            layers,
        })
    }

    fn plan(&self, descriptors: &[OciDescriptor], limits: Limits) -> Result<PullPlan> {
        if descriptors.len() > limits.max_layers {
            return Err(Error::Limit(format!(
                "{} layers (max {})",
                descriptors.len(),
                limits.max_layers
            )));
        }
        let mut layers = Vec::with_capacity(descriptors.len());
        let mut total = 0u64;
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        let mut download_bytes = 0;
        for (index, layer) in descriptors.iter().enumerate() {
            let size = declared_size(layer)?;
            if size > limits.max_layer_bytes {
                return Err(Error::Limit(format!(
                    "layer {} is {size} bytes",
                    layer.digest
                )));
            }
            total = total
                .checked_add(size)
                .ok_or_else(|| Error::Limit("layer sizes overflow u64".into()))?;
            let path = self.blob_path(&layer.digest)?;
            if seen.insert(&layer.digest) && !path.try_exists()? {
                missing.push(index);
                download_bytes += size;
            }
            layers.push(Layer {
                digest: layer.digest.clone(),
                size,
                compression: compression(&layer.media_type)?,
                path,
            });
        }
        if total > limits.max_total_bytes {
            return Err(Error::Limit(format!("layers total {total} bytes")));
        }

        Ok(PullPlan {
            layers,
            total,
            missing,
            download_bytes,
        })
    }

    async fn fetch(
        &self,
        client: &Client,
        image: &Reference,
        layer: &OciDescriptor,
        stored: &Layer,
        download: &mut limited::Download,
    ) -> Result<()> {
        let size = stored.size;
        let tmp = tempfile::NamedTempFile::new_in(self.blob_dir())?;
        let file = tokio::fs::File::from_std(tmp.reopen()?);
        let mut out = limited::Limited::new(file, size, download);
        client
            .pull_blob(image, layer, &mut out)
            .await
            .map_err(|e| Error::Registry(format!("blob {}: {e}", layer.digest)))?;
        out.finish().await?;
        if out.written() != size {
            return Err(Error::Limit(format!(
                "blob {} is {} bytes, manifest says {size}",
                layer.digest,
                out.written()
            )));
        }
        // oci-client checks the digest as it streams; check the bytes on disk
        // too, since that is what gets used.
        let actual = file_sha256(tmp.path())?;
        let expected = sha256_hex(&layer.digest)?;
        if actual != expected {
            return Err(Error::DigestMismatch {
                digest: layer.digest.clone(),
                actual,
            });
        }
        tmp.persist(&stored.path).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }
}

/// The OCI name for the host's CPU architecture.
fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn resolve(manifests: &[ImageIndexEntry], arch: &str) -> Option<String> {
    manifests
        .iter()
        .find(|m| {
            m.platform
                .as_ref()
                .is_some_and(|p| p.os.to_string() == "linux" && p.architecture.to_string() == arch)
        })
        .map(|m| m.digest.clone())
}

fn compression(media_type: &str) -> Result<Compression> {
    match media_type {
        IMAGE_LAYER_GZIP_MEDIA_TYPE | IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE => Ok(Compression::Gzip),
        IMAGE_LAYER_MEDIA_TYPE | IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE => Ok(Compression::None),
        other => Err(Error::MediaType(other.to_owned())),
    }
}

fn declared_size(layer: &OciDescriptor) -> Result<u64> {
    u64::try_from(layer.size)
        .map_err(|_| Error::Limit(format!("layer {} has a negative size", layer.digest)))
}

/// The hex part of `sha256:<64 lowercase hex>`.
pub fn sha256_hex(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| Error::Digest(digest.to_owned()))?;
    if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(hex.to_owned())
    } else {
        Err(Error::Digest(digest.to_owned()))
    }
}

/// Hex SHA-256 of a file's contents.
pub fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn descriptor(bytes: &[u8]) -> OciDescriptor {
        OciDescriptor {
            media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.into(),
            digest: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
            size: bytes.len() as i64,
            ..Default::default()
        }
    }

    #[test]
    fn progress_excludes_cached_and_repeated_blobs_but_limits_count_all_layers() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::new(root.path());
        let blobs: [&[u8]; 4] = [b"cached", b"abc", b"abc", b"de"];
        let descriptors = blobs.map(descriptor);
        std::fs::create_dir_all(store.blob_dir())?;
        std::fs::write(store.blob_path(&descriptors[0].digest)?, blobs[0])?;

        let plan = store.plan(&descriptors, Limits::default())?;
        assert_eq!(plan.missing, [1, 3]);
        assert_eq!(plan.download_bytes, 5);
        assert_eq!(plan.total, 14);
        assert_eq!(plan.layers.len(), 4);
        assert_eq!(plan.layers[1], plan.layers[2]);

        for i in plan.missing {
            std::fs::write(&plan.layers[i].path, blobs[i])?;
        }
        let cached = store.plan(&descriptors, Limits::default())?;
        assert!(cached.missing.is_empty());
        assert_eq!(cached.download_bytes, 0);
        let limits = Limits {
            max_total_bytes: 13,
            ..Limits::default()
        };
        assert!(matches!(
            store.plan(&descriptors, limits),
            Err(Error::Limit(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_invalid_sizes_and_digests_before_downloading() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::new(root.path());
        let mut layer = descriptor(b"abc");
        layer.size = -1;
        assert!(matches!(
            store.plan(&[layer.clone()], Limits::default()),
            Err(Error::Limit(_))
        ));
        layer.size = i64::MAX;
        let limits = Limits {
            max_layer_bytes: u64::MAX,
            max_total_bytes: u64::MAX,
            ..Limits::default()
        };
        assert!(matches!(
            store.plan(&vec![layer.clone(); 3], limits),
            Err(Error::Limit(_))
        ));
        layer.digest = "sha256:../invalid".into();
        assert!(matches!(
            store.plan(&[layer], limits),
            Err(Error::Digest(_))
        ));
        Ok(())
    }

    #[test]
    fn digests_must_be_sha256_hex() {
        let good = format!("sha256:{}", "a".repeat(64));
        assert_eq!(sha256_hex(&good).unwrap(), "a".repeat(64));
        for bad in [
            "sha512:abc".to_owned(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:../../{}", "a".repeat(58)),
        ] {
            assert!(sha256_hex(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn layer_media_types() {
        assert_eq!(
            compression(IMAGE_LAYER_GZIP_MEDIA_TYPE).unwrap(),
            Compression::Gzip
        );
        assert_eq!(
            compression(IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE).unwrap(),
            Compression::None
        );
        assert!(matches!(
            compression("application/vnd.oci.image.layer.v1.tar+zstd"),
            Err(Error::MediaType(_))
        ));
    }
}
