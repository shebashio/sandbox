//! OCI template images: pull by reference, store blobs by verified digest, and
//! flatten layers into one tar for the builder VM to turn into a disk.

mod flatten;
mod limited;
pub mod trust;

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

        if manifest.layers.len() > limits.max_layers {
            return Err(Error::Limit(format!(
                "{} layers (max {})",
                manifest.layers.len(),
                limits.max_layers
            )));
        }
        let mut total = 0u64;
        for layer in &manifest.layers {
            let size = declared_size(layer)?;
            if size > limits.max_layer_bytes {
                return Err(Error::Limit(format!(
                    "layer {} is {size} bytes",
                    layer.digest
                )));
            }
            total = total.saturating_add(size);
        }
        if total > limits.max_total_bytes {
            return Err(Error::Limit(format!("layers total {total} bytes")));
        }

        std::fs::create_dir_all(self.blob_dir())?;
        let mut layers = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            let compression = compression(&layer.media_type)?;
            let size = declared_size(layer)?;
            let path = self.blob_path(&layer.digest)?;
            if !path.exists() {
                self.fetch(&client, &parsed, layer, size, &path).await?;
            }
            layers.push(Layer {
                digest: layer.digest.clone(),
                size,
                compression,
                path,
            });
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

    async fn fetch(
        &self,
        client: &Client,
        image: &Reference,
        layer: &OciDescriptor,
        size: u64,
        dest: &Path,
    ) -> Result<()> {
        let tmp = tempfile::NamedTempFile::new_in(self.blob_dir())?;
        let file = tokio::fs::File::from_std(tmp.reopen()?);
        let mut out = limited::Limited::new(file, size);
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
        tmp.persist(dest).map_err(|e| Error::Io(e.error))?;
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
