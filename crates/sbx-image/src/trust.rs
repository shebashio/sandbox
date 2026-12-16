//! Which signers a template image must be signed by, and checking that it is.
//!
//! A [`Policy`] is a list of rules: a repository (exact, or a prefix ending in
//! `/`) and the Sigstore keyless identity that signs it (OIDC issuer + the
//! certificate's subject, a URI or an email). An image is trusted when at
//! least one valid signature over its exact digest comes from a rule's
//! identity. Signatures are checked with the Sigstore public-good trust root
//! (Fulcio certificate chain, Rekor inclusion bundle), fetched over TUF.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sigstore::cosign::signature_layers::CertificateSubject;
use sigstore::cosign::{ClientBuilder, CosignCapabilities, SignatureLayer};
use sigstore::registry::{Auth, OciReference};
use sigstore::trust::sigstore::SigstoreTrustRoot;
use tracing::info;

use crate::{Error, Result, sha256_hex};

/// OIDC issuer of GitHub Actions workload identities.
pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Registry prefix of the official SHE BASH Sandbox templates.
pub const OFFICIAL_TEMPLATES: &str = "ghcr.io/shebashio/sandbox/";

/// The workflow that builds, signs and publishes the official templates
/// (`.github/workflows/templates.yml` on `main`).
pub const OFFICIAL_TEMPLATE_SIGNER: &str =
    "https://github.com/shebashio/sandbox/.github/workflows/templates.yml@refs/heads/main";

/// One trust rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// `registry/repository` exactly, or a prefix ending in `/`.
    pub repository: String,
    /// OIDC issuer recorded in the signing certificate.
    pub issuer: String,
    /// Certificate subject: a URI (CI workflow identity) or an email.
    pub identity: String,
}

impl Rule {
    fn validate(&self) -> Result<()> {
        let bad = |why: &str| {
            Err(Error::Policy(format!(
                "rule for {:?}: {why}",
                self.repository
            )))
        };
        let repo = &self.repository;
        if repo.is_empty() || repo.contains(char::is_whitespace) || repo.contains(['@', ':']) {
            return bad(
                "repository must be registry/path or a prefix ending in '/', without tag or digest",
            );
        }
        if !repo.contains('/') {
            return bad("repository must include the registry (e.g. ghcr.io/acme/)");
        }
        if !self.issuer.starts_with("https://") {
            return bad("issuer must be an https:// URL");
        }
        if self.identity.trim().is_empty() {
            return bad("identity must not be empty");
        }
        Ok(())
    }

    /// Whether this rule covers `repository` (`registry/path`, no tag).
    pub fn covers(&self, repository: &str) -> bool {
        if self.repository.ends_with('/') {
            repository.starts_with(&self.repository)
        } else {
            repository == self.repository
        }
    }

    /// Whether a certificate with this subject and issuer is this rule's signer.
    pub fn signed_by(&self, subject: &CertificateSubject, issuer: Option<&str>) -> bool {
        let subject = match subject {
            CertificateSubject::Uri(u) => u,
            CertificateSubject::Email(e) => e,
        };
        issuer == Some(self.issuer.as_str()) && subject == &self.identity
    }
}

/// Trust rules: the built-in ones plus any from the user's policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    #[serde(default)]
    rules: Vec<Rule>,
}

impl Policy {
    /// Rules that ship with sbx: Chainguard's public images, signed by their
    /// release workflow.
    pub fn builtin() -> Self {
        Self {
            rules: vec![
                Rule {
                    repository: "cgr.dev/chainguard/".into(),
                    issuer: GITHUB_ACTIONS_ISSUER.into(),
                    identity: "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main".into(),
                },
                Rule {
                    repository: OFFICIAL_TEMPLATES.into(),
                    issuer: GITHUB_ACTIONS_ISSUER.into(),
                    identity: OFFICIAL_TEMPLATE_SIGNER.into(),
                },
            ],
        }
    }

    /// Built-in rules plus those in `path`, if it exists. A malformed file is
    /// an error, never ignored.
    pub fn load(path: &Path) -> Result<Self> {
        let mut policy = Self::builtin();
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(policy),
            Err(e) => {
                return Err(Error::Policy(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        let file: PolicyFile = serde_json::from_slice(&data)
            .map_err(|e| Error::Policy(format!("{}: {e}", path.display())))?;
        if file.version != 1 {
            return Err(Error::Policy(format!(
                "{}: unsupported version {} (expected 1)",
                path.display(),
                file.version
            )));
        }
        for rule in &file.rules {
            rule.validate()?;
        }
        policy.rules.extend(file.rules);
        Ok(policy)
    }

    /// The rules that cover `repository`.
    pub fn rules_for(&self, repository: &str) -> Vec<&Rule> {
        self.rules.iter().filter(|r| r.covers(repository)).collect()
    }
}

/// What a successful verification found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    pub identity: String,
}

/// Checks cosign signatures against the Sigstore public-good instance.
#[derive(Debug)]
pub struct Verifier {
    cache_dir: PathBuf,
    root: tokio::sync::OnceCell<SigstoreTrustRoot>,
}

impl Verifier {
    /// `cache_dir` holds the TUF targets fetched for the trust root.
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            root: tokio::sync::OnceCell::new(),
        }
    }

    async fn root(&self) -> Result<&SigstoreTrustRoot> {
        self.root
            .get_or_try_init(|| async {
                std::fs::create_dir_all(&self.cache_dir)?;
                SigstoreTrustRoot::new(Some(&self.cache_dir))
                    .await
                    .map_err(|e| {
                        Error::Verification(format!("cannot load the Sigstore trust root: {e}"))
                    })
            })
            .await
    }

    /// Verifies that `repository@digest` carries a valid signature from one
    /// of `rules`. The digest must be the one that will be pulled.
    pub async fn verify(
        &self,
        repository: &str,
        digest: &str,
        rules: &[&Rule],
    ) -> Result<Verified> {
        sha256_hex(digest)?;
        if rules.is_empty() {
            return Err(Error::Untrusted(repository.to_owned()));
        }
        let root = self.root().await?;
        let mut client = ClientBuilder::default()
            .with_trust_repository(root)
            .and_then(|b| b.build())
            .map_err(|e| Error::Verification(format!("cannot set up the cosign client: {e}")))?;
        let image: OciReference = format!("{repository}@{digest}")
            .parse()
            .map_err(|e| Error::Verification(format!("bad reference: {e}")))?;
        let layers = client
            .trusted_signature_layers(&Auth::Anonymous, &image)
            .await
            .map_err(|e| {
                Error::Verification(format!(
                    "cannot read signatures for {repository}@{digest}: {e}"
                ))
            })?;
        let found = check(&layers, digest, rules)?;
        info!(event = "image.verified", image = %format!("{repository}@{digest}"), issuer = %found.issuer, identity = %found.identity);
        Ok(found)
    }
}

/// Picks a layer that is (a) signed over exactly `digest`, (b) carries a
/// certificate the client validated against Fulcio and Rekor, and (c) was
/// signed by one of `rules`.
fn check(layers: &[SignatureLayer], digest: &str, rules: &[&Rule]) -> Result<Verified> {
    if layers.is_empty() {
        return Err(Error::Verification("no signatures found".into()));
    }
    let mut seen = Vec::new();
    for layer in layers {
        if !layer.simple_signing.satisfies_manifest_digest(digest) {
            continue;
        }
        let Some(cert) = &layer.certificate_signature else {
            continue;
        };
        let subject = match &cert.subject {
            CertificateSubject::Uri(u) | CertificateSubject::Email(u) => u.clone(),
        };
        if let Some(rule) = rules
            .iter()
            .find(|r| r.signed_by(&cert.subject, cert.issuer.as_deref()))
        {
            return Ok(Verified {
                issuer: rule.issuer.clone(),
                identity: rule.identity.clone(),
            });
        }
        seen.push(format!(
            "{} ({})",
            subject,
            cert.issuer.as_deref().unwrap_or("no issuer")
        ));
    }
    Err(Error::Verification(if seen.is_empty() {
        "no signature over this digest has a certificate trusted by Sigstore".into()
    } else {
        format!(
            "signed, but not by a trusted identity; signers: {}",
            seen.join(", ")
        )
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rule(repo: &str) -> Rule {
        Rule {
            repository: repo.into(),
            issuer: GITHUB_ACTIONS_ISSUER.into(),
            identity: "https://github.com/acme/x/.github/workflows/r.yml@refs/heads/main".into(),
        }
    }

    #[test]
    fn prefixes_need_a_trailing_slash_to_cover_children() {
        assert!(rule("ghcr.io/acme/").covers("ghcr.io/acme/agent"));
        assert!(!rule("ghcr.io/acme/").covers("ghcr.io/acme-evil/agent"));
        assert!(rule("ghcr.io/acme/agent").covers("ghcr.io/acme/agent"));
        assert!(!rule("ghcr.io/acme/agent").covers("ghcr.io/acme/agent2"));
    }

    #[test]
    fn signer_must_match_issuer_and_subject() {
        let r = rule("ghcr.io/acme/");
        let uri = CertificateSubject::Uri(r.identity.clone());
        assert!(r.signed_by(&uri, Some(GITHUB_ACTIONS_ISSUER)));
        assert!(!r.signed_by(&uri, Some("https://accounts.google.com")));
        assert!(!r.signed_by(&uri, None));
        let other = CertificateSubject::Uri(
            "https://github.com/evil/x/.github/workflows/r.yml@refs/heads/main".into(),
        );
        assert!(!r.signed_by(&other, Some(GITHUB_ACTIONS_ISSUER)));
        let email = Rule {
            identity: "release@acme.example".into(),
            issuer: "https://accounts.google.com".into(),
            ..r.clone()
        };
        assert!(email.signed_by(
            &CertificateSubject::Email("release@acme.example".into()),
            Some("https://accounts.google.com")
        ));
    }

    #[test]
    fn builtin_covers_official_templates_and_nothing_beside_them() {
        let p = Policy::builtin();
        for r in &p.rules {
            r.validate().unwrap();
        }
        let rules = p.rules_for("ghcr.io/shebashio/sandbox/base");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].identity, OFFICIAL_TEMPLATE_SIGNER);
        assert_eq!(rules[0].issuer, GITHUB_ACTIONS_ISSUER);
        for other in [
            "ghcr.io/shebashio/sandbox",
            "ghcr.io/shebashio/sandboxes/base",
            "ghcr.io/shebashio/other",
            "ghcr.io/evil/sandbox/base",
        ] {
            assert!(p.rules_for(other).is_empty(), "{other}");
        }
    }

    #[test]
    fn policy_file_adds_rules_and_rejects_bad_ones() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("trust.json");
        assert_eq!(Policy::load(&path).unwrap(), Policy::builtin());

        std::fs::write(&path, r#"{"version":1,"rules":[{"repository":"ghcr.io/acme/","issuer":"https://token.actions.githubusercontent.com","identity":"https://github.com/acme/x/.github/workflows/r.yml@refs/heads/main"}]}"#).unwrap();
        let p = Policy::load(&path).unwrap();
        assert_eq!(p.rules_for("ghcr.io/acme/agent").len(), 1);
        assert_eq!(p.rules_for("cgr.dev/chainguard/wolfi-base").len(), 1);
        assert!(p.rules_for("docker.io/library/alpine").is_empty());

        for bad in [
            r#"{"version":2,"rules":[]}"#,
            r#"{"version":1,"rules":[{"repository":"acme","issuer":"https://i","identity":"x"}]}"#,
            r#"{"version":1,"rules":[{"repository":"ghcr.io/acme/x:1","issuer":"https://i","identity":"x"}]}"#,
            r#"{"version":1,"rules":[{"repository":"ghcr.io/acme/","issuer":"http://i","identity":"x"}]}"#,
            r#"{"version":1,"rules":[{"repository":"ghcr.io/acme/","issuer":"https://i","identity":" "}]}"#,
            r#"{"version":1,"rules":[{"repository":"ghcr.io/acme/","issuer":"https://i","identity":"x","extra":1}]}"#,
            "not json",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(
                matches!(Policy::load(&path), Err(Error::Policy(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn no_layers_is_a_failure() {
        let r = rule("ghcr.io/acme/");
        let err = check(&[], &format!("sha256:{}", "a".repeat(64)), &[&r]).unwrap_err();
        assert!(matches!(err, Error::Verification(_)));
    }
}
