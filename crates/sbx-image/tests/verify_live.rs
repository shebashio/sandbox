//! Signature verification against real registries and the Sigstore
//! public-good instance. Needs network access, so ignored by default:
//! `cargo test -p sbx-image --test verify_live -- --ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use sbx_image::trust::GITHUB_ACTIONS_ISSUER;
use sbx_image::{Error, Policy, Rule, Verifier};

const WOLFI: &str = "cgr.dev/chainguard/wolfi-base";
const WOLFI_DIGEST: &str =
    "sha256:cfff18f50a493b2187d38f35387a4ba2c906ecbc9fc80c3434fdb526837ed063";
/// Docker Official Image with no cosign signatures.
const ALPINE: &str = "docker.io/library/alpine";
const ALPINE_DIGEST: &str =
    "sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab";

fn verifier() -> (tempfile::TempDir, Verifier) {
    let t = tempfile::tempdir().unwrap();
    let v = Verifier::new(t.path().join("sigstore"));
    (t, v)
}

#[tokio::test]
#[ignore = "network"]
async fn chainguard_image_verifies_with_the_builtin_rule() {
    let (_t, v) = verifier();
    let policy = Policy::builtin();
    let got = v
        .verify(WOLFI, WOLFI_DIGEST, &policy.rules_for(WOLFI))
        .await
        .expect("wolfi-base should verify");
    assert_eq!(got.issuer, GITHUB_ACTIONS_ISSUER);
    assert!(
        got.identity
            .starts_with("https://github.com/chainguard-images/")
    );
}

#[tokio::test]
#[ignore = "network"]
async fn wrong_identity_is_refused_and_names_the_real_signer() {
    let (_t, v) = verifier();
    let rule = Rule {
        repository: "cgr.dev/chainguard/".into(),
        issuer: GITHUB_ACTIONS_ISSUER.into(),
        identity:
            "https://github.com/someone-else/images/.github/workflows/release.yaml@refs/heads/main"
                .into(),
    };
    let err = v.verify(WOLFI, WOLFI_DIGEST, &[&rule]).await.unwrap_err();
    let Error::Verification(msg) = err else {
        panic!("{err}")
    };
    assert!(msg.contains("chainguard-images/images"), "{msg}");
}

#[tokio::test]
#[ignore = "network"]
async fn unsigned_image_is_refused() {
    let (_t, v) = verifier();
    let rule = Rule {
        repository: "docker.io/library/".into(),
        issuer: GITHUB_ACTIONS_ISSUER.into(),
        identity: "https://github.com/docker-library/official-images/.github/workflows/x.yml@refs/heads/master".into(),
    };
    let err = v.verify(ALPINE, ALPINE_DIGEST, &[&rule]).await.unwrap_err();
    assert!(matches!(err, Error::Verification(_)), "{err}");
}

#[tokio::test]
#[ignore = "network"]
async fn signatures_are_bound_to_their_digest() {
    // A digest that is not wolfi-base's, looked up in wolfi-base's
    // repository: no signature there covers it.
    let (_t, v) = verifier();
    let policy = Policy::builtin();
    let err = v
        .verify(WOLFI, ALPINE_DIGEST, &policy.rules_for(WOLFI))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Verification(_)), "{err}");
}

#[tokio::test]
#[ignore = "network"]
async fn no_rule_means_untrusted() {
    let (_t, v) = verifier();
    let err = v.verify(ALPINE, ALPINE_DIGEST, &[]).await.unwrap_err();
    assert!(matches!(err, Error::Untrusted(_)), "{err}");
}
