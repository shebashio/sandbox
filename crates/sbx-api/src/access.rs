//! Sign-in through Cloudflare Access. Access authenticates the person
//! before a request reaches us and sets `Cf-Access-Jwt-Assertion`: a JWT
//! signed (RS256) with the team's keys. Every request is verified here:
//! signature, `aud` (the Access application), `iss` (the team), `exp` and
//! `nbf`. The email comes from the verified claims, never from a plain
//! header. It is then mapped to a tenant.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::HeaderMap;
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use sbx_web::{ApiError, Authenticator, Principal};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

use crate::keys::KeySource;
use crate::store::{self, Store, TenantState};

pub const HEADER: &str = "cf-access-jwt-assertion";
/// Access tokens are well under this; anything longer is refused unread.
const MAX_TOKEN: usize = 16 * 1024;
/// The keys are fetched at most this often, whether the last attempt
/// worked or not, so neither a stream of forged key ids nor an outage of
/// the certs URL makes us hammer it.
const MIN_REFRESH: Duration = Duration::from_secs(30);
/// Keys are refreshed once they are this old, so a key Access retired stops
/// being accepted.
const MAX_AGE: Duration = Duration::from_secs(3600);
/// While refreshing fails, the keys last fetched are still used, but not
/// once they are this old: then every sign-in is refused until a fetch
/// works again.
const MAX_STALE: Duration = Duration::from_secs(24 * 3600);
/// Clock skew allowed on `exp` and `nbf`.
const LEEWAY_SECS: u64 = 60;

/// The Access application this server sits behind.
#[derive(Debug, Clone)]
pub struct AccessApp {
    /// `https://<team>.cloudflareaccess.com`
    pub issuer: String,
    /// The application's AUD tag.
    pub audience: String,
}

#[derive(Debug, Deserialize)]
struct Claims {
    email: Option<String>,
}

#[derive(Debug, Default)]
struct Keys {
    by_id: HashMap<String, DecodingKey>,
    /// When the keys were last fetched.
    fetched: Option<Instant>,
    /// When a fetch was last tried, whether or not it worked.
    attempted: Option<Instant>,
}

impl Keys {
    /// Key `kid`, unless the keys are too old to trust.
    fn usable(&self, kid: &str) -> Option<DecodingKey> {
        let trusted = self.fetched.is_some_and(|t| t.elapsed() < MAX_STALE);
        trusted.then(|| self.by_id.get(kid).cloned()).flatten()
    }

    fn fresh(&self) -> bool {
        self.fetched.is_some_and(|t| t.elapsed() < MAX_AGE)
    }
}

#[derive(Debug)]
pub struct CfAccess {
    validation: Validation,
    source: Box<dyn KeySource>,
    keys: RwLock<Keys>,
    refreshing: Mutex<()>,
    store: Arc<Store>,
    admins: BTreeSet<String>,
}

impl CfAccess {
    pub fn new(
        app: AccessApp,
        source: Box<dyn KeySource>,
        store: Arc<Store>,
        admins: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[app.audience]);
        validation.set_issuer(&[app.issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = LEEWAY_SECS;
        Self {
            validation,
            source,
            keys: RwLock::new(Keys::default()),
            refreshing: Mutex::new(()),
            store,
            admins: admins
                .into_iter()
                .filter_map(|e| store::normal_email(&e).ok())
                .collect(),
        }
    }

    /// Fetches the keys now (at start, so a bad configuration shows at
    /// once rather than at the first sign-in).
    pub async fn refresh(&self) -> anyhow::Result<usize> {
        self.keys.write().await.attempted = Some(Instant::now());
        let set = self.source.fetch().await?;
        let by_id = decoding_keys(&set);
        let n = by_id.len();
        anyhow::ensure!(n > 0, "the key set has no RS256 keys");
        let now = Instant::now();
        *self.keys.write().await = Keys {
            by_id,
            fetched: Some(now),
            attempted: Some(now),
        };
        info!(event = "access.keys", keys = n);
        Ok(n)
    }

    /// Fetches the keys unless a fetch was tried within [`MIN_REFRESH`].
    /// The caller holds `refreshing`.
    async fn refresh_if_due(&self) {
        let due = self
            .keys
            .read()
            .await
            .attempted
            .is_none_or(|t| t.elapsed() >= MIN_REFRESH);
        if due && let Err(e) = self.refresh().await {
            warn!(event = "access.keys_failed", error = %e);
        }
    }

    async fn key(&self, kid: &str) -> Option<DecodingKey> {
        let known = {
            let k = self.keys.read().await;
            let key = k.usable(kid);
            if k.fresh() && key.is_some() {
                return key;
            }
            key
        };
        if known.is_some() {
            // A known key, but the keys are due for a refresh: one request
            // refreshes, and nobody waits for it.
            if let Ok(_one) = self.refreshing.try_lock() {
                self.refresh_if_due().await;
            }
        } else {
            // An unknown id (Access rotated, or a forgery): wait for one
            // refresh, unless one was tried just now.
            let _one = self.refreshing.lock().await;
            self.refresh_if_due().await;
        }
        self.keys.read().await.usable(kid)
    }

    /// The verified email in `token`.
    async fn verify(&self, token: &str) -> Result<String, &'static str> {
        if token.len() > MAX_TOKEN {
            return Err("token too long");
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| "malformed token")?;
        if header.alg != Algorithm::RS256 {
            return Err("not RS256");
        }
        let kid = header.kid.ok_or("no key id")?;
        let key = self.key(&kid).await.ok_or("unknown key id")?;
        let data = jsonwebtoken::decode::<Claims>(token, &key, &self.validation).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind as K;
            match e.kind() {
                K::ExpiredSignature => "expired",
                K::ImmatureSignature => "not yet valid",
                K::InvalidAudience => "wrong audience",
                K::InvalidIssuer => "wrong issuer",
                K::InvalidSignature => "bad signature",
                _ => "invalid token",
            }
        })?;
        let email = data.claims.email.ok_or("no email claim")?;
        store::normal_email(&email).map_err(|_| "bad email claim")
    }
}

/// The RSA keys of `set` meant for RS256 (or for no algorithm in
/// particular), by key id.
fn decoding_keys(set: &JwkSet) -> HashMap<String, DecodingKey> {
    set.keys
        .iter()
        .filter(|k| matches!(k.algorithm, AlgorithmParameters::RSA(_)))
        .filter(|k| {
            k.common
                .key_algorithm
                .is_none_or(|a| a == jsonwebtoken::jwk::KeyAlgorithm::RS256)
        })
        .filter_map(|k| Some((k.common.key_id.clone()?, DecodingKey::from_jwk(k).ok()?)))
        .collect()
}

#[async_trait]
impl Authenticator for CfAccess {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, ApiError> {
        let Some(token) = headers.get(HEADER).and_then(|v| v.to_str().ok()) else {
            return Err(ApiError::unauthenticated(
                "sign in through Cloudflare Access",
            ));
        };
        let email = self.verify(token).await.map_err(|why| {
            // Why, but never the token.
            warn!(event = "access.refused", reason = why);
            ApiError::unauthenticated("your sign-in is not valid; reload the page")
        })?;
        let admin = self.admins.contains(&email);
        let e = email.clone();
        let tenant = store::blocking(&self.store, move |s| s.by_email(&e))
            .await
            .map_err(|e| {
                warn!(event = "access.store_failed", error = %e);
                ApiError::unavailable("the tenant store is not answering")
            })?;
        match tenant {
            Some(t) => Ok(Principal {
                id: email.clone(),
                email: Some(email),
                tenant: Some(t.id),
                admin,
                suspended: t.state == TenantState::Suspended,
            }),
            None if admin => Ok(Principal {
                id: email.clone(),
                email: Some(email),
                tenant: None,
                admin,
                suspended: false,
            }),
            None => Err(not_provisioned(&email)),
        }
    }

    fn secure_cookies(&self) -> bool {
        true
    }
}

pub fn not_provisioned(email: &str) -> ApiError {
    ApiError::new(
        http::StatusCode::FORBIDDEN,
        "NOT_PROVISIONED",
        format!("{email} has no sandbox account here yet; ask your admin"),
    )
}

#[cfg(test)]
pub(crate) mod testing {
    //! An Access stand-in: an RSA key made at test time (no key is ever
    //! committed), its key set, and tokens signed with it.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use jsonwebtoken::{EncodingKey, Header};

    pub const ISSUER: &str = "https://test.cloudflareaccess.com";
    pub const AUD: &str = "test-aud";

    #[derive(Debug)]
    pub struct Signer {
        pub kid: String,
        key: EncodingKey,
        pub jwks: JwkSet,
    }

    /// Minimal DER reading: the two INTEGERs of a PKCS#1 RSAPublicKey.
    fn n_and_e(pkcs1: &[u8]) -> (Vec<u8>, Vec<u8>) {
        fn len(d: &[u8], i: &mut usize) -> usize {
            let b = d[*i] as usize;
            *i += 1;
            if b < 0x80 {
                return b;
            }
            let mut l = 0;
            for _ in 0..(b & 0x7f) {
                l = (l << 8) | d[*i] as usize;
                *i += 1;
            }
            l
        }
        fn int(d: &[u8], i: &mut usize) -> Vec<u8> {
            assert_eq!(d[*i], 0x02);
            *i += 1;
            let l = len(d, i);
            let mut v = d[*i..*i + l].to_vec();
            *i += l;
            while v.first() == Some(&0) {
                v.remove(0);
            }
            v
        }
        let mut i = 0;
        assert_eq!(pkcs1[i], 0x30);
        i += 1;
        len(pkcs1, &mut i);
        let n = int(pkcs1, &mut i);
        let e = int(pkcs1, &mut i);
        (n, e)
    }

    impl Signer {
        pub fn new(kid: &str) -> Self {
            use base64::Engine as _;
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
            let key = EncodingKey::from_rsa_pem(kp.serialize_pem().as_bytes()).unwrap();
            let (n, e) = n_and_e(kp.public_key_raw());
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [{
                "kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
                "n": b64(&n), "e": b64(&e),
            }]}))
            .unwrap();
            Self {
                kid: kid.into(),
                key,
                jwks,
            }
        }

        /// A token for `email`, valid from `nbf` to `exp` (unix seconds).
        pub fn token_with(&self, claims: serde_json::Value) -> String {
            let mut h = Header::new(Algorithm::RS256);
            h.kid = Some(self.kid.clone());
            jsonwebtoken::encode(&h, &claims, &self.key).unwrap()
        }

        pub fn token(&self, email: &str) -> String {
            let now = now();
            self.token_with(serde_json::json!({
                "aud": [AUD], "iss": ISSUER, "email": email, "sub": "id",
                "iat": now, "nbf": now - 5, "exp": now + 300, "type": "app",
            }))
        }
    }

    pub fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Keys from memory, counting fetches; `down` makes fetches fail.
    #[derive(Debug)]
    pub struct MemKeys {
        pub set: std::sync::Mutex<JwkSet>,
        pub fetches: std::sync::atomic::AtomicUsize,
        pub down: std::sync::atomic::AtomicBool,
    }

    impl MemKeys {
        pub fn new(set: JwkSet) -> Self {
            Self {
                set: std::sync::Mutex::new(set),
                fetches: 0.into(),
                down: false.into(),
            }
        }
    }

    #[async_trait]
    impl KeySource for MemKeys {
        async fn fetch(&self) -> Result<JwkSet, crate::keys::KeyError> {
            use std::sync::atomic::Ordering::SeqCst;
            self.fetches.fetch_add(1, SeqCst);
            if self.down.load(SeqCst) {
                return Err(crate::keys::KeyError::Fetch {
                    url: "mem".into(),
                    why: "down".into(),
                });
            }
            Ok(self.set.lock().unwrap().clone())
        }
    }

    pub fn app() -> AccessApp {
        AccessApp {
            issuer: ISSUER.into(),
            audience: AUD.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::testing::*;
    use super::*;
    use crate::store::Quota;
    use std::sync::atomic::Ordering;

    fn headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(HEADER, token.parse().unwrap());
        h
    }

    fn access(signer: &Signer) -> (CfAccess, Arc<MemKeys>) {
        let store = Arc::new(Store::memory().unwrap());
        store
            .add(1, "pat@example.com", 1201, Quota::default(), 0)
            .unwrap();
        store
            .add(2, "sam@example.com", 1202, Quota::default(), 0)
            .unwrap();
        store.set_state(2, TenantState::Suspended).unwrap();
        let keys = Arc::new(MemKeys::new(signer.jwks.clone()));
        #[derive(Debug)]
        struct Shared(Arc<MemKeys>);
        #[async_trait]
        impl KeySource for Shared {
            async fn fetch(&self) -> Result<JwkSet, crate::keys::KeyError> {
                self.0.fetch().await
            }
        }
        (
            CfAccess::new(
                app(),
                Box::new(Shared(keys.clone())),
                store,
                ["Admin@Example.com".to_owned()],
            ),
            keys,
        )
    }

    #[tokio::test]
    async fn a_valid_token_maps_to_its_tenant() {
        let s = Signer::new("k1");
        let (a, _) = access(&s);
        let p = a
            .authenticate(&headers(&s.token("PAT@example.com")))
            .await
            .unwrap();
        assert_eq!(p.email.as_deref(), Some("pat@example.com"));
        assert_eq!(p.tenant.as_deref(), Some("t1"));
        assert!(!p.admin && !p.suspended);

        let p = a
            .authenticate(&headers(&s.token("sam@example.com")))
            .await
            .unwrap();
        assert!(p.suspended);
    }

    #[tokio::test]
    async fn no_tenant_is_refused_unless_admin() {
        let s = Signer::new("k1");
        let (a, _) = access(&s);
        let e = a
            .authenticate(&headers(&s.token("nobody@example.com")))
            .await
            .unwrap_err();
        assert_eq!((e.status.as_u16(), e.code), (403, "NOT_PROVISIONED"));
        let p = a
            .authenticate(&headers(&s.token("admin@example.com")))
            .await
            .unwrap();
        assert!(p.admin);
        assert_eq!(p.tenant, None);
    }

    #[tokio::test]
    async fn bad_tokens_are_refused() {
        let s = Signer::new("k1");
        let (a, _) = access(&s);
        let now = now();
        let claims = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut c = serde_json::json!({
                "aud": [AUD], "iss": ISSUER, "email": "pat@example.com",
                "iat": now, "nbf": now - 5, "exp": now + 300,
            });
            f(&mut c);
            c
        };
        let cases: Vec<(&str, String)> = vec![
            (
                "expired",
                s.token_with(claims(&|c| c["exp"] = (now - 600).into())),
            ),
            (
                "not yet valid",
                s.token_with(claims(&|c| c["nbf"] = (now + 600).into())),
            ),
            (
                "wrong aud",
                s.token_with(claims(&|c| c["aud"] = serde_json::json!(["other"]))),
            ),
            (
                "wrong iss",
                s.token_with(claims(&|c| c["iss"] = "https://evil.example".into())),
            ),
            (
                "no email",
                s.token_with(claims(&|c| {
                    c.as_object_mut().unwrap().remove("email");
                })),
            ),
            ("other key", Signer::new("k1").token("pat@example.com")),
            ("garbage", "not.a.token".into()),
        ];
        for (why, token) in cases {
            let e = a.authenticate(&headers(&token)).await.unwrap_err();
            assert_eq!(e.status.as_u16(), 401, "{why}");
        }
        // Tampered: the payload changed after signing.
        let t = s.token("pat@example.com");
        let mut parts: Vec<&str> = t.split('.').collect();
        use base64::Engine as _;
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&claims(&|c| c["email"] = "admin@example.com".into())).unwrap(),
        );
        parts[1] = &forged;
        let e = a
            .authenticate(&headers(&parts.join(".")))
            .await
            .unwrap_err();
        assert_eq!(e.status.as_u16(), 401);
        // No header at all.
        let e = a.authenticate(&HeaderMap::new()).await.unwrap_err();
        assert_eq!(e.status.as_u16(), 401);
    }

    #[tokio::test]
    async fn an_unknown_key_id_refreshes_the_keys_but_not_every_time() {
        let s1 = Signer::new("k1");
        let (a, keys) = access(&s1);
        a.refresh().await.unwrap();
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 1);

        // Access rotates: k2 appears; the first token with it refreshes.
        // (The last refresh was just now, so wait out MIN_REFRESH by
        // pretending the keys are older.)
        let s2 = Signer::new("k2");
        *keys.set.lock().unwrap() = s2.jwks.clone();
        {
            let mut k = a.keys.write().await;
            k.fetched = Some(Instant::now() - MIN_REFRESH);
            k.attempted = k.fetched;
        }
        let p = a.authenticate(&headers(&s2.token("pat@example.com"))).await;
        assert!(p.is_ok());
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 2);

        // Forged key ids right after do not fetch again.
        for i in 0..5 {
            let mut f = Signer::new(&format!("forged{i}"));
            f.kid = format!("forged{i}");
            assert!(
                a.authenticate(&headers(&f.token("pat@example.com")))
                    .await
                    .is_err()
            );
        }
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 2);
        // And k1, retired, is no longer accepted.
        assert!(
            a.authenticate(&headers(&s1.token("pat@example.com")))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_outage_of_the_certs_url_is_ridden_out_then_fails_closed() {
        let s = Signer::new("k1");
        let (a, keys) = access(&s);
        a.refresh().await.unwrap();
        keys.down.store(true, Ordering::SeqCst);
        async fn ok(a: &CfAccess, s: &Signer) -> bool {
            a.authenticate(&headers(&s.token("pat@example.com")))
                .await
                .is_ok()
        }
        let age = |a: &CfAccess, d: Duration| {
            let mut k = a.keys.try_write().unwrap();
            k.fetched = Some(Instant::now() - d);
            k.attempted = k.fetched;
        };

        // Due for a refresh that fails: the known key still works, and the
        // failing URL is tried once, not once per request.
        age(&a, MAX_AGE);
        for _ in 0..5 {
            assert!(ok(&a, &s).await);
        }
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 2);

        // Too old to trust: refused, still without hammering the URL.
        age(&a, MAX_STALE);
        for _ in 0..5 {
            assert!(!ok(&a, &s).await);
        }
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 3);

        // Back up: the next due refresh restores sign-in.
        keys.down.store(false, Ordering::SeqCst);
        age(&a, MAX_STALE);
        assert!(ok(&a, &s).await);
        assert_eq!(keys.fetches.load(Ordering::SeqCst), 4);
    }
}
