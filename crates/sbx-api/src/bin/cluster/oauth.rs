//! Offline verification for one operator, a CLI and an optional web client.
//! Requests cannot select an issuer, algorithm, key source or tenant.
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::PathBuf,
};

use anyhow::{Result, ensure};
use http::{HeaderMap, Uri, header};
use jsonwebtoken::{
    Algorithm, DecodingKey, DecodingKeyKind, Header, Validation, decode, decode_header,
    get_current_timestamp,
};
use serde::Deserialize;

const MAX_LIFETIME: u64 = 300;
pub(super) const WEB_MARKER: &str = "x-sbx-web";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    issuer: String,
    audience: String,
    operator_subject: String,
    client_id: String,
    #[serde(default, deserialize_with = "present")]
    web_client_id: Option<String>,
    jwks: KeySet,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeySet {
    keys: Vec<PublicKey>,
}

// A closed subset of JWK. Reject private fields and ambiguous key uses.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    kid: String,
    kty: String,
    alg: String,
    r#use: String,
    n: String,
    e: String,
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic())
}

// Only a missing field defaults to None. Explicit null must fail decoding.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn manage_scope<'a>(items: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = HashSet::new();
    for item in items {
        if !identifier(item) || item.contains(['"', '\\']) || !seen.insert(item) {
            return false;
        }
    }
    seen.contains("sbx:manage")
}

impl PublicKey {
    fn decoding_key(&self) -> Result<DecodingKey> {
        ensure!(
            identifier(&self.kid)
                && self.kty == "RSA"
                && self.alg == "RS256"
                && self.r#use == "sig"
                && self.e == "AQAB",
            "invalid OAuth signing key"
        );
        let key = DecodingKey::from_rsa_components(&self.n, &self.e)?;
        ensure!(
            matches!(key.kind(), DecodingKeyKind::RsaModulusExponent { n, .. }
                if matches!(n.len(), 256 | 384 | 512) && n[0] >= 128 && n[n.len()-1] & 1 == 1),
            "invalid OAuth signing modulus"
        );
        Ok(key)
    }
}

#[derive(Deserialize)]
struct Claims {
    // The library checks iss, aud and sub against the required pins. Restrict
    // issuer to a string and audience to this resource alone.
    #[serde(rename = "iss")]
    _issuer: String,
    aud: serde_json::Value,
    client_id: String,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "present")]
    token_use: Option<String>,
    // Decode both fields directly so Serde rejects repeated JSON keys.
    #[serde(default, deserialize_with = "present")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "present")]
    scp: Option<Vec<String>>,
    iat: u64,
    exp: u64,
    #[serde(default)]
    nbf: u64,
}

impl Claims {
    fn grants_manage(&self) -> bool {
        match (&self.scope, &self.scp) {
            (Some(scope), None) => manage_scope(scope.split(' ')),
            // Authelia emits one complete scope token per array element.
            (None, Some(scp)) => manage_scope(scp.iter().map(String::as_str)),
            _ => false,
        }
    }
}

pub(super) struct Verifier {
    path: PathBuf,
    original: Vec<u8>,
    keys: HashMap<String, DecodingKey>,
    client_id: String,
    web_client_id: Option<String>,
    validation: Validation,
}

impl Verifier {
    pub(super) fn load(path: PathBuf) -> Result<Option<Self>> {
        // A broken projected symlink is a configuration error, not opt-out.
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let meta = fs::metadata(&path)?;
        ensure!(
            meta.is_file() && meta.len() <= 65536,
            "invalid oauth.json file"
        );
        let original = fs::read(&path)?;
        let config: Config = serde_json::from_slice(&original)
            .map_err(|_| anyhow::anyhow!("invalid oauth.json schema"))?;
        let issuer: Uri = config.issuer.parse()?;
        ensure!(
            identifier(&config.issuer)
                && issuer.scheme_str() == Some("https")
                && issuer.host().is_some_and(|h| !h.is_empty())
                && !config.issuer.contains(['@', '?', '#'])
                && identifier(&config.audience)
                && identifier(&config.operator_subject)
                && identifier(&config.client_id)
                && config.audience != config.client_id
                && config.web_client_id.as_ref().is_none_or(|web| {
                    identifier(web) && web != &config.client_id && web != &config.audience
                }),
            "invalid OAuth identity settings"
        );
        let mut keys = HashMap::new();
        ensure!(!config.jwks.keys.is_empty(), "empty OAuth key set");
        for jwk in config.jwks.keys {
            let key = jwk.decoding_key()?;
            ensure!(
                keys.insert(jwk.kid, key).is_none(),
                "duplicate OAuth key id"
            );
        }
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        validation.set_issuer(&[config.issuer]);
        validation.set_audience(&[config.audience]);
        validation.sub = Some(config.operator_subject);
        Ok(Some(Self {
            path,
            original,
            keys,
            client_id: config.client_id,
            web_client_id: config.web_client_id,
            validation,
        }))
    }

    pub(super) async fn accepts(&self, headers: &HeaderMap) -> bool {
        self.expiry(headers).is_some()
            && tokio::fs::read(&self.path)
                .await
                .is_ok_and(|v| v == self.original)
    }

    pub(super) fn expiry(&self, headers: &HeaderMap) -> Option<u64> {
        // The proxy must overwrite the marker and Authorization. The marker
        // selects a required signed client_id, never an identity by itself.
        let client_id: &str = if headers.contains_key(WEB_MARKER) {
            let web = self.web_client_id.as_ref()?;
            if !headers.get_all(WEB_MARKER).iter().eq(["1"]) {
                return None;
            }
            web
        } else {
            &self.client_id
        };
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (scheme, token) = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || token.len() > 8192 {
            return None;
        }
        let header = decode_header(token).ok()?;
        let key = self.keys.get(header.kid.as_ref()?)?;
        // Accept only this JOSE profile, including on the recheck path.
        let expected = Header {
            typ: header.typ.clone(),
            kid: header.kid.clone(),
            ..Header::new(Algorithm::RS256)
        };
        if !matches!(header.typ.as_deref(), Some("at+jwt" | "application/at+jwt"))
            || header != expected
        {
            return None;
        }
        let c = decode::<Claims>(token, key, &self.validation).ok()?.claims;
        let now = get_current_timestamp();
        ((c.aud.is_string() || c.aud.as_array().is_some_and(|a| a.len() == 1))
            && c.client_id == client_id
            && c.azp.as_deref().is_none_or(|azp| azp == client_id)
            && c.token_use.as_deref().is_none_or(|v| v == "access")
            && c.iat <= now
            && c.nbf <= now
            && now < c.exp
            && c.exp - c.iat <= MAX_LIFETIME
            && c.grants_manage())
        .then_some(c.exp)
    }
}
