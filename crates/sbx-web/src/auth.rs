//! Who is asking. Every API request is resolved to a [`Principal`] by an
//! [`Authenticator`]: [`LocalToken`] for `sbx web`, Cloudflare Access when
//! hosted (in `sbx-api`).

use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use http::HeaderMap;
use http::header::COOKIE;
use subtle::ConstantTimeEq;

use crate::error::ApiError;

/// The session cookie's name.
pub const SESSION_COOKIE: &str = "sbx_session";

/// The person (or, locally, the user) behind a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Stable id for logs and audit: `local`, or the verified email.
    pub id: String,
    /// The verified email, when hosted.
    pub email: Option<String>,
    /// The tenant this principal acts in, when hosted.
    pub tenant: Option<String>,
    /// May use the admin pages (hosted only).
    pub admin: bool,
    /// Its tenant is suspended: every call but `/me` is refused.
    pub suspended: bool,
}

impl Principal {
    /// The one principal of a local `sbx web`: the user running it.
    pub fn local() -> Self {
        Self {
            id: "local".into(),
            email: None,
            tenant: None,
            admin: false,
            suspended: false,
        }
    }
}

/// Resolves a request's headers to a principal.
#[async_trait]
pub trait Authenticator: Send + Sync + std::fmt::Debug {
    /// The principal, or `401` (or `403`) with what to do about it.
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, ApiError>;

    /// Absolute expiry of the authenticated credential, when known. Long
    /// polls use this to cancel even a stalled broker call before expiry.
    fn stream_expiry(&self, _headers: &HeaderMap) -> Option<std::time::SystemTime> {
        None
    }

    /// Trades a launch token for a new session id, if this authenticator
    /// has sessions of its own (only [`LocalToken`] does).
    fn exchange(&self, _token: &str) -> Option<String> {
        None
    }

    /// Whether session cookies must be marked `Secure` (served over HTTPS).
    fn secure_cookies(&self) -> bool {
        false
    }
}

/// `n` random bytes from the OS, hex-encoded.
pub fn random_hex(n: usize) -> Result<String, getrandom::Error> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf)?;
    Ok(hex::encode(buf))
}

/// Constant-time equality of two strings of possibly different lengths.
fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// The value of cookie `name`, if the request carries it.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The `Set-Cookie` value for a new session.
pub fn session_cookie(id: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict{secure}")
}

/// Local `sbx web`: a 256-bit launch token, handed to the browser in the URL
/// fragment (never sent to a server, never in a log), traded once per tab
/// for a session cookie. Only the user who started `sbx web` sees the token.
pub struct LocalToken {
    token: String,
    /// Live session ids, newest last. Bounded: the oldest is forgotten.
    sessions: Mutex<VecDeque<String>>,
}

impl std::fmt::Debug for LocalToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalToken").finish_non_exhaustive()
    }
}

/// Most sessions kept at once (browser tabs that traded the token).
const MAX_SESSIONS: usize = 64;

impl LocalToken {
    /// A fresh token from the OS random source.
    pub fn generate() -> Result<Self, getrandom::Error> {
        Ok(Self::with_token(random_hex(32)?))
    }

    /// A known token (tests).
    pub fn with_token(token: String) -> Self {
        Self {
            token,
            sessions: Mutex::new(VecDeque::new()),
        }
    }

    /// The launch token, for the URL `sbx web` opens.
    pub fn token(&self) -> &str {
        &self.token
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, VecDeque<String>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl Authenticator for LocalToken {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, ApiError> {
        let Some(presented) = cookie(headers, SESSION_COOKIE) else {
            return Err(ApiError::unauthenticated(
                "no session: open the link `sbx web` printed",
            ));
        };
        // Compare against every session so timing says nothing about which.
        let known = self
            .sessions()
            .iter()
            .fold(false, |hit, s| hit | ct_eq(s, presented));
        if known {
            Ok(Principal::local())
        } else {
            Err(ApiError::unauthenticated(
                "this session has ended: run `sbx web` again",
            ))
        }
    }

    fn exchange(&self, token: &str) -> Option<String> {
        if !ct_eq(&self.token, token) {
            return None;
        }
        let id = random_hex(32).ok()?;
        let mut s = self.sessions();
        if s.len() >= MAX_SESSIONS {
            s.pop_front();
        }
        s.push_back(id.clone());
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use http::HeaderValue;

    fn with_cookie(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_str(v).unwrap());
        h
    }

    #[tokio::test]
    async fn only_the_launch_token_buys_a_session() {
        let auth = LocalToken::with_token("a".repeat(64));
        assert!(auth.exchange(&"b".repeat(64)).is_none());
        assert!(auth.exchange("a").is_none());
        let id = auth.exchange(&"a".repeat(64)).unwrap();
        assert_eq!(id.len(), 64);

        let ok = auth
            .authenticate(&with_cookie(&format!("x=1; {SESSION_COOKIE}={id}")))
            .await;
        assert_eq!(ok.unwrap(), Principal::local());
        let bad = auth
            .authenticate(&with_cookie(&format!(
                "{SESSION_COOKIE}={}",
                "f".repeat(64)
            )))
            .await;
        assert_eq!(bad.unwrap_err().status.as_u16(), 401);
        assert_eq!(
            auth.authenticate(&HeaderMap::new())
                .await
                .unwrap_err()
                .status
                .as_u16(),
            401
        );
    }

    #[tokio::test]
    async fn old_sessions_are_forgotten_beyond_the_cap() {
        let auth = LocalToken::with_token("t".into());
        let first = auth.exchange("t").unwrap();
        for _ in 0..MAX_SESSIONS {
            auth.exchange("t").unwrap();
        }
        let r = auth
            .authenticate(&with_cookie(&format!("{SESSION_COOKIE}={first}")))
            .await;
        assert!(r.is_err());
    }

    #[test]
    fn the_session_cookie_is_http_only_and_strict() {
        let c = session_cookie("abc", false);
        assert_eq!(c, "sbx_session=abc; Path=/; HttpOnly; SameSite=Strict");
        assert!(session_cookie("abc", true).ends_with("; Secure"));
    }

    #[test]
    fn generated_tokens_are_256_bits_and_differ() {
        let a = LocalToken::generate().unwrap();
        let b = LocalToken::generate().unwrap();
        assert_eq!(a.token().len(), 64);
        assert_ne!(a.token(), b.token());
    }
}
