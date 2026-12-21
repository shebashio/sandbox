//! Checks every request passes before anything else sees it, and the
//! headers every response carries.
//!
//! - **Host**: only the names the server was started for. A page on another
//!   site that rebinds its DNS name to 127.0.0.1 still sends its own name,
//!   so it is refused (DNS rebinding).
//! - **CSRF**: every request that changes something must carry
//!   `X-SBX-Request: 1`. A cross-site form cannot set a header, and a
//!   cross-site script that tries needs a CORS preflight this server never
//!   answers. An `Origin`, when sent, must be ours.
//! - **WebSocket**: browsers always send `Origin` on the upgrade, and it
//!   must be ours (cross-site WebSocket hijacking).
//! - **Headers**: a strict CSP, no framing, no sniffing, no referrer, and
//!   HSTS when served over HTTPS.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method};

use crate::error::ApiError;

/// The header that marks a request as coming from the web app.
pub const CSRF_HEADER: &str = "x-sbx-request";

/// What the CSP allows: the app's own files only. Styles may be inline
/// because the terminal (xterm.js) sets them at run time; scripts may not.
pub const CSP: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
    connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
    frame-ancestors 'none'";

/// What the guard accepts.
#[derive(Debug, Clone)]
pub struct Guard {
    /// `host[:port]` names, lower case, as the `Host` header carries them.
    hosts: Vec<String>,
    /// Served over HTTPS (at the edge, when hosted): origins are `https://`
    /// only, and HSTS is sent.
    https: bool,
}

impl Guard {
    pub fn new(hosts: impl IntoIterator<Item = String>, https: bool) -> Self {
        Self {
            hosts: hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect(),
            https,
        }
    }

    /// The names a server bound to loopback `port` answers to.
    pub fn loopback(port: u16) -> Self {
        Self::new(
            [
                format!("127.0.0.1:{port}"),
                format!("localhost:{port}"),
                format!("[::1]:{port}"),
            ],
            false,
        )
    }

    pub fn https(&self) -> bool {
        self.https
    }

    fn host_ok(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| self.hosts.iter().any(|ok| ok.eq_ignore_ascii_case(h)))
    }

    fn origin_ok(&self, origin: &str) -> bool {
        let Some((scheme, host)) = origin.split_once("://") else {
            return false;
        };
        let scheme_ok = if self.https {
            scheme == "https"
        } else {
            scheme == "http" || scheme == "https"
        };
        scheme_ok && self.hosts.iter().any(|ok| ok.eq_ignore_ascii_case(host))
    }

    /// Why `req` is refused, if it is.
    pub fn check(&self, method: &Method, path: &str, headers: &HeaderMap) -> Result<(), ApiError> {
        // Probes reach health checks by address, and they reveal nothing.
        if matches!(path, "/healthz" | "/readyz") {
            return Ok(());
        }
        if !self.host_ok(headers) {
            return Err(ApiError::forbidden("unknown host"));
        }
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let origin = origins.next();
        if let Some(o) = origin
            && (origins.next().is_some() || !o.to_str().is_ok_and(|v| self.origin_ok(v)))
        {
            return Err(ApiError::forbidden("cross-origin request refused"));
        }
        let upgrade = headers
            .get(header::UPGRADE)
            .and_then(|u| u.to_str().ok())
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
        if upgrade && origin.is_none() {
            return Err(ApiError::forbidden("a WebSocket needs an Origin"));
        }
        let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        if !safe && !headers.get_all(CSRF_HEADER).iter().eq(["1"]) {
            return Err(ApiError::forbidden(format!("missing {CSRF_HEADER} header")));
        }
        Ok(())
    }

    /// Adds the security headers to `headers` (keeping any already set).
    pub fn secure(&self, path: &str, headers: &mut HeaderMap) {
        let mut set = |name: HeaderName, value: &'static str| {
            headers
                .entry(name)
                .or_insert_with(|| HeaderValue::from_static(value));
        };
        set(header::CONTENT_SECURITY_POLICY, CSP);
        set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        set(header::X_FRAME_OPTIONS, "DENY");
        set(header::REFERRER_POLICY, "no-referrer");
        set(
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        );
        set(
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        );
        set(
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        );
        if self.https {
            set(
                header::STRICT_TRANSPORT_SECURITY,
                "max-age=31536000; includeSubDomains",
            );
        }
        if path.starts_with("/api/") {
            set(header::CACHE_CONTROL, "no-store");
        }
    }
}

/// The middleware: refuse what [`Guard::check`] refuses, then secure the
/// answer.
pub async fn middleware(State(guard): State<Arc<Guard>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let mut resp = match guard.check(req.method(), &path, req.headers()) {
        Ok(()) => next.run(req).await,
        Err(e) => {
            tracing::warn!(event = "web.refused", path = %path, reason = %e.message);
            e.into_response()
        }
    };
    guard.secure(&path, resp.headers_mut());
    resp
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn only_our_host_names_are_served() {
        let g = Guard::loopback(7878);
        assert!(
            g.check(&Method::GET, "/", &headers(&[("host", "127.0.0.1:7878")]))
                .is_ok()
        );
        assert!(
            g.check(&Method::GET, "/", &headers(&[("host", "LOCALHOST:7878")]))
                .is_ok()
        );
        // DNS rebinding: an attacker's name pointing at 127.0.0.1.
        assert!(
            g.check(
                &Method::GET,
                "/",
                &headers(&[("host", "evil.example:7878")])
            )
            .is_err()
        );
        assert!(
            g.check(&Method::GET, "/", &headers(&[("host", "127.0.0.1:9999")]))
                .is_err()
        );
        assert!(g.check(&Method::GET, "/", &HeaderMap::new()).is_err());
        // Health checks are reached by address.
        assert!(g.check(&Method::GET, "/healthz", &HeaderMap::new()).is_ok());
    }

    #[test]
    fn changes_need_the_csrf_header_and_our_origin() {
        let g = Guard::loopback(1);
        let host = ("host", "127.0.0.1:1");
        let p = "/api/v1/rpc/Sandboxes/Remove";
        assert!(g.check(&Method::POST, p, &headers(&[host])).is_err());
        assert!(
            g.check(&Method::POST, p, &headers(&[host, (CSRF_HEADER, "0")]))
                .is_err()
        );
        assert!(
            g.check(&Method::POST, p, &headers(&[host, (CSRF_HEADER, "1")]))
                .is_ok()
        );
        assert!(
            g.check(
                &Method::POST,
                p,
                &headers(&[host, (CSRF_HEADER, "1"), ("origin", "http://127.0.0.1:1")])
            )
            .is_ok()
        );
        assert!(
            g.check(
                &Method::DELETE,
                p,
                &headers(&[host, (CSRF_HEADER, "1"), ("origin", "https://evil.example")])
            )
            .is_err()
        );
    }

    #[test]
    fn a_websocket_needs_our_origin() {
        let g = Guard::loopback(1);
        let host = ("host", "127.0.0.1:1");
        let up = ("upgrade", "websocket");
        let p = "/api/v1/terminal/demo";
        assert!(g.check(&Method::GET, p, &headers(&[host, up])).is_err());
        assert!(
            g.check(
                &Method::GET,
                p,
                &headers(&[host, up, ("origin", "http://evil.example")])
            )
            .is_err()
        );
        assert!(
            g.check(
                &Method::GET,
                p,
                &headers(&[host, up, ("origin", "http://127.0.0.1:1")])
            )
            .is_ok()
        );
    }

    #[test]
    fn hosted_origins_must_be_https() {
        let g = Guard::new(["sbx.shebash.dev".to_owned()], true);
        let host = ("host", "sbx.shebash.dev");
        let csrf = (CSRF_HEADER, "1");
        assert!(
            g.check(
                &Method::POST,
                "/api/x",
                &headers(&[host, csrf, ("origin", "https://sbx.shebash.dev")])
            )
            .is_ok()
        );
        assert!(
            g.check(
                &Method::POST,
                "/api/x",
                &headers(&[host, csrf, ("origin", "http://sbx.shebash.dev")])
            )
            .is_err()
        );
    }

    #[test]
    fn responses_carry_the_security_headers() {
        let mut h = HeaderMap::new();
        Guard::loopback(1).secure("/api/v1/me", &mut h);
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP);
        assert!(CSP.contains("script-src 'self';"));
        assert!(!CSP.contains("script-src 'self' 'unsafe"));
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_none());

        let mut h = HeaderMap::new();
        Guard::new(["x".to_owned()], true).secure("/", &mut h);
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_some());
        assert!(h.get(header::CACHE_CONTROL).is_none());
    }
}
