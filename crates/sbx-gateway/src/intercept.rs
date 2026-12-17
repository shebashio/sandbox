//! Credential injection. For a host a sandbox has a stored secret for (and
//! only on port 443), the gateway ends the guest's TLS with a certificate
//! from the sandbox's own CA, swaps the placeholder the guest sent for the
//! real secret in the request's auth headers, and sends the request on over
//! a fresh, verified TLS connection. The guest only ever holds the
//! placeholder. Every other connection is relayed without being opened.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::DuplexStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info};

use crate::tls::{Authority, OneHost};
use crate::upstream::Conn;

/// One secret a sandbox may send to a host: the guest sends `placeholder`
/// in one of `headers`, and the gateway sends `secret` in its place.
#[derive(Clone)]
pub struct Binding {
    pub service: String,
    pub placeholder: String,
    /// Lowercase header names the secret may be sent in.
    pub headers: Vec<HeaderName>,
    pub secret: String,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding")
            .field("service", &self.service)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

/// Where the gateway finds secrets. Asked on every connection and every
/// request, so a secret set, changed or removed applies at once.
pub trait Credentials: Send + Sync + fmt::Debug + 'static {
    /// The secrets `sandbox` may send to `host`. May block briefly (a
    /// keychain read); never called on the gateway's own task.
    fn bindings(&self, sandbox: &str, host: &str) -> Vec<Binding>;
}

/// What a gateway needs to inject credentials.
#[derive(Clone)]
pub struct Interception {
    pub credentials: Arc<dyn Credentials>,
    pub authority: Arc<Authority>,
    /// For the upstream side: verifies the real server.
    pub upstream_tls: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for Interception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interception")
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

/// The only port injection happens on: credentials go over HTTPS only.
pub const HTTPS_PORT: u16 = 443;

/// Headers the gateway and HTTP itself control: a secret is never put in
/// one, whatever a binding says.
const PROXY_CONTROLLED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

/// Whether a secret may be sent in `name`: any request header except the
/// ones that frame the message or steer the connection.
pub fn injectable(name: &HeaderName) -> bool {
    !PROXY_CONTROLLED.contains(&name.as_str())
}

/// One intercepted connection's context.
#[derive(Debug, Clone)]
pub(crate) struct Job {
    pub(crate) sandbox: String,
    pub(crate) host: String,
    pub(crate) interception: Interception,
    /// Services whose secret this connection carried, for its audit event.
    pub(crate) used: Arc<Mutex<BTreeSet<String>>>,
}

type Body = BoxBody<Bytes, hyper::Error>;

fn text(status: StatusCode, msg: String) -> Response<Body> {
    let mut resp = Response::new(
        Full::new(Bytes::from(msg + "\n"))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    resp
}

/// Serves one intercepted connection: `guest` is the guest's side (TLS from
/// the guest), `upstream` the connection to the real server.
pub(crate) async fn serve(guest: DuplexStream, upstream: Box<dyn Conn>, job: Job) {
    let leaf = match job.interception.authority.leaf(&job.host) {
        Ok(leaf) => leaf,
        Err(e) => {
            info!(event = "gateway.intercept", sandbox = %job.sandbox, host = %job.host, error = %e, "no certificate");
            return;
        }
    };
    let builder = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions();
    let Ok(builder) = builder else {
        return;
    };
    let mut server = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneHost {
            host: job.host.clone(),
            key: leaf,
        }));
    // HTTP/1.1 only: the guest falls back to it, and each request's
    // headers are then plain to rewrite.
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let guest = match TlsAcceptor::from(Arc::new(server)).accept(guest).await {
        Ok(tls) => tls,
        Err(e) => {
            debug!(event = "gateway.intercept", sandbox = %job.sandbox, host = %job.host, error = %e, "guest TLS failed");
            return;
        }
    };

    let sender = match connect_upstream(upstream, &job).await {
        Ok(sender) => Ok(Arc::new(AsyncMutex::new(sender))),
        Err(why) => {
            info!(event = "gateway.intercept", sandbox = %job.sandbox, host = %job.host, error = %why, "upstream TLS failed");
            Err(why)
        }
    };
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let job = job.clone();
        let sender = sender.clone();
        async move {
            Ok::<_, std::convert::Infallible>(match sender {
                Ok(sender) => forward(req, &job, &sender).await,
                Err(why) => text(
                    StatusCode::BAD_GATEWAY,
                    format!("sbx gateway: cannot reach {}: {why}", job.host),
                ),
            })
        }
    });
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(guest), service)
        .with_upgrades()
        .await
    {
        debug!(event = "gateway.intercept", error = %e, "guest connection ended");
    }
}

type Sender = hyper::client::conn::http1::SendRequest<Incoming>;

async fn connect_upstream(upstream: Box<dyn Conn>, job: &Job) -> Result<Sender, String> {
    let name = ServerName::try_from(job.host.clone()).map_err(|e| e.to_string())?;
    let mut config = (*job.interception.upstream_tls).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, upstream)
        .await
        .map_err(|e| e.to_string())?;
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            debug!(event = "gateway.intercept", error = %e, "upstream connection ended");
        }
    });
    Ok(sender)
}

async fn forward(req: Request<Incoming>, job: &Job, sender: &AsyncMutex<Sender>) -> Response<Body> {
    let (mut parts, body) = req.into_parts();
    let creds = job.interception.credentials.clone();
    let (sandbox, host) = (job.sandbox.clone(), job.host.clone());
    // A keychain read can block; keep it off the runtime's workers.
    let bindings = tokio::task::spawn_blocking(move || creds.bindings(&sandbox, &host))
        .await
        .unwrap_or_default();
    let swapped = match swap(&mut parts, &bindings) {
        Ok(swapped) => swapped,
        Err(why) => {
            info!(event = "gateway.secret", sandbox = %job.sandbox, host = %job.host, method = %parts.method, refused = %why);
            return text(StatusCode::FORBIDDEN, format!("sbx gateway: {why}"));
        }
    };
    for service in &swapped {
        info!(event = "gateway.secret", sandbox = %job.sandbox, host = %job.host, service = %service, method = %parts.method);
    }
    job.used
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .extend(swapped);

    let mut req = Request::from_parts(parts, body);
    let upgrade = req
        .headers()
        .contains_key(http::header::UPGRADE)
        .then(|| hyper::upgrade::on(&mut req));
    let mut sender = sender.lock().await;
    if let Err(e) = sender.ready().await {
        return text(
            StatusCode::BAD_GATEWAY,
            format!("sbx gateway: {} closed the connection: {e}", job.host),
        );
    }
    let mut resp = match sender.send_request(req).await {
        Ok(resp) => resp,
        Err(e) => {
            return text(
                StatusCode::BAD_GATEWAY,
                format!("sbx gateway: {}: {e}", job.host),
            );
        }
    };
    drop(sender);
    if let Some(guest_side) = upgrade
        && resp.status() == StatusCode::SWITCHING_PROTOCOLS
    {
        let up_side = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(g), Ok(u)) = (guest_side.await, up_side.await) {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(g), &mut TokioIo::new(u)).await;
            }
        });
    }
    resp.map(BodyExt::boxed)
}

/// Puts each binding's secret in place of its placeholder, in the headers
/// it is bound to (a `Basic` authorization is decoded for this). A
/// placeholder anywhere else (another header, or the URL) is refused, so a
/// secret is never sent where it was not meant to go. Returns the services
/// swapped in.
pub fn swap(parts: &mut http::request::Parts, bindings: &[Binding]) -> Result<Vec<String>, String> {
    let mut swapped = Vec::new();
    for b in bindings {
        if b.placeholder.is_empty() {
            continue;
        }
        let needle = b.placeholder.as_bytes();
        if contains(parts.uri.to_string().as_bytes(), needle) {
            return Err(format!(
                "the {} placeholder is in the URL; it is only replaced in the {} header",
                b.service,
                names(&b.headers)
            ));
        }
        let mut hit = false;
        for (name, value) in &mut parts.headers {
            let bound = b.headers.contains(name) && injectable(name);
            let bytes = value.as_bytes();
            if contains(bytes, needle) {
                if !bound {
                    return Err(format!(
                        "the {} placeholder is in the {name} header; it is only replaced in the {} header",
                        b.service,
                        names(&b.headers)
                    ));
                }
                *value = header(&replace(bytes, needle, b.secret.as_bytes()))?;
                hit = true;
            } else if bound
                && name == AUTHORIZATION
                && let Some(new) = basic(bytes, needle, &b.secret)
            {
                *value = header(&new)?;
                hit = true;
            }
        }
        if hit {
            swapped.push(b.service.clone());
        }
    }
    Ok(swapped)
}

fn names(headers: &[HeaderName]) -> String {
    headers
        .iter()
        .map(HeaderName::as_str)
        .collect::<Vec<_>>()
        .join(" or ")
}

fn header(bytes: &[u8]) -> Result<HeaderValue, String> {
    let mut v = HeaderValue::from_bytes(bytes)
        .map_err(|_| "the stored secret is not a valid header value".to_owned())?;
    v.set_sensitive(true);
    Ok(v)
}

/// `Basic base64(user:pass)` with the placeholder inside, re-encoded with
/// the secret.
fn basic(value: &[u8], needle: &[u8], secret: &str) -> Option<Vec<u8>> {
    let (scheme, rest) = value.split_at(value.iter().position(|&c| c == b' ')?);
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let decoded = BASE64.decode(rest.trim_ascii()).ok()?;
    if !contains(&decoded, needle) {
        return None;
    }
    let swapped = replace(&decoded, needle, secret.as_bytes());
    Some(format!("Basic {}", BASE64.encode(swapped)).into_bytes())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn replace(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len() + with.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn binding(service: &str, placeholder: &str, headers: &[&str], secret: &str) -> Binding {
        Binding {
            service: service.into(),
            placeholder: placeholder.into(),
            headers: headers
                .iter()
                .map(|h| HeaderName::from_bytes(h.as_bytes()).unwrap())
                .collect(),
            secret: secret.into(),
        }
    }

    fn parts(uri: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut b = Request::builder().uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn swaps_the_bound_header_only() {
        let b = [binding(
            "anthropic",
            "sbx-ph-anthropic",
            &["x-api-key", "authorization"],
            "sk-real",
        )];
        let mut p = parts(
            "/v1/messages",
            &[("x-api-key", "sbx-ph-anthropic"), ("user-agent", "claude")],
        );
        assert_eq!(swap(&mut p, &b).unwrap(), ["anthropic"]);
        assert_eq!(p.headers["x-api-key"], "sk-real");
        assert!(p.headers["x-api-key"].is_sensitive());
        assert_eq!(p.headers["user-agent"], "claude");

        let mut p = parts("/", &[("authorization", "Bearer sbx-ph-anthropic")]);
        assert_eq!(swap(&mut p, &b).unwrap(), ["anthropic"]);
        assert_eq!(p.headers["authorization"], "Bearer sk-real");
    }

    #[test]
    fn nothing_to_swap_is_not_an_error() {
        let b = [binding(
            "openai",
            "sbx-ph-openai",
            &["authorization"],
            "sk-real",
        )];
        let mut p = parts("/", &[("authorization", "Bearer something-else")]);
        assert!(swap(&mut p, &b).unwrap().is_empty());
        assert_eq!(p.headers["authorization"], "Bearer something-else");
    }

    #[test]
    fn basic_auth_is_decoded() {
        let b = [binding(
            "github",
            "gho_placeholder000",
            &["authorization"],
            "gho_real",
        )];
        let creds = BASE64.encode("x-access-token:gho_placeholder000");
        let mut p = parts(
            "/repo.git/info/refs",
            &[("authorization", &format!("Basic {creds}"))],
        );
        assert_eq!(swap(&mut p, &b).unwrap(), ["github"]);
        let want = format!("Basic {}", BASE64.encode("x-access-token:gho_real"));
        assert_eq!(p.headers["authorization"], want.as_str());
    }

    #[test]
    fn placeholder_elsewhere_is_refused() {
        let b = [binding(
            "openai",
            "sbx-ph-openai",
            &["authorization"],
            "sk-real",
        )];
        let mut p = parts("/", &[("x-debug", "sbx-ph-openai")]);
        let err = swap(&mut p, &b).unwrap_err();
        assert!(err.contains("x-debug"), "{err}");
        let mut p = parts("/v1?key=sbx-ph-openai", &[]);
        assert!(swap(&mut p, &b).unwrap_err().contains("URL"));
    }

    #[test]
    fn a_bad_secret_is_not_sent() {
        let b = [binding(
            "openai",
            "sbx-ph-openai",
            &["authorization"],
            "bad\nvalue",
        )];
        let mut p = parts("/", &[("authorization", "Bearer sbx-ph-openai")]);
        assert!(swap(&mut p, &b).is_err());
    }

    #[test]
    fn proxy_controlled_headers_are_never_bound() {
        assert!(!injectable(&http::header::HOST));
        assert!(!injectable(&http::header::CONTENT_LENGTH));
        assert!(injectable(&AUTHORIZATION));
        assert!(injectable(&HeaderName::from_static("x-api-key")));
        // Even a binding that names one does not open it.
        let b = [binding("custom:X", "sbx-cs-0123", &["host"], "real-value")];
        let mut p = parts("/", &[("host", "sbx-cs-0123.example.com")]);
        let err = swap(&mut p, &b).unwrap_err();
        assert!(err.contains("host header"), "{err}");
        assert_eq!(p.headers["host"], "sbx-cs-0123.example.com");
    }

    #[test]
    fn replace_every_occurrence() {
        assert_eq!(replace(b"a-PH-b-PH", b"PH", b"x"), b"a-x-b-x");
        assert!(!contains(b"abc", b""));
    }
}
