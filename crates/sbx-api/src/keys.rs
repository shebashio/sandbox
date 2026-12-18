//! Where Access's signing keys come from: the team's certs URL over HTTPS
//! (verified with the host's trust store), or, for tests only, a file.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use jsonwebtoken::jwk::JwkSet;

/// The most a key set may be. Access's is a few KiB.
const MAX_BYTES: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("fetching {url}: {why}")]
    Fetch { url: String, why: String },
    #[error("reading the key set: {0}")]
    Parse(String),
}

/// A source of the key set.
#[async_trait]
pub trait KeySource: Send + Sync + std::fmt::Debug {
    async fn fetch(&self) -> Result<JwkSet, KeyError>;
}

/// `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`.
#[derive(Debug)]
pub struct HttpsKeys {
    url: http::Uri,
    tls: Arc<rustls::ClientConfig>,
}

impl HttpsKeys {
    pub fn new(url: &str) -> anyhow::Result<Self> {
        use rustls_platform_verifier::BuilderVerifierExt as _;
        let url: http::Uri = url.parse()?;
        anyhow::ensure!(url.scheme_str() == Some("https"), "{url} is not https");
        anyhow::ensure!(url.host().is_some(), "{url} has no host");
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
        Ok(Self {
            url,
            tls: Arc::new(tls),
        })
    }

    async fn get(&self) -> Result<Bytes, String> {
        let host = self.url.host().ok_or("no host")?.to_owned();
        let port = self.url.port_u16().unwrap_or(443);
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        let name =
            rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let path = self
            .url
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        let req = http::Request::get(path)
            .header(http::header::HOST, host)
            .header(http::header::ACCEPT, "application/json")
            .header(http::header::USER_AGENT, "sbx-api")
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let resp = send.send_request(req).await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        Ok(Limited::new(resp.into_body(), MAX_BYTES)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes())
    }
}

#[async_trait]
impl KeySource for HttpsKeys {
    async fn fetch(&self) -> Result<JwkSet, KeyError> {
        let body = tokio::time::timeout(TIMEOUT, self.get())
            .await
            .map_err(|_| "timed out".to_owned())
            .and_then(|r| r)
            .map_err(|why| KeyError::Fetch {
                url: self.url.to_string(),
                why,
            })?;
        serde_json::from_slice(&body).map_err(|e| KeyError::Parse(e.to_string()))
    }
}

/// A key set in a file: `--insecure-test-issuer` only.
#[derive(Debug)]
pub struct FileKeys(pub PathBuf);

#[async_trait]
impl KeySource for FileKeys {
    async fn fetch(&self) -> Result<JwkSet, KeyError> {
        let body = tokio::fs::read(&self.0)
            .await
            .map_err(|e| KeyError::Fetch {
                url: self.0.display().to_string(),
                why: e.to_string(),
            })?;
        serde_json::from_slice(&body).map_err(|e| KeyError::Parse(e.to_string()))
    }
}
