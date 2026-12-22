//! Dedicated client trust root plus a byte-for-byte leaf pin. No system
//! roots, forwarded certificate headers or session resumption.
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

#[derive(Clone)]
pub(super) struct Pinned {
    acceptor: TlsAcceptor,
    pub(super) identity: Arc<Identity>,
}

// Only the TLS acceptor can establish this request extension. A client
// without a certificate still needs to authenticate at the HTTP layer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Peer {
    Pinned,
    NoCertificate,
}

// Upgraded connections can outlive certificate expiry or rotation of the
// projected Secret. A replacement requires a fresh TLS handshake and pin.
#[derive(Debug)]
pub(super) struct Identity {
    leaf: CertificateDer<'static>,
    ca: CertificateDer<'static>,
    verifier: Arc<dyn ClientCertVerifier>,
    mount: Option<PathBuf>,
}

impl Identity {
    pub(super) async fn still_valid(&self) -> bool {
        if let Some(dir) = &self.mount {
            for (name, expected) in [("client.der", &self.leaf), ("client-ca.der", &self.ca)] {
                if !tokio::fs::read(dir.join(name))
                    .await
                    .is_ok_and(|v| v == expected.as_ref())
                {
                    return false;
                }
            }
        }
        self.verifier
            .verify_client_cert(&self.leaf, &[], UnixTime::now())
            .is_ok()
    }
}

impl Pinned {
    pub(super) fn load(dir: &Path, allow_bearer: bool) -> Result<Self> {
        let read = |name: &str| fs::read(dir.join(name)).with_context(|| format!("reading {name}"));
        Self::new(
            read("server.der")?.into(),
            read("server-key.der")?,
            read("client-ca.der")?.into(),
            read("client.der")?.into(),
            Some(dir.to_owned()),
            allow_bearer,
        )
    }

    pub(super) fn new(
        server: CertificateDer<'static>,
        key: Vec<u8>,
        ca: CertificateDer<'static>,
        leaf: CertificateDer<'static>,
        mount: Option<PathBuf>,
        allow_bearer: bool,
    ) -> Result<Self> {
        let key = PrivateKeyDer::try_from(key).map_err(anyhow::Error::msg)?;
        ensure!(
            matches!(key, PrivateKeyDer::Pkcs8(_)),
            "expected PKCS#8 server key"
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone())?;
        let mut builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        if allow_bearer {
            builder = builder.allow_unauthenticated();
        }
        let verifier = builder.build()?;
        // Catch a mismatched mount before reporting readiness. The dedicated
        // lab CA signs client.der directly. Rustls revalidates each connection.
        verifier
            .verify_client_cert(&leaf, &[], UnixTime::now())
            .context("invalid pinned client certificate")?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(vec![server], key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            identity: Arc::new(Identity {
                leaf,
                ca,
                verifier,
                mount,
            }),
        })
    }

    /// Rustls checks possession and chain validity even in optional mode.
    /// A presented certificate must always match the exact leaf.
    pub(super) async fn accept<I: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: I,
    ) -> Result<(TlsStream<I>, Peer)> {
        let stream = self.acceptor.accept(io).await?;
        let peer = match stream.get_ref().1.peer_certificates() {
            Some([leaf, ..]) if leaf == &self.identity.leaf => Peer::Pinned,
            None if !self.identity.verifier.client_auth_mandatory() => Peer::NoCertificate,
            _ => anyhow::bail!("unrecognized client certificate"),
        };
        Ok((stream, peer))
    }
}
