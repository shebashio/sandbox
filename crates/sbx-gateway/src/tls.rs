//! A sandbox's own certificate authority, used only for the hosts it has a
//! stored secret for. The guest trusts the CA; its key never leaves the
//! host.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, date_time_ymd,
};
use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// How long a CA certificate is valid for.
const CA_DAYS: i64 = 3650;
/// How long a host certificate is valid for, and how long one is reused.
const LEAF_DAYS: i64 = 30;
const LEAF_REUSE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("TLS: {0}")]
    Rustls(#[from] rustls::Error),
}

/// The one crypto provider TLS uses here.
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A CA certificate and its key, in PEM, as stored with the sandbox.
#[derive(Clone)]
pub struct CaPem {
    pub cert: String,
    pub key: String,
}

impl fmt::Debug for CaPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaPem").finish_non_exhaustive()
    }
}

/// The CA's subject. Signing rebuilds the issuer from this and the stored
/// key, so it must not change for a CA that exists.
fn ca_params(sandbox: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "SHE BASH Sandbox");
    dn.push(DnType::CommonName, format!("sbx sandbox {sandbox} CA"));
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// Makes a new CA for `sandbox` (ECDSA P-256).
pub fn generate_ca(sandbox: &str) -> Result<CaPem, TlsError> {
    let key = KeyPair::generate()?;
    let mut params = ca_params(sandbox);
    validity(&mut params, CA_DAYS);
    let cert = params.self_signed(&key)?;
    Ok(CaPem {
        cert: cert.pem(),
        key: key.serialize_pem(),
    })
}

/// Issues certificates for the hosts a sandbox's secrets go to.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    leaves: Mutex<HashMap<String, (Instant, Arc<CertifiedKey>)>>,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority").finish_non_exhaustive()
    }
}

impl Authority {
    /// Loads a sandbox's CA as [`generate_ca`] made it.
    pub fn new(sandbox: &str, ca: &CaPem) -> Result<Self, TlsError> {
        let key = KeyPair::from_pem(&ca.key)?;
        Ok(Self {
            issuer: Issuer::new(ca_params(sandbox), key),
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// A certificate for `host`, reused for a day.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let mut leaves = self.leaves.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((made, key)) = leaves.get(host)
            && made.elapsed() < LEAF_REUSE
        {
            return Ok(key.clone());
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_owned());
        validity(&mut params, LEAF_DAYS);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = any_ecdsa_type(&der)?;
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert.der().to_vec())],
            signer,
        ));
        leaves.insert(host.to_owned(), (Instant::now(), certified.clone()));
        Ok(certified)
    }
}

/// Serves one host's certificate, and nothing for any other name.
#[derive(Debug)]
pub(crate) struct OneHost {
    pub(crate) host: String,
    pub(crate) key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for OneHost {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match hello.server_name() {
            None => Some(self.key.clone()),
            Some(name) if name.eq_ignore_ascii_case(&self.host) => Some(self.key.clone()),
            Some(_) => None,
        }
    }
}

fn days_since_epoch(t: SystemTime) -> i64 {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    i64::try_from(secs / 86_400).unwrap_or(0)
}

/// A day number as (year, month, day), by Howard Hinnant's civil-from-days.
fn civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        i32::try_from(year).unwrap_or(9999),
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}

/// Sets a certificate's validity: from yesterday for `days` days (midnight
/// UTC), so a guest clock a little behind still accepts it.
fn validity(params: &mut CertificateParams, days: i64) {
    let today = days_since_epoch(SystemTime::now());
    let (y, m, d) = civil(today - 1);
    params.not_before = date_time_ymd(y, m, d);
    let (y, m, d) = civil(today + days);
    params.not_after = date_time_ymd(y, m, d);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(11_016), (2000, 2, 29));
        assert_eq!(civil(20_803), (2026, 12, 16));
    }

    #[test]
    fn leaves_chain_to_the_stored_ca() {
        use rustls::client::danger::ServerCertVerifier as _;
        let ca = generate_ca("abc").unwrap();
        let auth = Authority::new("abc", &ca).unwrap();
        let leaf = auth.leaf("api.example.com").unwrap();
        // Reused within the day.
        assert!(Arc::ptr_eq(&leaf, &auth.leaf("api.example.com").unwrap()));

        let mut roots = rustls::RootCertStore::empty();
        let (_, der) = rustls::pki_types::pem::PemObject::from_pem_slice(ca.cert.as_bytes())
            .map(|d: CertificateDer<'static>| ((), d))
            .unwrap();
        roots.add(der).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .unwrap();
        let name = rustls::pki_types::ServerName::try_from("api.example.com").unwrap();
        verifier
            .verify_server_cert(
                &leaf.cert[0],
                &[],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .unwrap();
        let other = rustls::pki_types::ServerName::try_from("evil.example.com").unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &leaf.cert[0],
                    &[],
                    &other,
                    &[],
                    rustls::pki_types::UnixTime::now()
                )
                .is_err()
        );
    }
}
