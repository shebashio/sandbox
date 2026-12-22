use super::*;
use crate::{HANDSHAKE, provider};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig};
use sbx_policy::{Destination, presets::BALANCED};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const API: &str = "api.openai.com";
const ROUTES: &str = "api.openai.com 8.8.8.8
auth.openai.com 1.1.1.1
api.openai.com 8.8.4.4
chatgpt.com 1.1.1.1
api.openai.com 8.8.8.8
";

#[test]
fn reviewed_templates_are_exact_and_https_only() -> Result<()> {
    let expected = [
        (
            "claude",
            "api.anthropic.com claude.ai claude.com platform.claude.com mcp-proxy.anthropic.com code.claude.com",
        ),
        ("codex", "api.openai.com auth.openai.com chatgpt.com"),
        (
            "gemini",
            "generativelanguage.googleapis.com oauth2.googleapis.com cloudcode-pa.googleapis.com",
        ),
    ];
    for (template, names) in expected {
        let approved = hosts(template)?;
        assert_eq!(approved.join(" "), names);
        let policy = https_policy(approved)?.0.clone();
        let slot = Some("b");
        assert_eq!(policy.rules_for(slot).count(), approved.len());
        for &host in approved {
            assert!(BALANCED.contains(&host));
            assert!(policy.resolves(host, slot));
            let dest = Destination::Host(host.into());
            assert!(policy.check(&dest, 443, slot).allowed);
            for port in [22, 53, 80, 8443] {
                assert!(!policy.check(&dest, port, slot).allowed);
            }
            assert!(!policy.resolves(&format!("sub.{host}"), slot));
            assert!(!policy.resolves(&format!("{host}.example"), slot));
        }
        for &host in BALANCED {
            if !approved.contains(&host) {
                assert!(!policy.resolves(host, slot));
            }
        }
        assert!(!policy.check_host_loopback(443, slot).allowed);
        for ip in ["8.8.8.8", "10.0.2.2", "169.254.169.254", "::1"] {
            assert!(
                !policy
                    .check(&Destination::Ip(ip.parse()?), 443, slot)
                    .allowed
            );
        }
    }
    for name in ["", "base", "Codex", "claude ", "unknown"] {
        assert!(hosts(name).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn pins_are_per_boot_and_connect_rechecks_the_socket() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("kiri-pins-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let file = dir.join("upstream");
    assert!(config(&dir, "a", "codex").is_err());
    std::fs::write(&file, ROUTES)?;
    assert!(config(&dir, "c", "codex").is_err());
    assert!(config(&dir, "a", "claude").is_err());
    let cfg = config(&dir, "a", "codex")?;
    std::fs::remove_file(file)?;
    std::fs::remove_dir(dir)?;
    assert!(cfg.interception.is_none());
    let net = cfg.upstream;
    let answers: [SocketAddr; 2] = ["8.8.8.8:443".parse()?, "8.8.4.4:443".parse()?];
    assert_eq!(net.resolve(API, 443).await?, answers);
    for host in [
        "api.anthropic.com",
        "api.openai.com.evil",
        "8.8.8.8",
        "localhost",
    ] {
        assert!(net.resolve(host, 443).await.is_err());
    }
    assert!(net.resolve(API, 80).await.is_err());
    for target in [
        "8.8.8.8:80",
        "9.9.9.9:443",
        "127.0.0.1:443",
        "[::ffff:8.8.8.8]:443",
    ] {
        assert!(
            matches!(net.connect(target.parse()?).await, Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }
    let pins = Pins::parse(hosts("codex")?, ROUTES)?;
    assert_eq!(pins.names_for(answers[1])?, [API]);
    assert_eq!(
        pins.names_for("1.1.1.1:443".parse()?)?,
        ["auth.openai.com", "chatgpt.com"]
    );
    Ok(())
}

#[test]
fn bad_records_invalidate_the_whole_file() -> Result<()> {
    let approved = hosts("codex")?;
    for input in ["", "api.openai.com 8.8.8.8\n", &"x".repeat(65537)] {
        assert!(Pins::parse(approved, input).is_err());
    }
    for bad in [
        "",
        "api.openai.com",
        "api.openai.com 8.8.8.8 443",
        "api.openai.com 8.8.8.8:443",
        "*.openai.com 8.8.8.8",
        "api.anthropic.com 8.8.8.8",
        "8.8.8.8 8.8.8.8",
        "API.OPENAI.COM 8.8.8.8",
        "api.openai.com. 8.8.8.8",
    ] {
        assert!(Pins::parse(approved, &format!("{ROUTES}{bad}\n")).is_err());
    }
    for ip in [
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.1.2.3",
        "168.63.129.16",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.50",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::ffff:8.8.8.8",
        "::1",
        "not-an-address",
    ] {
        assert!(
            Pins::parse(approved, &format!("{ROUTES}{API} {ip}\n")).is_err(),
            "{ip}"
        );
    }
    Ok(())
}

fn client(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn hello(name: &'static str) -> Result<Vec<u8>> {
    hello_with_alpn(name, &[])
}

fn hello_with_alpn(name: &'static str, protocols: &[&[u8]]) -> Result<Vec<u8>> {
    let mut config = client(RootCertStore::empty())?;
    Arc::make_mut(&mut config).alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    let mut tls = ClientConnection::new(config, name.try_into()?)?;
    let mut buf = Vec::new();
    tls.write_tls(&mut buf)?;
    Ok(buf)
}

fn stream() -> (Https, tokio::io::DuplexStream) {
    let (out, peer) = duplex(4096);
    (Https::new(Box::new(out), |sni| sni == API), peer)
}

#[tokio::test]
async fn cancelled_first_write_cannot_authorize_a_later_buffer() -> Result<()> {
    let (mut gate, mut peer) = stream();
    gate.conn.write_all(&[0; 4096]).await?;
    let valid = hello(API)?;
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut gate).poll_write(&mut cx, &valid).is_pending());
    }
    peer.read_exact(&mut [0; 4096]).await?;
    assert!(gate.write_all(b"plaintext").await.is_err());
    Ok(())
}

#[tokio::test]
async fn nothing_reaches_origin_without_matching_sni() -> Result<()> {
    let valid = hello(API)?;
    assert_eq!(hello_name(&valid).as_deref(), Some(API));
    assert_eq!(
        hello_name(&hello_with_alpn(API, &[b"h2", b"http/1.1"])?).as_deref(),
        Some(API)
    );
    for end in 0..valid.len() {
        assert!(hello_name(&valid[..end]).is_none());
    }
    // Substitute ECH for an existing extension without altering lengths.
    let mut encrypted = valid.clone();
    let mut offset = 5 + 4 + 34;
    offset += 1 + usize::from(encrypted[offset]);
    offset += 2 + usize::from(u16::from_be_bytes([
        encrypted[offset],
        encrypted[offset + 1],
    ]));
    offset += 1 + usize::from(encrypted[offset]) + 2;
    encrypted[offset..offset + 2].copy_from_slice(&0xfe0du16.to_be_bytes());
    assert!(clear_extensions(&encrypted[5..]).is_none());
    for bytes in [
        b"CONNECT example.com:443 HTTP/1.1\r\n\r\n".to_vec(),
        vec![22, 3, 1, 0, 1, 1],
        hello("8.8.8.8")?, // rustls omits SNI for IP addresses
        hello("api.openai.com.example")?,
        hello("auth.openai.com")?, // approved, different address
        hello("api.anthropic.com")?,
        hello_with_alpn(API, &[b"h2", b"other"])?,
        encrypted,
    ] {
        let (mut gate, mut peer) = stream();
        assert!(gate.write_all(&bytes).await.is_err());
        assert!(gate.write_all(&valid).await.is_err());
        assert_eq!(gate.read(&mut [0]).await?, 0);
        drop(gate);
        assert_eq!(peer.read(&mut [0]).await?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn end_to_end_tls_passes_a_real_https_exchange() -> Result<()> {
    let pair = rcgen::generate_simple_self_signed(vec![API.into()])?;
    let mut roots = RootCertStore::empty();
    roots.add(pair.cert.der().clone())?;
    let tls = TlsConnector::from(client(roots)?);
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )?;
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (gateway, peer) = stream();
    let request = b"GET / HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
    let guest = async {
        let mut stream = tls.connect(API.try_into()?, gateway).await?;
        stream.write_all(request).await?;
        let mut response = vec![0; reply.len()];
        stream.read_exact(&mut response).await?;
        assert_eq!(&response, reply);
        Result::Ok(())
    };
    let origin = async {
        let mut stream = acceptor.accept(peer).await?;
        let mut bytes = vec![0; request.len()];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(bytes, request);
        stream.write_all(reply).await?;
        Result::Ok(())
    };
    timeout(HANDSHAKE, async { tokio::try_join!(guest, origin) }).await??;
    Ok(())
}

/// Exercise the exact provider dialer and TLS gate without login or API keys.
/// No HTTP request is sent. Run on a trusted Linux lab host with system CAs.
#[tokio::test]
#[ignore = "requires live provider DNS, TLS and a Linux CA bundle"]
async fn live_provider_tls() -> Result<()> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter("/etc/ssl/certs/ca-certificates.crt")? {
        roots.add(cert?)?;
    }
    let client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    for template in ["claude", "codex", "gemini"] {
        let names = hosts(template)?;
        let mut table = String::new();
        for &name in names {
            println!("Resolving {name}");
            let lookup = tokio::net::lookup_host((name, 443));
            for addr in timeout(std::time::Duration::from_secs(20), lookup).await?? {
                if let SocketAddr::V4(addr) = addr {
                    table.push_str(&format!("{name} {}\n", addr.ip()));
                }
            }
        }
        let net = Pins::parse(names, &table)?;
        for &name in names {
            println!("Dialing {name}");
            let target = net.resolve(name, 443).await?[0];
            let socket = timeout(HANDSHAKE, net.connect(target)).await??;
            let _tls = timeout(HANDSHAKE, connector.connect(name.try_into()?, socket)).await??;
            println!("{template} verified {name}");
        }
    }
    Ok(())
}
