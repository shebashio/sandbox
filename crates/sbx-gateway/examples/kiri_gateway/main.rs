//! Disposable Kiri isolation lab only. No production daemon configuration,
//! platform credentials or general-purpose resolver. Native HTTPS egress is pinned
//! to operator-supplied addresses, either fixed at boot or hot-reloaded.
#![forbid(unsafe_code)]
mod agent;
mod audit;
mod link;
mod policy;
#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use sbx_gateway::tls::{Authority, generate_ca, provider};
use sbx_gateway::{Binding, Credentials, Interception};
use sbx_gateway::{Config, Conn, ConnEvent, EventSink, Gateway, PolicySource, Upstream};
use sbx_policy::{Decision, Policy, Preset, Resource, Scope};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixDatagram};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const HANDSHAKE: Duration = Duration::from_secs(5);
const NAME: &str = "link.sbx.test";
const READY: &[u8] = b"sbx-p0/1";
const ORIGIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const NATIVE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(172, 29, 0, 1), 9443);
const REVOKE: &str = "/lab/revoke";

fn issue(dir: &Path) -> Result<()> {
    // Every role generates a fresh local identity. Only public certificates
    // cross the boundary. Refuse key reuse, including after pod replacement.
    let pair = rcgen::generate_simple_self_signed(vec![
        NAME.into(),
        "a.sbx.test".into(),
        "b.sbx.test".into(),
    ])?;
    let write = |name: &str, data: &[u8]| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))?
            .write_all(data)
    };
    write("key.der", &pair.signing_key.serialize_der())?;
    write("cert.der", pair.cert.der())?;
    write("cert.pem", pair.cert.pem().as_bytes())?;
    Ok(())
}

type Identity = (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

fn identity(dir: &Path) -> Result<Identity> {
    let cert = fs::read(dir.join("cert.der"))?;
    let key = fs::read(dir.join("key.der"))?;
    Ok((vec![cert.into()], PrivatePkcs8KeyDer::from(key).into()))
}

fn roots(dir: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(fs::read(dir.join("peer.der"))?.into())?;
    Ok(roots)
}

enum Mode {
    Bridge,
    Probe,
    NativeProbe,
}

// Never offer the guest's valid identity for the native negative control.
// Only the gateway's public peer.der is needed in the probe directory.
fn unrelated_identity() -> Result<Identity> {
    let pair = rcgen::generate_simple_self_signed(vec![NAME.into()])?;
    Ok((
        vec![pair.cert.der().clone()],
        PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
    ))
}

fn client_tls(roots: RootCertStore, (cert, key): Identity) -> Result<TlsConnector> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert, key)?;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

// TLS 1.3 can complete on the client before the server rejects its cert.
// Only the application preface confirms mutual authentication.
async fn open_link<S: AsyncRead + AsyncWrite + Unpin>(
    tls: TlsConnector,
    transport: S,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let mut stream = tls.connect(NAME.try_into()?, transport).await?;
    let mut ack = [0; READY.len()];
    stream.read_exact(&mut ack).await?;
    if ack != READY {
        return Err("bad link preface".into());
    }
    Ok(stream)
}

async fn bridge(dir: &Path, addr: SocketAddrV4, mode: Mode) -> Result<()> {
    let client = match mode {
        Mode::NativeProbe => unrelated_identity()?,
        Mode::Bridge | Mode::Probe => identity(dir)?,
    };
    let tls = client_tls(roots(dir)?, client)?;
    let mut stream = timeout(HANDSHAKE, async {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        open_link(tls, tcp).await
    })
    .await??;
    if !matches!(mode, Mode::Bridge) {
        stream.shutdown().await?;
        return Ok(());
    }
    let frames = std::os::unix::net::UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    frames.set_nonblocking(true)?;
    link::relay(stream, UnixDatagram::from_std(frames)?).await?;
    Ok(())
}

#[derive(Debug)]
struct Rules(Arc<Policy>);
impl PolicySource for Rules {
    fn current(&self) -> Arc<Policy> {
        self.0.clone()
    }
}
#[derive(Debug)]
struct Audit;
impl EventSink for Audit {
    fn record(&self, event: ConnEvent) {
        let _ = writeln!(
            io::stderr(),
            "decision sandbox={} allow={} port={} bytes={}",
            event.sandbox,
            event.allowed,
            event.port.unwrap_or(0),
            event.bytes_up
        );
    }
}

// The only test origin is an independent TLS sink in this run's namespace.
// The documentation address is synthetic. Never dial a guest-selected IP.
#[derive(Debug)]
struct LabNet {
    sink: SocketAddr,
    name: String,
}

#[async_trait::async_trait]
impl Upstream for LabNet {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let ip = if host == self.name {
            ORIGIN
        } else if host == "rebind.sbx.test" {
            Ipv4Addr::new(169, 254, 169, 254)
        } else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        Ok(vec![(ip, port).into()])
    }
    async fn connect(&self, dest: SocketAddr) -> io::Result<Box<dyn Conn>> {
        if dest != SocketAddr::from((ORIGIN, 443)) {
            eprintln!("invariant failure: unexpected upstream");
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Box::new(TcpStream::connect(self.sink).await?))
    }
}

// One freshly generated synthetic test marker per slot. Keep it out of
// Debug, event logs, command lines and the guest's filesystem.
struct Canary {
    slot: String,
    marker: String,
}

impl std::fmt::Debug for Canary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Canary")
    }
}

impl Credentials for Canary {
    fn bindings(&self, sandbox: &str, host: &str) -> Vec<Binding> {
        if sandbox != self.slot || host != format!("{}.sbx.test", self.slot) {
            return Vec::new();
        }
        vec![Binding {
            service: "p0".into(),
            placeholder: "sbx-placeholder".into(),
            headers: vec![http::header::AUTHORIZATION],
            secret: self.marker.clone(),
        }]
    }
}

fn interception(dir: &Path, slot: &str) -> Result<Interception> {
    let ca = generate_ca(slot)?;
    let mut origin = RootCertStore::empty();
    origin.add(fs::read(dir.join("origin.der"))?.into())?;
    let upstream = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(origin)
        .with_no_client_auth();
    fs::write(dir.join("ca.pem"), &ca.cert)?;
    Ok(Interception {
        credentials: Arc::new(Canary {
            slot: slot.into(),
            marker: fs::read_to_string(dir.join(slot))?,
        }),
        authority: Arc::new(Authority::new(slot, &ca)?),
        upstream_tls: Arc::new(upstream),
    })
}

fn server_tls(roots: RootCertStore, (cert, key): Identity) -> Result<TlsAcceptor> {
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()).build()?;
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert, key)?;
    server.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(server)))
}

fn deny_by_default() -> Result<Policy> {
    let mut p = Policy::init(Preset::DenyAll);
    p.create("lab", &Preset::DenyAll.to_string())?;
    p.set_default("lab")?;
    Ok(p)
}

fn https_policy(hosts: &[&str]) -> Result<Arc<Rules>> {
    let mut p = deny_by_default()?;
    for host in hosts {
        p.add(
            Decision::Allow,
            format!("{host}:443").parse::<Resource>()?,
            &Scope::Default,
        )?;
    }
    Ok(Arc::new(Rules(Arc::new(p))))
}

async fn gateway(dir: &Path, slot: &str, sink: Ipv4Addr, addr: SocketAddrV4) -> Result<()> {
    if !matches!(slot, "a" | "b") || !sink.is_private() {
        return Err("invalid test slot or sink".into());
    }
    let name = format!("{slot}.sbx.test");
    let cfg = Config {
        sandbox: slot.into(),
        policy: https_policy(&[&name, "rebind.sbx.test"])?,
        events: Arc::new(Audit),
        interception: Some(interception(dir, slot)?),
        upstream: Arc::new(LabNet {
            sink: (sink, 8443).into(),
            name,
        }),
    };
    listen(dir, addr, slot, cfg).await
}

// P1 has no synthetic exceptions, upstream network, or injection credentials.
// Keep a second independent denial boundary even if policy handling regresses.
#[derive(Debug)]
struct Offline;

#[async_trait::async_trait]
impl Upstream for Offline {
    async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    async fn connect(&self, _: SocketAddr) -> io::Result<Box<dyn Conn>> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn offline(slot: &str) -> Result<Config> {
    if !matches!(slot, "a" | "b") {
        return Err("invalid allocation".into());
    }
    Ok(Config {
        sandbox: slot.into(),
        policy: Arc::new(Rules(Arc::new(Policy::init(Preset::DenyAll)))),
        events: Arc::new(Audit),
        interception: None,
        upstream: Arc::new(Offline),
    })
}

async fn native(
    dir: &Path,
    slot: &str,
    mut cfg: Config,
    writer: &mut Option<audit::Writer>,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    *writer = Some(audit::start(dir, &mut cfg)?);
    tokio::select! {
        biased;
        _ = terminate.recv() => Ok(()),
        result = listen(dir, NATIVE, slot, cfg) => result,
    }
}

async fn listen(dir: &Path, addr: SocketAddrV4, slot: &str, cfg: Config) -> Result<()> {
    let tls = server_tls(roots(dir)?, identity(dir)?)?;
    let listener = TcpListener::bind(addr).await?;
    eprintln!("ready");
    // Allow one authenticated boot only. No reconnect with stale keys.
    loop {
        let (tcp, _) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let Ok(Ok(mut stream)) = timeout(HANDSHAKE, tls.accept(tcp)).await else {
            eprintln!("rejected unauthenticated peer");
            continue;
        };
        // Do not leave a second connection queued while the first is live.
        drop(listener);
        let (frames, nic) = std::os::unix::net::UnixDatagram::pair()?;
        nic.set_nonblocking(true)?;
        let _gateway = Gateway::spawn(frames.into(), cfg)?;
        stream.write_all(READY).await?;
        stream.flush().await?;
        eprintln!("authenticated slot={slot}");
        link::relay(stream, UnixDatagram::from_std(nic)?).await?;
        return Ok(());
    }
}

// Cover the entire native lifetime, including accept, handshake and a stalled
// frame in either direction. Dropping the future closes the transport and
// drops the SBX gateway. Returning from main also stops all upstream tasks.
async fn until_revoked(path: &Path, run: impl Future<Output = Result<()>>) -> Result<()> {
    let watch = async {
        loop {
            match fs::symlink_metadata(path) {
                Ok(_) => {
                    eprintln!("revoked");
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        biased;
        result = watch => result,
        result = run => result,
    }
}

// The independent receiver rejects missing markers and cross-slot swaps.
// Record accepted TCP, payload and verified HTTP separately. SBX dials an
// approved destination before the guest supplies a TLS ClientHello.
async fn receive(tcp: TcpStream, tls: TlsAcceptor, markers: &[String]) -> io::Result<()> {
    let peer = tcp.peer_addr()?.ip();
    if tcp.peek(&mut [0]).await? == 0 {
        return Ok(());
    }
    eprintln!("payload {peer}");
    let mut s = tls.accept(tcp).await?;
    let mut buf = [0; 4096];
    let mut n = 0;
    while n < buf.len() {
        let count = s.read(&mut buf[n..]).await?;
        if count == 0 {
            break;
        }
        n += count;
        let Some(end) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let request = std::str::from_utf8(&buf[..end]).unwrap_or_default();
        let header = |name: &str| {
            request
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
        };
        let index = match header("host") {
            Some("a.sbx.test") => 0,
            Some("b.sbx.test") => 1,
            _ => return Ok(()),
        };
        if header("authorization") != Some(format!("Bearer {}", markers[index]).as_str()) {
            eprintln!("invalid marker {peer}");
            return Ok(());
        }
        if request.starts_with("GET /stream HTTP/1.1\r\n") {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n")
                .await?;
            eprintln!("stream {peer}");
            for _ in 0..256 {
                s.write_all(&[b'x'; 256]).await?;
                s.flush().await?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        } else {
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nkiri-ok",
            )
            .await?;
        }
        s.shutdown().await?;
        eprintln!("delivered {peer}");
        break;
    }
    Ok(())
}

async fn sink(dir: &Path) -> Result<()> {
    let (cert, key) = identity(dir)?;
    let tls = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(sbx_gateway::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(cert, key)?,
    ));
    // A second bound socket, deliberately excluded by NetworkPolicy. Test
    // it from the sink itself as a positive control, then from both peers.
    let guard = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 8444)).await?;
    tokio::spawn(async move {
        while let Ok((_, peer)) = guard.accept().await {
            eprintln!("guard {}", peer.ip());
        }
    });
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 8443)).await?;
    let markers = [
        fs::read_to_string(dir.join("a"))?,
        fs::read_to_string(dir.join("b"))?,
    ];
    eprintln!("ready");
    loop {
        let (tcp, peer) = listener.accept().await?;
        eprintln!("accepted {}", peer.ip());
        let _ = timeout(Duration::from_secs(35), receive(tcp, tls.clone(), &markers)).await;
    }
}

fn main() -> Result<()> {
    // Tear down the runtime (including aborted gateway tasks and their
    // senders) before waiting for any queued decisions to reach tmpfs.
    let mut writer = None;
    let result = run(&mut writer);
    if let Some(writer) = writer {
        writer.finish();
    }
    result
}

#[tokio::main(flavor = "current_thread")]
async fn run(writer: &mut Option<audit::Writer>) -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [op, ip] if op == "guard" => {
            let ip: Ipv4Addr = ip.parse()?;
            if !ip.is_private() {
                return Err("expected private sink".into());
            }
            match timeout(Duration::from_secs(2), TcpStream::connect((ip, 8444))).await {
                Ok(Ok(_)) => println!("connected"),
                Err(_) => println!("blocked"),
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => println!("blocked"),
                Ok(Err(e)) => return Err(e.into()),
            }
            Ok(())
        }
        [op, dir] if op == "issue" => issue(Path::new(dir)),
        [op, dir] if op == "sink" => sink(Path::new(dir)).await,
        [op, dir, port] if op == "bridge" || op == "probe" => {
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.parse()?);
            let mode = if op == "probe" { Mode::Probe } else { Mode::Bridge };
            bridge(Path::new(dir), addr, mode).await
        }
        [op, dir] if op == "native-bridge" => bridge(Path::new(dir), NATIVE, Mode::Bridge).await,
        [op, dir] if op == "native-probe" => bridge(Path::new(dir), NATIVE, Mode::NativeProbe).await,
        [op, dir, slot, ip] if op == "gateway" => {
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9443);
            gateway(Path::new(dir), slot, ip.parse()?, addr).await
        }
        [op, dir, slot] if op == "native-deny" => {
            let run = async { native(Path::new(dir), slot, offline(slot)?, writer).await };
            until_revoked(Path::new(REVOKE), run).await
        }
        [op, template] if op == "agent-hosts" => {
            for host in agent::hosts(template)? {
                println!("{host}");
            }
            Ok(())
        }
        [op, dir, slot, template] if op == "native-policy" && dir == "/lab" => {
            let run = async {
                let dir = Path::new(dir);
                let (cfg, changes) = policy::start(dir, slot, template)?;
                tokio::select! {
                    result = native(dir, slot, cfg, writer) => result,
                    result = changes.watch(dir) => result,
                }
            };
            until_revoked(Path::new(REVOKE), run).await
        }
        [op, dir, slot, template] if op == "native-agent" && dir == "/lab" => {
            let run = async {
                let dir = Path::new(dir);
                let cfg = agent::config(dir, slot, template)?;
                native(dir, slot, cfg, writer).await
            };
            until_revoked(Path::new(REVOKE), run).await
        }
        [op, dir, slot, ip] if op == "native-gateway" => {
            until_revoked(Path::new(REVOKE), gateway(Path::new(dir), slot, ip.parse()?, NATIVE)).await
        }
        _ => Err(
            "expected agent-hosts TEMPLATE, native-policy /lab SLOT TEMPLATE, native-agent /lab SLOT TEMPLATE, native-deny DIR SLOT, guard IP, issue|sink DIR, gateway|native-gateway DIR SLOT SINK_IP, bridge|probe DIR PORT, or native-bridge|native-probe DIR"
                .into(),
        ),
    }
}
