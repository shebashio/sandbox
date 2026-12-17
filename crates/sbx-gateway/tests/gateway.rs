//! The gateway end to end: a second smoltcp stack plays the guest on the
//! other end of a real datagram socket pair, and a fake upstream stands in
//! for the internet with local TCP listeners.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sbx_gateway::tls::{Authority, generate_ca};
use sbx_gateway::{
    Binding, Config, Conn, ConnEvent, Credentials, Dialer, EventSink, GATEWAY_IP, GUEST_IP,
    Gateway, HOST_ALIAS, Interception, PolicySource, Upstream,
};
use sbx_policy::{Decision, Policy, Preset, Scope};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixDatagram};

const WAIT: Duration = Duration::from_secs(5);

// ---- the policy, changeable while the gateway runs ----

#[derive(Debug)]
struct LivePolicy(Mutex<Arc<Policy>>);

impl LivePolicy {
    fn new(p: Policy) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Arc::new(p))))
    }

    fn change(&self, f: impl FnOnce(&mut Policy)) {
        let mut cur = self.0.lock().unwrap();
        let mut next = (**cur).clone();
        f(&mut next);
        *cur = Arc::new(next);
    }
}

impl PolicySource for LivePolicy {
    fn current(&self) -> Arc<Policy> {
        self.0.lock().unwrap().clone()
    }
}

// ---- the internet: names, and addresses that lead to local listeners ----

#[derive(Debug, Default)]
struct FakeNet {
    names: Mutex<HashMap<String, Vec<IpAddr>>>,
    /// Upstream address → the local listener that plays it.
    routes: Mutex<HashMap<SocketAddr, SocketAddr>>,
    connected: Mutex<Vec<SocketAddr>>,
}

impl FakeNet {
    fn name(&self, name: &str, ips: &[&str]) {
        self.names.lock().unwrap().insert(
            name.into(),
            ips.iter().map(|s| s.parse().unwrap()).collect(),
        );
    }

    fn route(&self, upstream: SocketAddr, local: SocketAddr) {
        self.routes.lock().unwrap().insert(upstream, local);
    }

    fn connected(&self) -> Vec<SocketAddr> {
        self.connected.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Upstream for FakeNet {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let names = self.names.lock().unwrap();
        let ips = names
            .get(host)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such host"))?;
        Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<Box<dyn Conn>> {
        self.connected.lock().unwrap().push(addr);
        let local = self.routes.lock().unwrap().get(&addr).copied();
        let local = local.ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))?;
        Ok(Box::new(tokio::net::TcpStream::connect(local).await?))
    }
}

/// A server that greets first ("hello\n"), then echoes, keeping a copy of
/// everything it was sent.
async fn recording_server() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let _ = s.write_all(b"hello\n").await;
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    log.lock().unwrap().extend_from_slice(&buf[..n]);
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen)
}

async fn echo_server() -> SocketAddr {
    recording_server().await.0
}

// ---- the events, kept for the test to read ----

#[derive(Debug, Default)]
struct Recorder(Mutex<Vec<ConnEvent>>);

impl EventSink for Recorder {
    fn record(&self, event: ConnEvent) {
        self.0.lock().unwrap().push(event);
    }
}

impl Recorder {
    fn find(&self, matches: impl Fn(&ConnEvent) -> bool) -> Option<ConnEvent> {
        self.0.lock().unwrap().iter().find(|e| matches(e)).cloned()
    }
}

// ---- the guest ----

#[derive(Default)]
struct GuestWire {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for GuestWire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        let f = self.rx.pop_front()?;
        Some((Rx(f), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c
    }
}

struct Guest {
    socket: UnixDatagram,
    iface: Interface,
    wire: GuestWire,
    sockets: SocketSet<'static>,
    epoch: std::time::Instant,
    next_port: u16,
    events: Arc<Recorder>,
    dialer: Dialer,
    _gateway: Gateway,
}

#[derive(Debug, PartialEq, Eq)]
enum Lookup {
    Address(Ipv4Addr),
    NxDomain,
    Empty,
}

impl Guest {
    fn start(policy: Arc<LivePolicy>, net: Arc<FakeNet>) -> Self {
        Self::start_with(policy, net, None)
    }

    fn start_with(
        policy: Arc<LivePolicy>,
        net: Arc<FakeNet>,
        interception: Option<Interception>,
    ) -> Self {
        let (host, vm) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let events = Arc::new(Recorder::default());
        let gateway = Gateway::spawn(
            host.into(),
            Config {
                sandbox: "sb1".into(),
                policy,
                upstream: net,
                events: events.clone(),
                interception,
            },
        )
        .unwrap();
        vm.set_nonblocking(true).unwrap();
        let socket = UnixDatagram::from_std(vm).unwrap();
        let mut wire = GuestWire::default();
        let mac = EthernetAddress([0x02, 0, 0, 0, 0, 0x15]);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ethernet(mac)),
            &mut wire,
            smoltcp::time::Instant::ZERO,
        );
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(GUEST_IP), 24)).unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(GATEWAY_IP)
            .unwrap();
        Self {
            socket,
            iface,
            wire,
            sockets: SocketSet::new(Vec::new()),
            epoch: std::time::Instant::now(),
            next_port: 49152,
            events,
            dialer: gateway.dialer(),
            _gateway: gateway,
        }
    }

    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(
            i64::try_from(self.epoch.elapsed().as_micros()).unwrap(),
        )
    }

    /// Runs the guest stack until `done` returns a value, or [`WAIT`] passes.
    async fn until<T>(
        &mut self,
        mut done: impl FnMut(&mut SocketSet<'static>) -> Option<T>,
    ) -> Option<T> {
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut buf = vec![0u8; 65536];
        loop {
            while let Ok(n) = self.socket.try_recv(&mut buf) {
                self.wire.rx.push_back(buf[..n].to_vec());
            }
            let now = self.now();
            self.iface.poll(now, &mut self.wire, &mut self.sockets);
            // A full peer buffer is ENOBUFS on macOS: keep the frame for later.
            while let Some(f) = self.wire.tx.front() {
                match self.socket.try_send(f) {
                    Ok(_) => drop(self.wire.tx.pop_front()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => break,
                    Err(e) => panic!("guest send: {e}"),
                }
            }
            if let Some(v) = done(&mut self.sockets) {
                return Some(v);
            }
            if tokio::time::Instant::now() > deadline {
                return None;
            }
            tokio::select! {
                _ = self.socket.readable() => {}
                () = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    }

    async fn lookup(&mut self, name: &str, qtype: u16) -> Option<Lookup> {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
        let mut s = udp::Socket::new(buffer(), buffer());
        self.next_port += 1;
        s.bind(self.next_port).unwrap();
        let mut q = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(u8::try_from(l.len()).unwrap());
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0]);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        s.send_slice(&q, IpEndpoint::new(IpAddress::Ipv4(GATEWAY_IP), 53))
            .unwrap();
        let h = self.sockets.add(s);
        let reply = self
            .until(|set| {
                let s = set.get_mut::<udp::Socket>(h);
                s.recv().ok().map(|(b, _)| b.to_vec())
            })
            .await;
        self.sockets.remove(h);
        let r = reply?;
        assert_eq!(&r[..2], &[0xbe, 0xef]);
        Some(match (r[3] & 0xf, u16::from_be_bytes([r[6], r[7]])) {
            (3, _) => Lookup::NxDomain,
            (0, 0) => Lookup::Empty,
            (0, 1) => Lookup::Address(Ipv4Addr::from(
                <[u8; 4]>::try_from(&r[r.len() - 4..]).unwrap(),
            )),
            other => panic!("unexpected reply {other:?}"),
        })
    }

    async fn resolve(&mut self, name: &str) -> Ipv4Addr {
        match self.lookup(name, 1).await {
            Some(Lookup::Address(ip)) => ip,
            other => panic!("{name}: {other:?}"),
        }
    }

    /// Opens a connection; `Err` with the state it ended in if refused.
    async fn connect(&mut self, ip: Ipv4Addr, port: u16) -> Result<SocketHandle, tcp::State> {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        self.next_port += 1;
        s.connect(
            self.iface.context(),
            (IpAddress::Ipv4(ip), port),
            self.next_port,
        )
        .unwrap();
        let h = self.sockets.add(s);
        let state = self
            .until(|set| {
                let st = set.get::<tcp::Socket>(h).state();
                matches!(st, tcp::State::Established | tcp::State::Closed).then_some(st)
            })
            .await
            .unwrap_or(tcp::State::SynSent);
        if state == tcp::State::Established {
            Ok(h)
        } else {
            self.sockets.remove(h);
            Err(state)
        }
    }

    async fn send(&mut self, h: SocketHandle, data: &[u8]) {
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .send_slice(data)
            .unwrap();
        self.until(|set| (set.get::<tcp::Socket>(h).send_queue() == 0).then_some(()))
            .await
            .expect("data not acknowledged");
    }

    /// Reads until `want` bytes have arrived or the connection ends.
    async fn recv(&mut self, h: SocketHandle, want: usize) -> Vec<u8> {
        let mut got = Vec::new();
        self.until(|set| {
            let s = set.get_mut::<tcp::Socket>(h);
            while let Ok(n) = s.recv(|b| (b.len(), b.to_vec())) {
                if n.is_empty() {
                    break;
                }
                got.extend(n);
            }
            (got.len() >= want || !s.may_recv()).then_some(())
        })
        .await;
        got
    }

    /// Sends `data` while reading what comes back, until as many bytes have
    /// returned as were sent.
    async fn exchange(&mut self, h: SocketHandle, data: &[u8]) -> Vec<u8> {
        let mut sent = 0;
        let mut got = Vec::new();
        self.until(|set| {
            let s = set.get_mut::<tcp::Socket>(h);
            if sent < data.len() && s.can_send() {
                sent += s.send_slice(&data[sent..]).unwrap();
            }
            while let Ok(b) = s.recv(|b| (b.len(), b.to_vec())) {
                if b.is_empty() {
                    break;
                }
                got.extend(b);
            }
            (got.len() >= data.len() || !s.may_recv()).then_some(())
        })
        .await;
        got
    }

    /// Waits for the gateway to reset the connection.
    async fn reset(&mut self, h: SocketHandle) -> bool {
        self.until(|set| (!set.get::<tcp::Socket>(h).is_active()).then_some(()))
            .await
            .is_some()
    }

    /// Closes a connection and waits for both ends to finish.
    async fn close(&mut self, h: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(h).close();
        self.until(|set| (!set.get::<tcp::Socket>(h).is_open()).then_some(()))
            .await
            .expect("connection did not close");
    }

    /// Runs the guest until the gateway records an event that matches.
    async fn event(&mut self, matches: impl Fn(&ConnEvent) -> bool) -> ConnEvent {
        let events = self.events.clone();
        self.until(|_| events.find(&matches))
            .await
            .expect("no such event recorded")
    }
}

fn policy(preset: Preset, rules: &[(Decision, &str)]) -> Arc<LivePolicy> {
    // An editable copy of the preset, as the default.
    let mut p = Policy::init(preset);
    p.create("test", &preset.to_string()).unwrap();
    p.set_default("test").unwrap();
    for (d, r) in rules {
        p.add(*d, r.parse().unwrap(), &Scope::Default).unwrap();
    }
    LivePolicy::new(p)
}

/// A public address the fake internet routes to `local`.
const PUBLIC: &str = "140.82.112.3";

#[tokio::test]
async fn dns_answers_allowed_names_only() {
    let net = Arc::new(FakeNet::default());
    let p = policy(Preset::DenyAll, &[(Decision::Allow, "github.com")]);
    let mut g = Guest::start(p.clone(), net);
    let ip = g.resolve("github.com").await;
    assert_eq!(ip.octets()[..2], [198, 18], "{ip}");
    assert_eq!(g.resolve("GitHub.com").await, ip, "stable per name");
    assert_eq!(g.lookup("example.com", 1).await, Some(Lookup::NxDomain));
    assert_eq!(g.lookup("github.com", 28).await, Some(Lookup::Empty));
    assert_eq!(g.resolve(HOST_ALIAS).await, GATEWAY_IP);
    // Policy changes apply to the next query.
    p.change(|p| {
        p.add(
            Decision::Allow,
            "example.com".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
    });
    assert!(matches!(
        g.lookup("example.com", 1).await,
        Some(Lookup::Address(_))
    ));
}

#[tokio::test]
async fn relays_allowed_connections_both_ways() {
    let net = Arc::new(FakeNet::default());
    let server = echo_server().await;
    net.name("api.github.com", &[PUBLIC]);
    net.route(SocketAddr::new(PUBLIC.parse().unwrap(), 443), server);
    let p = policy(Preset::Balanced, &[]);
    let mut g = Guest::start(p, net.clone());
    let ip = g.resolve("api.github.com").await;
    let h = g.connect(ip, 443).await.expect("allowed");
    // The server speaks first, then echoes; then a large transfer.
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    g.send(h, b"plain bytes").await;
    assert_eq!(g.recv(h, 11).await, b"plain bytes");
    let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    assert!(g.exchange(h, &big).await == big, "1 MB round trip");
    assert_eq!(
        net.connected(),
        vec![SocketAddr::new(PUBLIC.parse().unwrap(), 443)]
    );
}

#[tokio::test]
async fn refuses_what_the_policy_does_not_allow() {
    let net = Arc::new(FakeNet::default());
    let server = echo_server().await;
    net.name("github.com", &[PUBLIC]);
    for port in [22, 443] {
        net.route(SocketAddr::new(PUBLIC.parse().unwrap(), port), server);
    }
    let p = policy(Preset::DenyAll, &[(Decision::Allow, "github.com:443")]);
    let mut g = Guest::start(p.clone(), net.clone());
    let ip = g.resolve("github.com").await;
    // Allowed name, wrong port; an address with no rule; a pool address
    // that was never handed out.
    assert_eq!(g.connect(ip, 22).await, Err(tcp::State::Closed));
    assert_eq!(
        g.connect(PUBLIC.parse().unwrap(), 443).await,
        Err(tcp::State::Closed)
    );
    assert_eq!(
        g.connect(Ipv4Addr::new(198, 18, 9, 9), 443).await,
        Err(tcp::State::Closed)
    );
    assert!(net.connected().is_empty(), "nothing denied went upstream");
    // A deny added while running applies to the next connection.
    assert!(g.connect(ip, 443).await.is_ok());
    p.change(|p| {
        p.add(
            Decision::Deny,
            "github.com".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
    });
    assert_eq!(g.connect(ip, 443).await, Err(tcp::State::Closed));
}

#[tokio::test]
async fn private_addresses_stay_blocked_under_allow_all() {
    let net = Arc::new(FakeNet::default());
    let server = echo_server().await;
    // A name that resolves (or rebinds) to the metadata service.
    net.name("rebind.example", &["169.254.169.254"]);
    net.name("mixed.example", &["10.0.0.5", PUBLIC]);
    for ip in ["169.254.169.254", "10.0.0.5", PUBLIC, "192.168.1.1"] {
        net.route(SocketAddr::new(ip.parse().unwrap(), 80), server);
    }
    let mut g = Guest::start(policy(Preset::AllowAll, &[]), net.clone());
    let ip = g.resolve("rebind.example").await;
    assert_eq!(g.connect(ip, 80).await, Err(tcp::State::Closed));
    for raw in ["169.254.169.254", "192.168.1.1", "127.0.0.1", "10.0.2.3"] {
        assert_eq!(
            g.connect(raw.parse().unwrap(), 80).await,
            Err(tcp::State::Closed),
            "{raw}"
        );
    }
    // Only the public address of a mixed answer is used.
    let mixed = g.resolve("mixed.example").await;
    let h = g.connect(mixed, 80).await.expect("public address");
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    assert_eq!(
        net.connected(),
        vec![SocketAddr::new(PUBLIC.parse().unwrap(), 80)]
    );
}

#[tokio::test]
async fn the_host_needs_a_localhost_rule() {
    let net = Arc::new(FakeNet::default());
    let server = echo_server().await;
    net.route(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8080), server);
    let p = policy(Preset::AllowAll, &[]);
    let mut g = Guest::start(p.clone(), net.clone());
    let host = g.resolve(HOST_ALIAS).await;
    assert_eq!(g.connect(host, 8080).await, Err(tcp::State::Closed));
    p.change(|p| {
        p.add(
            Decision::Allow,
            "localhost:8080".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
    });
    let h = g.connect(host, 8080).await.expect("host port allowed");
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    assert_eq!(g.connect(host, 8081).await, Err(tcp::State::Closed));
}

#[tokio::test]
async fn upstream_failures_reset_the_guest() {
    let net = Arc::new(FakeNet::default());
    net.name("down.example", &[PUBLIC]);
    let p = policy(
        Preset::DenyAll,
        &[
            (Decision::Allow, "down.example"),
            (Decision::Allow, "gone.example"),
        ],
    );
    let mut g = Guest::start(p, net);
    let down = g.resolve("down.example").await;
    assert_eq!(g.connect(down, 443).await, Err(tcp::State::Closed));
    let gone = g.resolve("gone.example").await;
    assert_eq!(g.connect(gone, 443).await, Err(tcp::State::Closed));
}

/// A TLS ClientHello record asking for `host`.
fn client_hello(host: &str) -> Vec<u8> {
    let len2 = |b: &[u8]| {
        let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    };
    let mut entry = vec![0];
    entry.extend(len2(host.as_bytes()));
    let mut ext = vec![0, 0];
    ext.extend(len2(&len2(&entry)));
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.push(0);
    body.extend(len2(&[0x13, 0x01]));
    body.extend_from_slice(&[1, 0]);
    body.extend(len2(&ext));
    let n = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut hs = vec![1, n[1], n[2], n[3]];
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend(len2(&hs));
    rec
}

#[tokio::test]
async fn tls_must_ask_for_an_allowed_name() {
    let net = Arc::new(FakeNet::default());
    let (server, seen) = recording_server().await;
    net.name("cdn.example", &[PUBLIC]);
    net.route(SocketAddr::new(PUBLIC.parse().unwrap(), 443), server);
    let p = policy(
        Preset::DenyAll,
        &[
            (Decision::Allow, "cdn.example:443"),
            (Decision::Allow, "also.example:443"),
        ],
    );
    let mut g = Guest::start(p, net);
    let ip = g.resolve("cdn.example").await;

    // Its own name, and another allowed name, pass through untouched.
    for sni in ["cdn.example", "also.example"] {
        let h = g.connect(ip, 443).await.unwrap();
        assert_eq!(g.recv(h, 6).await, b"hello\n");
        let hello = client_hello(sni);
        g.send(h, &hello).await;
        assert_eq!(g.recv(h, hello.len()).await, hello, "{sni}");
    }
    // Fronting a name the policy does not allow is cut off, and nothing
    // of the ClientHello reaches upstream.
    let h = g.connect(ip, 443).await.unwrap();
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    g.sockets
        .get_mut::<tcp::Socket>(h)
        .send_slice(&client_hello("evil.example"))
        .unwrap();
    assert!(g.reset(h).await, "fronted connection must be reset");
    let seen = seen.lock().unwrap();
    assert!(seen.windows(12).any(|w| w == b"also.example"));
    assert!(
        !seen.windows(12).any(|w| w == b"evil.example"),
        "the ClientHello went upstream"
    );
}

#[tokio::test]
async fn every_decision_is_recorded() {
    let net = Arc::new(FakeNet::default());
    let (server, _) = recording_server().await;
    net.name("api.github.com", &[PUBLIC]);
    net.name("down.example", &[PUBLIC]);
    net.name("rebind.example", &["169.254.169.254"]);
    net.route(SocketAddr::new(PUBLIC.parse().unwrap(), 443), server);
    let p = policy(
        Preset::DenyAll,
        &[
            (Decision::Allow, "api.github.com:443"),
            (Decision::Allow, "down.example"),
            (Decision::Allow, "rebind.example"),
            (Decision::Deny, "blocked.example"),
        ],
    );
    let mut g = Guest::start(p, net);

    // A lookup with no rule, and one a deny rule refuses.
    assert_eq!(g.lookup("example.com", 1).await, Some(Lookup::NxDomain));
    let e = g.event(|e| e.host == "example.com").await;
    assert_eq!((e.port, e.allowed, e.rule.as_ref()), (None, false, None));
    assert!(e.reason.contains("default deny"), "{}", e.reason);
    assert_eq!(e.sandbox, "sb1");
    assert_eq!(g.lookup("blocked.example", 1).await, Some(Lookup::NxDomain));
    let e = g.event(|e| e.host == "blocked.example").await;
    assert_eq!(e.rule.unwrap().resource, "blocked.example");

    // An allowed name on a port its rule does not cover.
    let ip = g.resolve("api.github.com").await;
    assert!(g.connect(ip, 22).await.is_err());
    let e = g.event(|e| e.port == Some(22)).await;
    assert_eq!((e.host.as_str(), e.allowed), ("api.github.com", false));

    // Allowed, but upstream refuses; allowed, but every address is private.
    let down = g.resolve("down.example").await;
    assert!(g.connect(down, 80).await.is_err());
    let e = g
        .event(|e| e.host == "down.example" && e.port.is_some())
        .await;
    assert!(e.allowed, "the policy allowed it");
    assert!(e.reason.starts_with("upstream failed"), "{}", e.reason);
    assert_eq!(e.rule.unwrap().resource, "down.example");
    let rebind = g.resolve("rebind.example").await;
    assert!(g.connect(rebind, 443).await.is_err());
    let e = g
        .event(|e| e.host == "rebind.example" && e.port.is_some())
        .await;
    assert!(!e.allowed, "{e:?}");

    // A finished connection, with what it carried each way.
    let h = g.connect(ip, 443).await.unwrap();
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    let hello = client_hello("api.github.com");
    g.send(h, &hello).await;
    assert_eq!(g.recv(h, hello.len()).await, hello);
    g.close(h).await;
    let e = g.event(|e| e.allowed && e.port == Some(443)).await;
    assert_eq!(e.sni.as_deref(), Some("api.github.com"));
    assert_eq!(e.bytes_up, hello.len() as u64);
    assert_eq!(e.bytes_down, 6 + hello.len() as u64);
    assert_eq!(e.rule.unwrap().resource, "api.github.com:443");

    // A ClientHello for a name the policy does not allow.
    let h = g.connect(ip, 443).await.unwrap();
    assert_eq!(g.recv(h, 6).await, b"hello\n");
    g.sockets
        .get_mut::<tcp::Socket>(h)
        .send_slice(&client_hello("evil.example"))
        .unwrap();
    assert!(g.reset(h).await);
    let e = g.event(|e| e.sni.as_deref() == Some("evil.example")).await;
    assert!(!e.allowed);
    assert!(
        e.reason.starts_with("TLS server name evil.example"),
        "{}",
        e.reason
    );
    // Refused after it was allowed, it is recorded once.
    let n = g
        .events
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.port == Some(443) && e.host == "api.github.com")
        .count();
    assert_eq!(n, 2, "one finished, one refused");
}

#[tokio::test]
async fn published_ports_reach_the_guest() {
    // Inbound needs no egress rule: deny-all still lets it in.
    let mut g = Guest::start(policy(Preset::DenyAll, &[]), Arc::new(FakeNet::default()));
    let mut listener = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65536]),
        tcp::SocketBuffer::new(vec![0; 65536]),
    );
    listener.listen(8080).unwrap();
    let h = g.sockets.add(listener);

    let (mut host, end) = tokio::io::duplex(64 * 1024);
    g.dialer.forward(8080, Box::new(end)).unwrap();
    let peer = g
        .until(|set| {
            let s = set.get::<tcp::Socket>(h);
            (s.state() == tcp::State::Established).then(|| s.remote_endpoint())
        })
        .await
        .expect("the guest never saw the connection")
        .unwrap();
    assert_eq!(
        peer.addr,
        IpAddress::Ipv4(GATEWAY_IP),
        "comes from the gateway"
    );

    host.write_all(b"ping from the host").await.unwrap();
    assert_eq!(g.recv(h, 18).await, b"ping from the host");
    g.send(h, b"pong").await;
    let mut got = [0u8; 4];
    tokio::time::timeout(WAIT, host.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"pong");

    // The host hanging up closes the guest's side.
    drop(host);
    g.until(|set| (!set.get::<tcp::Socket>(h).may_recv()).then_some(()))
        .await
        .expect("guest not told the host closed");

    // Nothing listening: the guest resets, and the host side is closed.
    let (mut host, end) = tokio::io::duplex(1024);
    g.dialer.forward(9090, Box::new(end)).unwrap();
    let read = tokio::spawn(async move { host.read(&mut [0u8; 16]).await });
    g.until(|_| read.is_finished().then_some(()))
        .await
        .expect("host side left open");
    assert_eq!(read.await.unwrap().unwrap(), 0);
    assert!(
        g.events.0.lock().unwrap().is_empty(),
        "inbound connections are not egress decisions"
    );
}

// ---- credential injection ----

#[derive(Debug)]
struct OneSecret;

impl Credentials for OneSecret {
    fn bindings(&self, sandbox: &str, host: &str) -> Vec<Binding> {
        if sandbox != "sb1" || host != "api.github.com" {
            return Vec::new();
        }
        vec![Binding {
            service: "github".into(),
            placeholder: "gho_placeholder".into(),
            headers: vec![http::header::AUTHORIZATION],
            secret: "gho_realsecret".into(),
        }]
    }
}

fn root_store(pem: &str) -> rustls::RootCertStore {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
        .unwrap();
    roots
}

fn client_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(sbx_gateway::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// The real api.github.com, as far as the gateway knows: HTTPS with a
/// certificate from its own test CA. It answers a request with the request
/// head it received, and keeps the connection open.
async fn https_header_echo() -> (SocketAddr, rustls::RootCertStore) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["api.github.com".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let roots = root_store(&cert.pem());
    let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(sbx_gateway::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", head.len());
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.write_all(&head).await;
                // Until the client goes.
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });
    (addr, roots)
}

impl Guest {
    /// Speaks HTTPS over a guest connection with a client that trusts only
    /// `roots`; returns the response, or the TLS error.
    async fn https(
        &mut self,
        h: SocketHandle,
        host: &str,
        roots: rustls::RootCertStore,
        request: &str,
    ) -> Result<String, String> {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = rustls::ClientConnection::new(Arc::new(client_config(roots)), name).unwrap();
        let mut sent_request = false;
        let mut plain = Vec::new();
        let mut failed = None;
        self.until(|set| {
            let s = set.get_mut::<tcp::Socket>(h);
            while let Ok(b) = s.recv(|b| (b.len(), b.to_vec())) {
                if b.is_empty() {
                    break;
                }
                let mut rd = &b[..];
                while !rd.is_empty() {
                    if tls.read_tls(&mut rd).is_err() {
                        break;
                    }
                    if let Err(e) = tls.process_new_packets() {
                        failed = Some(e.to_string());
                    }
                }
            }
            if failed.is_some() {
                return Some(());
            }
            if !tls.is_handshaking() && !sent_request {
                std::io::Write::write_all(&mut tls.writer(), request.as_bytes()).unwrap();
                sent_request = true;
            }
            let mut buf = [0u8; 4096];
            loop {
                match std::io::Read::read(&mut tls.reader(), &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => plain.extend_from_slice(&buf[..n]),
                }
            }
            while tls.wants_write() && s.can_send() {
                let mut out = Vec::new();
                tls.write_tls(&mut out).unwrap();
                s.send_slice(&out).unwrap();
            }
            (!s.may_recv() || response_complete(&plain)).then_some(())
        })
        .await;
        match failed {
            Some(e) => Err(e),
            None => Ok(String::from_utf8_lossy(&plain).into_owned()),
        }
    }
}

fn response_complete(plain: &[u8]) -> bool {
    let text = String::from_utf8_lossy(plain);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    head.lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .is_some_and(|n| body.len() >= n)
}

#[tokio::test]
async fn secrets_are_swapped_in_for_their_hosts_only() {
    let net = Arc::new(FakeNet::default());
    let (server, upstream_roots) = https_header_echo().await;
    net.name("api.github.com", &[PUBLIC]);
    net.route(SocketAddr::new(PUBLIC.parse().unwrap(), 443), server);
    let raw = echo_server().await;
    net.name("example.org", &["93.184.215.14"]);
    net.route("93.184.215.14:443".parse().unwrap(), raw);

    let ca = generate_ca("sb1").unwrap();
    let interception = Interception {
        credentials: Arc::new(OneSecret),
        authority: Arc::new(Authority::new("sb1", &ca).unwrap()),
        upstream_tls: Arc::new(client_config(upstream_roots)),
    };
    let p = policy(
        Preset::Balanced,
        &[
            (Decision::Allow, "api.github.com"),
            (Decision::Allow, "example.org"),
        ],
    );
    let mut g = Guest::start_with(p, net, Some(interception));

    // The guest trusts the sandbox CA, and the placeholder becomes the
    // secret on the way upstream; other headers are left alone.
    let ip = g.resolve("api.github.com").await;
    let h = g.connect(ip, 443).await.expect("allowed");
    let resp = g
        .https(
            h,
            "api.github.com",
            root_store(&ca.cert),
            "GET /user HTTP/1.1\r\nhost: api.github.com\r\nauthorization: Bearer gho_placeholder\r\nuser-agent: test\r\n\r\n",
        )
        .await
        .expect("TLS with the sandbox CA");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.contains("authorization: Bearer gho_realsecret"),
        "{resp}"
    );
    assert!(!resp.contains("gho_placeholder"), "{resp}");
    assert!(resp.contains("user-agent: test"), "{resp}");
    g.close(h).await;
    let ev = g
        .event(|e| e.host == "api.github.com" && e.bytes_up > 0)
        .await;
    assert_eq!(ev.secrets, ["github"]);

    // A placeholder outside the headers it belongs in is refused.
    let h = g.connect(ip, 443).await.expect("allowed");
    let resp = g
        .https(
            h,
            "api.github.com",
            root_store(&ca.cert),
            "GET /user?token=gho_placeholder HTTP/1.1\r\nhost: api.github.com\r\n\r\n",
        )
        .await
        .expect("TLS");
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

    // A host with no secret is relayed untouched: the raw server speaks.
    let ip = g.resolve("example.org").await;
    let h = g.connect(ip, 443).await.expect("allowed");
    assert_eq!(g.recv(h, 6).await, b"hello\n");
}
