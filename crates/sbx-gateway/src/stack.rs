//! The gateway's event loop: one task that owns the smoltcp interface, its
//! sockets and the frame socket, plus one task per relayed connection for
//! the host side. See the crate docs for what it enforces.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sbx_policy::{Destination, Policy, Verdict};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixDatagram;
use tokio::sync::{Notify, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info};

use crate::dns::{FakeDns, Outcome};
use crate::filter::{self, Frame};
use crate::sni::{self, Peek};
use crate::upstream::Conn;
use crate::{
    Config, DNS_PORT, GATEWAY_IP, GATEWAY_MAC, HOST_ALIAS, PREFIX_LEN, PolicySource, Upstream,
};

/// Largest frame the device carries (see `sbx_driver::MAX_FRAME`).
const MAX_FRAME: usize = 1514;
/// Frames read before the loop services sockets again.
const INGRESS_BATCH: usize = 256;
/// Frames queued for the guest before the stack is told the device is busy.
const MAX_TX_QUEUE: usize = 1024;
/// Open connections per sandbox; a SYN past this is refused.
const MAX_FLOWS: usize = 1024;
/// Each direction's buffer in the guest-facing TCP socket.
const TCP_BUFFER: usize = 64 * 1024;
/// Bytes moved per read, either side.
const CHUNK: usize = 16 * 1024;
/// Chunks in flight between the stack and a relay task, each way.
const CHANNEL_DEPTH: usize = 8;
/// A connection with unacknowledged data and a silent guest is dropped.
const TCP_TIMEOUT: Duration = Duration::from_secs(120);
/// Resolving and connecting upstream, all attempts together.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest sleep with nothing to do.
const IDLE: Duration = Duration::from_secs(1);
/// Retry delay when the VM's receive buffer is full.
const TX_BACKOFF: Duration = Duration::from_millis(1);

/// A guest connection: its source port, and where it is going.
type FlowKey = (u16, Ipv4Addr, u16);

/// The in-memory device between the frame socket and smoltcp: one received
/// frame at a time (the loop hands frames in singly, after checking them),
/// and a queue of frames for the guest.
#[derive(Debug, Default)]
struct Wire {
    rx: Option<Vec<u8>>,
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
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        self.0.push_back(frame);
        r
    }
}

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.rx.take()?;
        Some((Rx(frame), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        (self.tx.len() < MAX_TX_QUEUE).then_some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_FRAME;
        caps
    }
}

/// How an allowed connection reaches its destination.
#[derive(Debug, Clone)]
enum Plan {
    /// A name the guest resolved through the gateway; resolved again here.
    Host(String),
    /// An address the guest used directly.
    Ip(Ipv4Addr),
    /// The host's own loopback, through [`HOST_ALIAS`].
    Loopback,
}

#[derive(Debug)]
struct Flow {
    handle: SocketHandle,
    /// What the guest connected to, for logs and the SNI check.
    dest: String,
    port: u16,
    /// Read the TLS ClientHello before relaying (not for the host itself).
    check_sni: bool,
    state: FlowState,
}

#[derive(Debug)]
enum FlowState {
    /// Resolving and connecting upstream; the guest's SYN waits unanswered.
    Connecting,
    Relaying(Relay),
}

#[derive(Debug)]
struct Relay {
    /// To the relay task; dropped when the guest has finished sending.
    to_up: Option<mpsc::Sender<Vec<u8>>>,
    /// Read from the guest, not yet taken by the relay task.
    outgoing: Option<Vec<u8>>,
    from_up: mpsc::Receiver<Vec<u8>>,
    /// From upstream, and how much of it the guest socket has taken.
    incoming: Option<(Vec<u8>, usize)>,
    /// Upstream has closed (or failed): finish sending, then close.
    up_done: bool,
    closing: bool,
    /// The first bytes from the guest, held until the ClientHello is read.
    inspect: Option<Vec<u8>>,
    task: AbortHandle,
}

type Connected = (FlowKey, Result<Box<dyn Conn>, String>);

enum Event {
    Frames,
    Writable,
    Woken,
    Connected(Connected),
    Idle,
}

pub(crate) struct Stack {
    sandbox: String,
    policy: Arc<dyn PolicySource>,
    upstream: Arc<dyn Upstream>,
    socket: UnixDatagram,
    iface: Interface,
    wire: Wire,
    sockets: SocketSet<'static>,
    dns_socket: SocketHandle,
    dns: FakeDns,
    flows: HashMap<FlowKey, Flow>,
    connects: JoinSet<Connected>,
    relays: JoinSet<()>,
    wake: Arc<Notify>,
    epoch: std::time::Instant,
    /// The VM's receive buffer was full at the last flush.
    tx_blocked: bool,
}

fn random_seed() -> u64 {
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

fn smol(d: Duration) -> smoltcp::time::Duration {
    smoltcp::time::Duration::from_micros(u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

impl Stack {
    pub(crate) fn new(socket: UnixDatagram, config: Config) -> Self {
        let epoch = std::time::Instant::now();
        let mut wire = Wire::default();
        let mut cfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
        cfg.random_seed = random_seed();
        let mut iface = Interface::new(cfg, &mut wire, smoltcp::time::Instant::ZERO);
        iface.update_ip_addrs(|addrs| {
            // One address on a fresh interface always fits.
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IP), PREFIX_LEN));
        });
        // AnyIP plus a route through our own address: accept every
        // destination, so each connection terminates here.
        let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);
        iface.set_any_ip(true);

        let mut sockets = SocketSet::new(Vec::new());
        let buffer =
            || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16 * 1024]);
        let mut dns = udp::Socket::new(buffer(), buffer());
        // Binding a fresh socket to a non-zero port cannot fail.
        let _ = dns.bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(GATEWAY_IP)),
            port: DNS_PORT,
        });
        let dns_socket = sockets.add(dns);

        Self {
            sandbox: config.sandbox,
            policy: config.policy,
            upstream: config.upstream,
            socket,
            iface,
            wire,
            sockets,
            dns_socket,
            dns: FakeDns::default(),
            flows: HashMap::new(),
            connects: JoinSet::new(),
            relays: JoinSet::new(),
            wake: Arc::new(Notify::new()),
            epoch,
            tx_blocked: false,
        }
    }

    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::ZERO + smol(self.epoch.elapsed())
    }

    /// Runs until the VM's side of the frame socket goes away (or fails),
    /// and returns why.
    pub(crate) async fn run(mut self) -> io::Error {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            for _ in 0..INGRESS_BATCH {
                match self.socket.try_recv(&mut buf) {
                    Ok(n) => self.ingest(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return e,
                }
            }
            self.service();
            let now = self.now();
            self.iface.poll(now, &mut self.wire, &mut self.sockets);
            self.reap();
            if let Err(e) = self.flush() {
                return e;
            }
            let delay = self
                .iface
                .poll_delay(self.now(), &self.sockets)
                .map_or(IDLE, |d| Duration::from_micros(d.total_micros()))
                .min(if self.tx_blocked { TX_BACKOFF } else { IDLE });
            let event = tokio::select! {
                r = self.socket.readable() => match r {
                    Ok(()) => Event::Frames,
                    Err(e) => return e,
                },
                r = self.socket.writable(), if !self.wire.tx.is_empty() && !self.tx_blocked => match r {
                    Ok(()) => Event::Writable,
                    Err(e) => return e,
                },
                () = self.wake.notified() => Event::Woken,
                Some(r) = self.connects.join_next(), if !self.connects.is_empty() => match r {
                    Ok(c) => Event::Connected(c),
                    Err(_) => Event::Woken,
                },
                Some(_) = self.relays.join_next(), if !self.relays.is_empty() => Event::Woken,
                () = tokio::time::sleep(delay) => Event::Idle,
            };
            match event {
                Event::Connected(c) => self.connected(c),
                Event::Frames | Event::Writable | Event::Woken | Event::Idle => {}
            }
        }
    }

    /// One frame from the guest: checked, a new connection decided, then
    /// handed to smoltcp on its own so a new socket gets exactly its SYN.
    fn ingest(&mut self, frame: &[u8]) {
        let Some(kind) = filter::classify(frame) else {
            return;
        };
        let mut opened = None;
        if let Frame::Tcp(t) = kind
            && t.syn
        {
            let key = (t.src_port, t.dst, t.dst_port);
            if let Some(old) = self.flows.get(&key) {
                // A port reused while our old socket lingers in TIME-WAIT.
                let state = self.sockets.get::<tcp::Socket>(old.handle).state();
                if matches!(state, tcp::State::TimeWait | tcp::State::Closed) {
                    self.remove(key);
                }
            }
            if !self.flows.contains_key(&key) && self.open(key) {
                opened = Some(key);
            }
        }
        self.wire.rx = Some(frame.to_vec());
        let now = self.now();
        self.iface
            .poll_ingress_single(now, &mut self.wire, &mut self.sockets);
        self.wire.rx = None;
        if let Some(key) = opened
            && let Some(flow) = self.flows.get(&key)
            && self.sockets.get::<tcp::Socket>(flow.handle).state() == tcp::State::Listen
        {
            // smoltcp dropped the SYN (a bad checksum, say). A listening
            // socket left behind would take some other connection's SYN.
            self.remove(key);
        }
    }

    /// Where a SYN to `dst:port` goes, and the policy's verdict on it.
    fn plan(&self, policy: &Policy, dst: Ipv4Addr, port: u16) -> (Plan, String, Verdict) {
        let sandbox = Some(self.sandbox.as_str());
        if dst == GATEWAY_IP {
            let v = policy.check_host_loopback(port, sandbox);
            return (Plan::Loopback, HOST_ALIAS.to_owned(), v);
        }
        if let Some(name) = self.dns.name_of(dst) {
            let v = policy.check(&Destination::Host(name.to_owned()), port, sandbox);
            return (Plan::Host(name.to_owned()), name.to_owned(), v);
        }
        let v = policy.check(&Destination::Ip(IpAddr::V4(dst)), port, sandbox);
        (Plan::Ip(dst), dst.to_string(), v)
    }

    /// Decides a new connection. Allowed: a listening socket that will take
    /// the SYN but not answer it yet, and an upstream connect. Denied:
    /// nothing, so smoltcp answers the SYN with a reset.
    fn open(&mut self, key: FlowKey) -> bool {
        let (_, dst, port) = key;
        let policy = self.policy.current();
        let (plan, dest, verdict) = self.plan(&policy, dst, port);
        if !verdict.allowed {
            info!(
                event = "gateway.blocked",
                sandbox = %self.sandbox,
                dest = %dest,
                port,
                reason = %verdict.reason,
                rule = verdict.rule.as_ref().map_or("", |r| r.id.as_str()),
            );
            return false;
        }
        if self.flows.len() >= MAX_FLOWS {
            info!(event = "gateway.blocked", sandbox = %self.sandbox, dest = %dest, port, reason = "too many open connections");
            return false;
        }
        debug!(
            event = "gateway.allowed",
            sandbox = %self.sandbox,
            dest = %dest,
            port,
            rule = verdict.rule.as_ref().map_or("", |r| r.id.as_str()),
        );
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        socket.pause_synack(true);
        socket.set_nagle_enabled(false);
        socket.set_timeout(Some(smol(TCP_TIMEOUT)));
        let endpoint = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(dst)),
            port,
        };
        if socket.listen(endpoint).is_err() {
            return false;
        }
        let handle = self.sockets.add(socket);
        let check_sni = !matches!(plan, Plan::Loopback);
        let upstream = self.upstream.clone();
        let policy = self.policy.clone();
        let sandbox = self.sandbox.clone();
        self.connects.spawn(async move {
            let result = tokio::time::timeout(
                UPSTREAM_TIMEOUT,
                connect(&*upstream, &*policy, &sandbox, plan, port),
            )
            .await
            .unwrap_or_else(|_| Err("timed out connecting".into()));
            (key, result)
        });
        self.flows.insert(
            key,
            Flow {
                handle,
                dest,
                port,
                check_sni,
                state: FlowState::Connecting,
            },
        );
        true
    }

    /// An upstream connect finished: answer the guest's SYN, or reset it.
    fn connected(&mut self, (key, result): Connected) {
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
        let conn = match result {
            Ok(conn) if socket.state() == tcp::State::SynReceived => conn,
            Ok(_) => {
                socket.abort();
                return;
            }
            Err(why) => {
                info!(
                    event = "gateway.upstream_failed",
                    sandbox = %self.sandbox,
                    dest = %flow.dest,
                    port = flow.port,
                    reason = %why,
                );
                socket.abort();
                return;
            }
        };
        socket.pause_synack(false);
        let (to_up, to_up_rx) = mpsc::channel(CHANNEL_DEPTH);
        let (from_up_tx, from_up) = mpsc::channel(CHANNEL_DEPTH);
        let task = self
            .relays
            .spawn(relay(conn, to_up_rx, from_up_tx, self.wake.clone()));
        flow.state = FlowState::Relaying(Relay {
            to_up: Some(to_up),
            outgoing: None,
            from_up,
            incoming: None,
            up_done: false,
            closing: false,
            inspect: flow.check_sni.then(Vec::new),
            task,
        });
    }

    /// Moves bytes between guest sockets and relay tasks, and answers DNS.
    fn service(&mut self) {
        self.serve_dns();
        let Self {
            flows,
            sockets,
            policy,
            sandbox,
            ..
        } = self;
        for flow in flows.values_mut() {
            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
            if let FlowState::Relaying(relay) = &mut flow.state
                && let Err(why) = pump(socket, relay, &flow.dest, flow.port, &**policy, sandbox)
            {
                info!(
                    event = "gateway.blocked",
                    sandbox = %sandbox,
                    dest = %flow.dest,
                    port = flow.port,
                    reason = %why,
                );
                socket.abort();
            }
        }
    }

    fn serve_dns(&mut self) {
        let socket = self.sockets.get_mut::<udp::Socket>(self.dns_socket);
        if !socket.can_recv() {
            return;
        }
        let policy = self.policy.current();
        while let Ok((query, meta)) = socket.recv() {
            let query = query.to_vec();
            let (reply, outcome) = self.dns.answer(&query, &policy, &self.sandbox);
            match &outcome {
                Outcome::Refused(name) => {
                    debug!(event = "gateway.dns.refused", sandbox = %self.sandbox, name = %name)
                }
                Outcome::Answered(name, ip) => {
                    debug!(event = "gateway.dns.answered", sandbox = %self.sandbox, name = %name, ip = %ip)
                }
                Outcome::NoData(_) | Outcome::Invalid => {}
            }
            if let Some(reply) = reply {
                // A full transmit buffer drops the reply; the guest retries.
                let _ = socket.send_slice(&reply, meta);
            }
        }
    }

    /// Forgets connections whose guest socket has closed.
    fn reap(&mut self) {
        let dead: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| {
                self.sockets.get::<tcp::Socket>(f.handle).state() == tcp::State::Closed
            })
            .map(|(k, _)| *k)
            .collect();
        for key in dead {
            self.remove(key);
        }
    }

    fn remove(&mut self, key: FlowKey) {
        if let Some(flow) = self.flows.remove(&key) {
            if let FlowState::Relaying(relay) = &flow.state {
                relay.task.abort();
            }
            self.sockets.remove(flow.handle);
        }
    }

    /// Sends queued frames to the guest. Fails only when the VM is gone.
    fn flush(&mut self) -> io::Result<()> {
        self.tx_blocked = false;
        while let Some(frame) = self.wire.tx.front() {
            match self.socket.try_send(frame) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                // macOS reports a full peer buffer on a datagram socket as
                // ENOBUFS rather than EAGAIN, and never signals writability.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.tx_blocked = true;
                    return Ok(());
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::NotConnected
                    ) =>
                {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, e));
                }
                // Anything else loses this frame; TCP retransmits.
                Err(e) => debug!(event = "gateway.tx_dropped", error = %e),
            }
            self.wire.tx.pop_front();
        }
        Ok(())
    }
}

/// Resolves and connects for an allowed connection, checking each resolved
/// address against the live policy.
async fn connect(
    upstream: &dyn Upstream,
    policy: &dyn PolicySource,
    sandbox: &str,
    plan: Plan,
    port: u16,
) -> Result<Box<dyn Conn>, String> {
    let direct = |ip: IpAddr| SocketAddr::new(ip, port);
    match plan {
        Plan::Loopback => upstream
            .connect(direct(Ipv4Addr::LOCALHOST.into()))
            .await
            .map_err(|e| format!("host port {port}: {e}")),
        Plan::Ip(ip) => upstream
            .connect(direct(ip.into()))
            .await
            .map_err(|e| e.to_string()),
        Plan::Host(name) => {
            let addrs = upstream
                .resolve(&name, port)
                .await
                .map_err(|e| format!("cannot resolve {name}: {e}"))?;
            let policy = policy.current();
            let mut why = format!("{name} has no addresses");
            for addr in addrs {
                let verdict = policy.check_resolved(addr.ip(), port, Some(sandbox));
                if !verdict.allowed {
                    why = verdict.reason;
                    continue;
                }
                match upstream.connect(direct(addr.ip())).await {
                    Ok(conn) => return Ok(conn),
                    Err(e) => why = format!("{}: {e}", addr.ip()),
                }
            }
            Err(why)
        }
    }
}

/// One pass over a relayed connection. `Err` means refuse it (the caller
/// resets it), with the reason.
fn pump(
    socket: &mut tcp::Socket<'_>,
    r: &mut Relay,
    dest: &str,
    port: u16,
    policy: &dyn PolicySource,
    sandbox: &str,
) -> Result<(), String> {
    // Guest to upstream.
    loop {
        if let Some(chunk) = r.outgoing.take() {
            match r.to_up.as_ref().map(|tx| tx.try_send(chunk)) {
                Some(Ok(())) => {}
                Some(Err(mpsc::error::TrySendError::Full(chunk))) => {
                    r.outgoing = Some(chunk);
                    break;
                }
                // Upstream stopped taking data: what the guest sends now
                // has nowhere to go.
                Some(Err(mpsc::error::TrySendError::Closed(_))) | None => r.to_up = None,
            }
        }
        if !socket.can_recv() {
            break;
        }
        let mut chunk = vec![0; CHUNK];
        let n = socket.recv_slice(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        chunk.truncate(n);
        let Some(held) = &mut r.inspect else {
            r.outgoing = Some(chunk);
            continue;
        };
        held.extend_from_slice(&chunk);
        match sni::peek(held) {
            Peek::Incomplete if held.len() < sni::MAX_PEEK => {}
            Peek::NotTls => r.outgoing = r.inspect.take(),
            Peek::Hello(name) => {
                check_sni(name.as_deref(), dest, port, policy, sandbox)?;
                r.outgoing = r.inspect.take();
            }
            Peek::Incomplete => return Err("TLS ClientHello too long to check".into()),
            Peek::Malformed(why) => return Err(format!("unreadable TLS ClientHello: {why}")),
        }
    }
    let guest_done = !socket.can_recv()
        && matches!(
            socket.state(),
            tcp::State::CloseWait
                | tcp::State::LastAck
                | tcp::State::Closing
                | tcp::State::TimeWait
                | tcp::State::Closed
        );
    if guest_done && r.outgoing.is_none() {
        if r.inspect.as_ref().is_some_and(|held| !held.is_empty()) {
            return Err("connection closed inside a TLS ClientHello".into());
        }
        r.to_up = None;
    }

    // Upstream to guest.
    loop {
        if r.incoming.is_none() {
            match r.from_up.try_recv() {
                Ok(chunk) => r.incoming = Some((chunk, 0)),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    r.up_done = true;
                    break;
                }
            }
        }
        let Some((chunk, sent)) = &mut r.incoming else {
            break;
        };
        if !socket.may_send() {
            break;
        }
        match socket.send_slice(&chunk[*sent..]) {
            Ok(n) => *sent += n,
            Err(_) => break,
        }
        if *sent < chunk.len() {
            break;
        }
        r.incoming = None;
    }
    if r.up_done && r.incoming.is_none() && !r.closing {
        socket.close();
        r.closing = true;
    }
    Ok(())
}

/// A ClientHello naming a different host than the connection's must name
/// one the policy allows on this port too.
fn check_sni(
    name: Option<&str>,
    dest: &str,
    port: u16,
    policy: &dyn PolicySource,
    sandbox: &str,
) -> Result<(), String> {
    let Some(name) = name else {
        return Ok(());
    };
    if name == dest {
        return Ok(());
    }
    let verdict = policy
        .current()
        .check(&Destination::Host(name.to_owned()), port, Some(sandbox));
    if verdict.allowed {
        Ok(())
    } else {
        Err(format!("TLS server name {name}: {}", verdict.reason))
    }
}

/// The host side of one connection.
async fn relay(
    conn: Box<dyn Conn>,
    mut to_up: mpsc::Receiver<Vec<u8>>,
    from_up: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
) {
    let (mut rd, mut wr) = tokio::io::split(conn);
    let freed = wake.clone();
    let down = async move {
        while let Some(chunk) = to_up.recv().await {
            freed.notify_one();
            if wr.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = wr.shutdown().await;
    };
    let up = async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_up.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                    wake.notify_one();
                }
            }
        }
        drop(from_up);
        wake.notify_one();
    };
    tokio::join!(down, up);
}
