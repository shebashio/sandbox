//! The egress gateway for one sandbox VM.
//!
//! The VM's only network device is a datagram socket pair: each message is
//! one Ethernet frame, and the host end comes here. Nothing on the host
//! routes, bridges or NATs those frames; this crate *is* the guest's network.
//! It runs a userspace TCP/IP stack ([smoltcp]) that answers as the guest's
//! gateway and DNS server and terminates every TCP connection the guest makes,
//! then decides each one against the egress policy before relaying it with an
//! ordinary host socket:
//!
//! - **Frames** that are not ARP, IPv4 TCP, or a DNS query to the gateway are
//!   dropped unread ([`filter`]): no UDP, no ICMP, no IPv6, no fragments.
//! - **DNS** answers only names the policy allows, with addresses from a
//!   private pool that stand for the name ([`dns`]). Everything else is
//!   NXDOMAIN.
//! - **A new connection** (a SYN) is checked by name, or by address if the
//!   guest used a literal address. Denied: the guest gets a reset. Allowed:
//!   the SYN-ACK waits while the gateway resolves the name on the host,
//!   checks every resolved address again ([`Policy::check_resolved`]), and
//!   connects; if that fails, the guest gets a reset, as it would from a
//!   real server.
//! - **TLS** connections are refused if the ClientHello asks for a different
//!   name than the one connected to, unless that name is allowed too
//!   ([`sni`]).
//! - **The host** is reachable as [`HOST_ALIAS`] (the gateway's address),
//!   only on ports an allow rule names as `localhost:PORT`.
//!
//! Policy changes apply to the next DNS query and the next connection;
//! connections already open are not cut.
//!
//! [`Policy::check_resolved`]: sbx_policy::Policy::check_resolved

#![forbid(unsafe_code)]

mod dns;
mod events;
mod filter;
mod sni;
mod stack;
mod upstream;

use std::fmt::Debug;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use sbx_policy::Policy;
use tracing::{info, warn};

pub use dns::FAKE_POOL;
pub use events::{ConnEvent, EventSink, NoEvents, RuleRef};
pub use upstream::{Conn, HostNetwork, Upstream};

/// The guest's address.
pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// The gateway's address: the guest's router, its DNS server, and the host.
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Prefix length of the guest's one subnet.
pub const PREFIX_LEN: u8 = 24;
/// The gateway's MAC address (locally administered, unicast).
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0x53, 0x42, 0x58, 0x00, 0x02];
pub const DNS_PORT: u16 = 53;
/// The name that means the host, as in Docker. It resolves to
/// [`GATEWAY_IP`]; a connection there goes to the host's loopback.
pub const HOST_ALIAS: &str = "host.docker.internal";

/// Kernel command line parameters that give the guest its address, route
/// and DNS server (read by the kernel's `ip=` and by sbx-init).
pub fn guest_cmdline() -> String {
    let mask = Ipv4Addr::from(u32::MAX << (32 - u32::from(PREFIX_LEN)));
    format!("ip={GUEST_IP}::{GATEWAY_IP}:{mask}::eth0:off sbx.dns={GATEWAY_IP}")
}

/// Where the gateway reads the policy: the live one, every time it decides.
pub trait PolicySource: Send + Sync + Debug + 'static {
    fn current(&self) -> Arc<Policy>;
}

/// What one gateway needs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Sandbox id, for its own rules and for logs.
    pub sandbox: String,
    pub policy: Arc<dyn PolicySource>,
    pub upstream: Arc<dyn Upstream>,
    /// Every refused lookup, refused connection and finished connection.
    pub events: Arc<dyn EventSink>,
}

/// A running gateway. Dropping it stops the gateway and every connection it
/// relays.
#[derive(Debug)]
pub struct Gateway {
    task: tokio::task::JoinHandle<()>,
}

impl Gateway {
    /// Starts a gateway on `frames`, the host end of a VM's frame socket.
    /// Must be called within a Tokio runtime.
    pub fn spawn(frames: OwnedFd, config: Config) -> io::Result<Self> {
        let std = std::os::unix::net::UnixDatagram::from(frames);
        std.set_nonblocking(true)?;
        let socket = tokio::net::UnixDatagram::from_std(std)?;
        let sandbox = config.sandbox.clone();
        let stack = stack::Stack::new(socket, config);
        let task = tokio::spawn(async move {
            info!(event = "gateway.start", sandbox = %sandbox);
            let e = stack.run().await;
            if e.kind() == io::ErrorKind::BrokenPipe || e.kind() == io::ErrorKind::ConnectionReset {
                info!(event = "gateway.stop", sandbox = %sandbox, "the VM's network device closed");
            } else {
                warn!(event = "gateway.stop", sandbox = %sandbox, error = %e, "gateway failed");
            }
        });
        Ok(Self { task })
    }

    /// Whether the gateway has stopped on its own (its VM went away).
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn guest_cmdline_matches_the_addresses() {
        assert_eq!(
            super::guest_cmdline(),
            "ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off sbx.dns=10.0.2.2"
        );
    }
}
