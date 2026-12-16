//! What the guest may put on the wire at all, decided on the raw frame before
//! the TCP/IP stack sees it: ARP, IPv4 TCP from the guest's own address, and
//! UDP DNS queries to the gateway. Everything else (IPv6, ICMP, other UDP,
//! fragments, spoofed sources) is dropped here, so it never reaches a socket
//! and never gets an answer.

use std::net::Ipv4Addr;

use crate::{DNS_PORT, GATEWAY_IP, GUEST_IP};

const ETHERNET_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
/// An ARP packet for IPv4 over Ethernet.
const ARP_LEN: usize = 28;
const IPV4_MIN_HEADER: usize = 20;
const TCP_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

/// A frame the stack may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Frame {
    Arp,
    /// A UDP datagram to the gateway's DNS port.
    Dns,
    Tcp(Tcp),
}

/// The parts of a guest TCP segment the gateway decides on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tcp {
    pub src_port: u16,
    pub dst: Ipv4Addr,
    pub dst_port: u16,
    /// SYN without ACK: the guest is opening a connection.
    pub syn: bool,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn ipv4(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let o: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(o))
}

/// Classifies one Ethernet frame from the guest; `None` means drop it.
pub(crate) fn classify(frame: &[u8]) -> Option<Frame> {
    match be16(frame, 12)? {
        ETHERTYPE_ARP if frame.len() >= ETHERNET_HEADER + ARP_LEN => Some(Frame::Arp),
        ETHERTYPE_IPV4 => classify_ipv4(frame.get(ETHERNET_HEADER..)?),
        _ => None,
    }
}

fn classify_ipv4(ip: &[u8]) -> Option<Frame> {
    let first = *ip.first()?;
    let header = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header < IPV4_MIN_HEADER {
        return None;
    }
    let total = usize::from(be16(ip, 2)?);
    if total < header || total > ip.len() {
        return None;
    }
    // More-fragments set, or a non-zero offset: fragments are never
    // reassembled, so a split datagram cannot slip past these checks.
    if be16(ip, 6)? & 0x3fff != 0 {
        return None;
    }
    if ipv4(ip, 12)? != GUEST_IP {
        return None;
    }
    let dst = ipv4(ip, 16)?;
    let payload = ip.get(header..total)?;
    match ip[9] {
        PROTO_TCP if payload.len() >= TCP_MIN_HEADER => {
            let flags = payload[13];
            Some(Frame::Tcp(Tcp {
                src_port: be16(payload, 0)?,
                dst,
                dst_port: be16(payload, 2)?,
                syn: flags & (TCP_SYN | TCP_ACK) == TCP_SYN,
            }))
        }
        PROTO_UDP
            if payload.len() >= UDP_HEADER
                && dst == GATEWAY_IP
                && be16(payload, 2)? == DNS_PORT =>
        {
            Some(Frame::Dns)
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const GUEST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x15];

    /// An Ethernet + IPv4 frame from `src` to `dst` with protocol `proto`.
    pub(crate) fn ipv4_frame(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&crate::GATEWAY_MAC);
        f.extend_from_slice(&GUEST_MAC);
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let total = u16::try_from(20 + payload.len()).unwrap();
        f.extend_from_slice(&[0x45, 0]);
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(payload);
        f
    }

    fn tcp(src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t
    }

    fn udp(dst_port: u16) -> Vec<u8> {
        let mut u = vec![0u8; 12];
        u[0..2].copy_from_slice(&40000u16.to_be_bytes());
        u[2..4].copy_from_slice(&dst_port.to_be_bytes());
        u[4..6].copy_from_slice(&12u16.to_be_bytes());
        u
    }

    const ANYWHERE: Ipv4Addr = Ipv4Addr::new(140, 82, 112, 3);

    #[test]
    fn passes_tcp_and_dns_only() {
        let syn = ipv4_frame(GUEST_IP, ANYWHERE, PROTO_TCP, &tcp(50000, 443, TCP_SYN));
        assert_eq!(
            classify(&syn),
            Some(Frame::Tcp(Tcp {
                src_port: 50000,
                dst: ANYWHERE,
                dst_port: 443,
                syn: true
            }))
        );
        let ack = ipv4_frame(
            GUEST_IP,
            ANYWHERE,
            PROTO_TCP,
            &tcp(50000, 443, TCP_SYN | TCP_ACK),
        );
        assert!(matches!(
            classify(&ack),
            Some(Frame::Tcp(Tcp { syn: false, .. }))
        ));

        let dns = ipv4_frame(GUEST_IP, GATEWAY_IP, PROTO_UDP, &udp(53));
        assert_eq!(classify(&dns), Some(Frame::Dns));

        let mut arp = vec![0u8; ETHERNET_HEADER + ARP_LEN];
        arp[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        assert_eq!(classify(&arp), Some(Frame::Arp));
    }

    #[test]
    fn drops_everything_else() {
        let mut drops = vec![
            // DNS anywhere but the gateway, and other UDP to it (QUIC, NTP).
            ipv4_frame(GUEST_IP, Ipv4Addr::new(8, 8, 8, 8), PROTO_UDP, &udp(53)),
            ipv4_frame(GUEST_IP, GATEWAY_IP, PROTO_UDP, &udp(443)),
            ipv4_frame(GUEST_IP, ANYWHERE, PROTO_UDP, &udp(123)),
            // ICMP echo.
            ipv4_frame(GUEST_IP, ANYWHERE, 1, &[8, 0, 0, 0, 0, 0, 0, 0]),
            // A spoofed source.
            ipv4_frame(
                Ipv4Addr::new(10, 0, 2, 99),
                ANYWHERE,
                PROTO_TCP,
                &tcp(1, 443, TCP_SYN),
            ),
            // A truncated TCP header.
            ipv4_frame(GUEST_IP, ANYWHERE, PROTO_TCP, &[0; 10]),
        ];
        // A fragment: more-fragments set.
        let mut frag = ipv4_frame(GUEST_IP, GATEWAY_IP, PROTO_UDP, &udp(53));
        frag[ETHERNET_HEADER + 6] = 0x20;
        drops.push(frag);
        // A later fragment: offset set.
        let mut later = ipv4_frame(GUEST_IP, ANYWHERE, PROTO_TCP, &tcp(1, 443, TCP_SYN));
        later[ETHERNET_HEADER + 7] = 0x08;
        drops.push(later);
        // A total length past the frame.
        let mut long = ipv4_frame(GUEST_IP, ANYWHERE, PROTO_TCP, &tcp(1, 443, TCP_SYN));
        long[ETHERNET_HEADER + 3] = 0xff;
        drops.push(long);
        // IPv6.
        let mut v6 = ipv4_frame(GUEST_IP, ANYWHERE, PROTO_TCP, &tcp(1, 443, TCP_SYN));
        v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        drops.push(v6);
        // Short ARP, and runts.
        let mut arp = vec![0u8; ETHERNET_HEADER + 10];
        arp[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        drops.push(arp);
        drops.push(Vec::new());
        drops.push(vec![0; 13]);
        for (i, f) in drops.iter().enumerate() {
            assert_eq!(classify(f), None, "frame {i} should be dropped");
        }
    }

    #[test]
    fn never_panics_on_random_frames() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = ipv4_frame(GUEST_IP, GATEWAY_IP, PROTO_UDP, &udp(53));
        for _ in 0..200_000 {
            let mut f = base.clone();
            let len = usize::try_from(next() % 80).unwrap();
            f.truncate(len);
            for _ in 0..(next() % 4) {
                if f.is_empty() {
                    break;
                }
                let at = usize::try_from(next()).unwrap() % f.len();
                f[at] = next() as u8;
            }
            let _ = classify(&f);
        }
    }
}
