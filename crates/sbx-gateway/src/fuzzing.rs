//! Entry points for the cargo-fuzz targets in `/fuzz`, behind the
//! `fuzzing` feature. Each feeds untrusted bytes to one parser, as the
//! guest could, and checks what the gateway relies on. A panic is a finding.

use std::net::Ipv4Addr;

use sbx_policy::Policy;

use crate::dns::{FAKE_POOL, FakeDns, Outcome};
use crate::filter::{self, Frame};
use crate::sni::{self, Peek};
use crate::{GATEWAY_IP, GUEST_IP, HOST_ALIAS};

/// A frame from the guest: only what the filter lets through gets to the
/// stack, and it must be what the filter says it is.
pub fn frame(data: &[u8]) {
    let Some(kind) = filter::classify(data) else {
        return;
    };
    assert!(
        data.len() >= 14,
        "a frame shorter than its Ethernet header passed"
    );
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    match kind {
        Frame::Arp => assert_eq!(ethertype, 0x0806),
        Frame::Dns | Frame::Tcp(_) => {
            assert_eq!(ethertype, 0x0800);
            // Only from the guest's own address.
            assert_eq!(data[26..30], GUEST_IP.octets(), "spoofed source passed");
            if let Frame::Dns = kind {
                assert_eq!(
                    data[30..34],
                    GATEWAY_IP.octets(),
                    "UDP not to the gateway passed"
                );
            }
        }
    }
}

/// The first bytes of a guest connection, read for the TLS server name.
pub fn sni(data: &[u8]) {
    if let Peek::Hello(Some(name)) = sni::peek(data) {
        assert!(!name.is_empty() && name.len() <= 253, "{name:?}");
        assert!(!name.ends_with('.'), "{name:?}");
        assert_eq!(name, name.to_ascii_lowercase(), "{name:?}");
    }
}

/// A DNS query from the guest under `policy`. Replies match the query, and
/// an address is handed out only for a name the policy allows.
pub fn dns(data: &[u8], policy: &Policy) {
    let mut server = FakeDns::default();
    // Twice: the second answer comes from the cache and must agree.
    let (first, outcome) = server.answer(data, policy, "fuzz");
    let (second, _) = server.answer(data, policy, "fuzz");
    assert_eq!(first, second, "the same query answered differently");
    if let Some(reply) = &first {
        assert!(reply.len() >= 12, "reply shorter than a DNS header");
        assert_eq!(reply[..2], data[..2], "reply id differs from the query's");
        assert!(reply[2] & 0x80 != 0, "reply not marked as a response");
        assert!(reply.len() <= 512, "reply longer than plain DNS allows");
    }
    if let Outcome::Answered(name, ip) = outcome {
        if name == HOST_ALIAS {
            assert_eq!(ip, GATEWAY_IP);
        } else {
            assert!(
                policy.check_name(&name, Some("fuzz")).allowed,
                "{name} answered but not allowed"
            );
            let pool = u32::from(FAKE_POOL.0);
            let size = 1u32 << (32 - u32::from(FAKE_POOL.1));
            let n = u32::from(ip);
            assert!((pool..pool + size).contains(&n), "{ip} outside the pool");
            assert_eq!(server.name_of(ip), Some(name.as_str()));
            assert_ne!(
                ip,
                Ipv4Addr::from(pool),
                "the pool's network address handed out"
            );
        }
    }
}
