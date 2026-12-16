//! Policy decisions on arbitrary destinations: no panics, and the hard-deny
//! floor (loopback, private, link-local, CGNAT, and the same as IPv4-mapped
//! IPv6) holds even under allow-all.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use sbx_policy::{Destination, Policy, Preset};

static ALLOW_ALL: LazyLock<Policy> = LazyLock::new(|| Policy::init(Preset::AllowAll));
static BALANCED: LazyLock<Policy> = LazyLock::new(|| Policy::init(Preset::Balanced));

fn floor(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() < 19 {
        return;
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&data[2..18]).expect("16 bytes"));
    let v4 = Ipv4Addr::new(data[2], data[3], data[4], data[5]);
    let ip = if data[18] & 1 == 0 { IpAddr::V4(v4) } else { IpAddr::V6(v6) };
    let host = String::from_utf8_lossy(&data[19..]).into_owned();

    for policy in [&*ALLOW_ALL, &*BALANCED] {
        let _ = policy.check(&Destination::Host(host.clone()), port, Some("fuzz"));
        let _ = policy.check_name(&host, Some("fuzz"));
        let _ = policy.check(&Destination::Ip(ip), port, None);
        let _ = policy.check_host_loopback(port, Some("fuzz"));
    }
    let blocked = match ip {
        IpAddr::V4(a) => floor(a),
        IpAddr::V6(a) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(floor),
    };
    if blocked {
        for v in [
            ALLOW_ALL.check_resolved(ip, port, None),
            ALLOW_ALL.check(&Destination::Ip(ip), port, None),
        ] {
            assert!(!v.allowed, "{ip}:{port} allowed under allow-all: {}", v.reason);
        }
    }
});
