//! The sandbox's only DNS server. It never forwards a query: a name the
//! policy lets the sandbox reach gets an address from a private pool
//! ([`FAKE_POOL`]), remembered for this boot, and everything else is
//! NXDOMAIN. A connection to a pool address is then judged by the *name*, and
//! the gateway resolves that name on the host itself, so the guest never
//! learns or chooses a real address.
//!
//! The codec is deliberately small: one question, no compression in the
//! query, A answers only.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use sbx_policy::{Policy, Verdict};

use crate::{GATEWAY_IP, HOST_ALIAS};

/// Addresses handed out for names: 198.18.0.0/15 (RFC 2544 benchmarking),
/// which the policy hard-denies as a destination, so one can only ever be
/// reached through the name it stands for.
pub const FAKE_POOL: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);
/// Pool indexes in use: the whole /15 but its first and last address.
const POOL_FIRST: u32 = 1;
const POOL_LAST: u32 = (1 << (32 - FAKE_POOL.1)) - 2;

/// Answers stay short: a name keeps its address for this boot, but the pool
/// wraps after [`POOL_LAST`] names and an address is then reused.
const TTL_SECS: u32 = 60;

const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
enum Rcode {
    NoError = 0,
    FormErr = 1,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

/// One parsed question.
#[derive(Debug, PartialEq, Eq)]
struct Question<'a> {
    /// Lowercase, dot-separated, no trailing dot; `None` if a label holds a
    /// byte no host name can (so it cannot be allowed).
    name: Option<String>,
    qtype: u16,
    qclass: u16,
    /// The question as sent, echoed back unchanged (case included).
    raw: &'a [u8],
}

/// The request header fields a reply echoes.
struct Header {
    id: u16,
    rd: bool,
}

/// Parses a query. `Err(None)`: not a query at all, drop it. `Err(Some)`:
/// answer with that code and no question.
fn parse(msg: &[u8]) -> Result<(Header, Question<'_>), (Option<Header>, Rcode)> {
    if msg.len() < HEADER {
        return Err((None, Rcode::FormErr));
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let h = Header {
        id,
        rd: flags & FLAG_RD != 0,
    };
    if flags & FLAG_QR != 0 {
        return Err((None, Rcode::FormErr));
    }
    if (flags >> 11) & 0xf != 0 {
        return Err((Some(h), Rcode::NotImp));
    }
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err((Some(h), Rcode::FormErr));
    }
    let mut at = HEADER;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut wire_len = 0usize;
    loop {
        let Some(&len) = msg.get(at) else {
            return Err((Some(h), Rcode::FormErr));
        };
        let len = usize::from(len);
        wire_len += len + 1;
        if len > MAX_LABEL || wire_len > MAX_NAME {
            // Over-long labels, and compression pointers (0xc0..), which a
            // query has no reason to use.
            return Err((Some(h), Rcode::FormErr));
        }
        at += 1;
        if len == 0 {
            break;
        }
        let Some(label) = msg.get(at..at + len) else {
            return Err((Some(h), Rcode::FormErr));
        };
        labels.push(label);
        at += len;
    }
    let Some(tail) = msg.get(at..at + 4) else {
        return Err((Some(h), Rcode::FormErr));
    };
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    let ok_byte = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_';
    let name = labels.iter().all(|l| l.iter().all(ok_byte)).then(|| {
        labels
            .iter()
            .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(".")
    });
    Ok((
        h,
        Question {
            name,
            qtype,
            qclass,
            raw: &msg[HEADER..at + 4],
        },
    ))
}

fn reply(h: &Header, rcode: Rcode, question: Option<&[u8]>, answer: Option<Ipv4Addr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&h.id.to_be_bytes());
    let mut flags = FLAG_QR | FLAG_RA | rcode as u16;
    if h.rd {
        flags |= FLAG_RD;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&u16::from(question.is_some()).to_be_bytes());
    out.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    if let Some(q) = question {
        out.extend_from_slice(q);
    }
    if let Some(ip) = answer {
        // The name is the question's, by pointer to offset 12.
        out.extend_from_slice(&[0xc0, HEADER as u8]);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&TTL_SECS.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// What a query was answered with, for logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An address for an allowed name (or the host alias).
    Answered(String, Ipv4Addr),
    /// An allowed name, asked for a type other than A.
    NoData(String),
    /// Not a name the sandbox may reach, and why.
    Refused(String, Verdict),
    /// Malformed, or not a query.
    Invalid,
}

/// The fake-address pool and the server built on it. See the module docs.
#[derive(Debug)]
pub(crate) struct FakeDns {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    next: u32,
}

impl Default for FakeDns {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            next: POOL_FIRST,
        }
    }
}

impl FakeDns {
    /// The name a pool address was handed out for.
    pub(crate) fn name_of(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    /// The address standing for `name`, handing out a new one if needed. On
    /// wrapping, the oldest address is taken back from its old name.
    fn address_for(&mut self, name: &str) -> Ipv4Addr {
        if let Some(ip) = self.by_name.get(name) {
            return *ip;
        }
        let ip = Ipv4Addr::from(u32::from(FAKE_POOL.0) + self.next);
        self.next = if self.next >= POOL_LAST {
            POOL_FIRST
        } else {
            self.next + 1
        };
        if let Some(old) = self.by_ip.insert(ip, name.to_owned()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name.to_owned(), ip);
        ip
    }

    /// Answers one query from `sandbox` under `policy`. `None`: send nothing.
    pub(crate) fn answer(
        &mut self,
        query: &[u8],
        policy: &Policy,
        sandbox: &str,
    ) -> (Option<Vec<u8>>, Outcome) {
        let (h, q) = match parse(query) {
            Ok(v) => v,
            Err((Some(h), rcode)) => return (Some(reply(&h, rcode, None, None)), Outcome::Invalid),
            Err((None, _)) => return (None, Outcome::Invalid),
        };
        let refused = |reason: &str| Verdict {
            allowed: false,
            rule: None,
            reason: reason.into(),
        };
        let shown = q.name.clone().unwrap_or_else(|| "<invalid name>".into());
        if q.qclass != CLASS_IN {
            return (
                Some(reply(&h, Rcode::Refused, Some(q.raw), None)),
                Outcome::Refused(shown, refused("not an Internet-class query")),
            );
        }
        let Some(name) = q.name else {
            return (
                Some(reply(&h, Rcode::NxDomain, Some(q.raw), None)),
                Outcome::Refused(shown, refused("not a host name")),
            );
        };
        let ip = if name == HOST_ALIAS {
            Some(GATEWAY_IP)
        } else {
            let verdict = policy.check_name(&name, Some(sandbox));
            if !verdict.allowed {
                return (
                    Some(reply(&h, Rcode::NxDomain, Some(q.raw), None)),
                    Outcome::Refused(name, verdict),
                );
            }
            None
        };
        if q.qtype != TYPE_A {
            return (
                Some(reply(&h, Rcode::NoError, Some(q.raw), None)),
                Outcome::NoData(name),
            );
        }
        let ip = ip.unwrap_or_else(|| self.address_for(&name));
        (
            Some(reply(&h, Rcode::NoError, Some(q.raw), Some(ip))),
            Outcome::Answered(name, ip),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sbx_policy::{Decision, Preset, Scope};

    /// A query for `name` of type `qtype`, id 0x1234, RD set.
    pub(crate) fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.').filter(|l| !l.is_empty()) {
            q.push(u8::try_from(label.len()).unwrap());
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    /// The rcode and A answer of a reply.
    pub(crate) fn decode(reply: &[u8]) -> (u16, Option<Ipv4Addr>) {
        let rcode = u16::from_be_bytes([reply[2], reply[3]]) & 0xf;
        let ancount = u16::from_be_bytes([reply[6], reply[7]]);
        let ip = (ancount == 1).then(|| {
            let o: [u8; 4] = reply[reply.len() - 4..].try_into().unwrap();
            Ipv4Addr::from(o)
        });
        (rcode, ip)
    }

    fn policy() -> Policy {
        let mut p = Policy::init(Preset::DenyAll);
        p.create("test", "deny-all").unwrap();
        p.set_default("test").unwrap();
        p.add(
            Decision::Allow,
            "github.com".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
        p.add(
            Decision::Allow,
            "*.example.com:443".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
        p.add(
            Decision::Deny,
            "bad.example.com".parse().unwrap(),
            &Scope::Default,
        )
        .unwrap();
        p
    }

    fn in_pool(ip: Ipv4Addr) -> bool {
        u32::from(ip) >> (32 - FAKE_POOL.1) == u32::from(FAKE_POOL.0) >> (32 - FAKE_POOL.1)
    }

    #[test]
    fn allowed_names_get_stable_pool_addresses() {
        let p = policy();
        let mut d = FakeDns::default();
        let (r, out) = d.answer(&query("GitHub.com", TYPE_A), &p, "sb");
        let r = r.unwrap();
        let (rcode, ip) = decode(&r);
        assert_eq!(rcode, 0);
        let ip = ip.unwrap();
        assert!(in_pool(ip), "{ip}");
        assert_eq!(out, Outcome::Answered("github.com".into(), ip));
        assert_eq!(d.name_of(ip), Some("github.com"));
        // Same id, RD echoed, question echoed with its case.
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_ne!(u16::from_be_bytes([r[2], r[3]]) & FLAG_RD, 0);
        assert!(r.windows(6).any(|w| w == b"GitHub"));

        let again = decode(&d.answer(&query("github.com.", TYPE_A), &p, "sb").0.unwrap());
        assert_eq!(again, (0, Some(ip)));
        let other = decode(
            &d.answer(&query("api.example.com", TYPE_A), &p, "sb")
                .0
                .unwrap(),
        );
        assert_ne!(other.1.unwrap(), ip);
    }

    #[test]
    fn everything_else_is_nxdomain_or_empty() {
        let p = policy();
        let mut d = FakeDns::default();
        for name in [
            "example.org",
            "bad.example.com",
            "example.com",
            "localhost",
            "a.b.example.com",
        ] {
            let (r, out) = d.answer(&query(name, TYPE_A), &p, "sb");
            assert_eq!(decode(&r.unwrap()), (3, None), "{name}");
            assert!(
                matches!(&out, Outcome::Refused(n, v) if n == name && !v.allowed),
                "{out:?}"
            );
        }
        // AAAA for an allowed name: no error, no answer, so clients use IPv4.
        let (r, out) = d.answer(&query("github.com", 28), &p, "sb");
        assert_eq!(decode(&r.unwrap()), (0, None));
        assert_eq!(out, Outcome::NoData("github.com".into()));
        // No policy: nothing resolves.
        let (r, _) = d.answer(&query("github.com", TYPE_A), &Policy::default(), "sb");
        assert_eq!(decode(&r.unwrap()).0, 3);
        // A name with bytes no host has.
        let mut odd = query("github.com", TYPE_A);
        odd[13] = b'*';
        assert_eq!(decode(&d.answer(&odd, &p, "sb").0.unwrap()).0, 3);
    }

    #[test]
    fn the_host_alias_is_the_gateway() {
        let mut d = FakeDns::default();
        let (r, _) = d.answer(
            &query(HOST_ALIAS, TYPE_A),
            &Policy::init(Preset::DenyAll),
            "sb",
        );
        assert_eq!(decode(&r.unwrap()), (0, Some(GATEWAY_IP)));
    }

    #[test]
    fn malformed_queries() {
        let p = policy();
        let mut d = FakeDns::default();
        // Too short, or a response: dropped.
        assert_eq!(d.answer(&[0; 5], &p, "sb").0, None);
        let mut resp = query("github.com", TYPE_A);
        resp[2] |= 0x80;
        assert_eq!(d.answer(&resp, &p, "sb").0, None);
        // Another opcode.
        let mut notify = query("github.com", TYPE_A);
        notify[2] |= 4 << 3;
        assert_eq!(decode(&d.answer(&notify, &p, "sb").0.unwrap()).0, 4);
        // Two questions, a pointer, a truncated name, another class.
        let mut two = query("github.com", TYPE_A);
        two[5] = 2;
        let mut ptr = query("github.com", TYPE_A);
        ptr[12] = 0xc0;
        let short = query("github.com", TYPE_A)[..16].to_vec();
        for q in [two, ptr, short] {
            assert_eq!(decode(&d.answer(&q, &p, "sb").0.unwrap()).0, 1);
        }
        let mut chaos = query("github.com", TYPE_A);
        let n = chaos.len();
        chaos[n - 1] = 3;
        assert_eq!(decode(&d.answer(&chaos, &p, "sb").0.unwrap()).0, 5);
    }

    #[test]
    fn the_pool_wraps_and_forgets_the_oldest() {
        let mut d = FakeDns {
            next: POOL_LAST,
            ..FakeDns::default()
        };
        let last = d.address_for("a.test");
        let first = d.address_for("b.test");
        assert_eq!(u32::from(first) - u32::from(FAKE_POOL.0), POOL_FIRST);
        assert_eq!(u32::from(last), u32::from(Ipv4Addr::new(198, 19, 255, 254)));
        d.next = POOL_LAST;
        let reused = d.address_for("c.test");
        assert_eq!(reused, last);
        assert_eq!(d.name_of(last), Some("c.test"));
        assert!(!d.by_name.contains_key("a.test"));
    }

    #[test]
    fn never_panics_on_random_queries() {
        let p = Policy::init(Preset::AllowAll);
        let mut d = FakeDns::default();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = query("www.github.com", TYPE_A);
        for _ in 0..200_000 {
            let mut q = base.clone();
            q.truncate(usize::try_from(next() % 40).unwrap());
            for _ in 0..(next() % 4) {
                if q.is_empty() {
                    break;
                }
                let at = usize::try_from(next()).unwrap() % q.len();
                q[at] = next() as u8;
            }
            if let (Some(r), _) = d.answer(&q, &p, "sb") {
                assert!(r.len() >= HEADER);
            }
        }
    }
}
