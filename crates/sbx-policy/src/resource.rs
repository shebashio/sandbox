//! What a network rule names: a host pattern, an IP network, or every host,
//! each optionally limited to one port. Syntax follows Docker Sandboxes:
//!
//! | Resource | Matches |
//! |---|---|
//! | `example.com` | that host, any port (not its subdomains) |
//! | `*.example.com` | exactly one label under it (`api.example.com`) |
//! | `**.example.com` | any depth under it (not `example.com` itself) |
//! | `example.com:443` | that host on port 443 only |
//! | `10.0.0.0/8`, `10.1.2.3`, `[2001:db8::1]:22`, `2001:db8::/32` | IP networks |
//! | `**` | every host and address |
//!
//! Matching is case-insensitive. A bare `*` is refused (say `**` for
//! everything), as is a bare IPv6 address (write `[addr]:port` or
//! `addr/128`). Wildcards are whole labels only.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::PolicyError;
use crate::net::Cidr;

/// Longest hostname DNS allows.
const MAX_HOST: usize = 253;
/// Longest DNS label.
const MAX_LABEL: usize = 63;

/// A host pattern, stored lowercase without a trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    Exact(String),
    /// `*.suffix`: exactly one more label.
    OneLevel(String),
    /// `**.suffix`: one or more labels.
    AnyDepth(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Host(HostPattern),
    Net(Cidr),
    /// `**`
    All,
}

/// A parsed rule resource. Displays back in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Resource {
    pub target: Target,
    pub port: Option<u16>,
}

/// Where a connection is going: a name (as the sandbox asked for it) or an
/// address, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    Host(String),
    Ip(IpAddr),
}

impl Destination {
    /// Parses `host` or an IP address (IPv6 may be bracketed). Names are
    /// normalised: lowercase, no trailing dot.
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        let bare = s
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = IpAddr::from_str(bare) {
            return Ok(Self::Ip(ip));
        }
        Ok(Self::Host(normalise_host(s)?))
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(h) => f.write_str(h),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Lowercase, trailing dot removed, every label `[a-z0-9_-]{1,63}` not
/// starting or ending with `-`, and the last label not all digits: no host
/// name has a numeric top-level label (RFC 3696 §2), and accepting one would
/// let `1.2.3.4.` be a host while `1.2.3.4` is an address.
pub fn normalise_host(s: &str) -> Result<String, PolicyError> {
    let h = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if h.is_empty() || h.len() > MAX_HOST {
        return Err(PolicyError::Invalid(format!("{s:?} is not a host name")));
    }
    for label in h.split('.') {
        let ok = !label.is_empty()
            && label.len() <= MAX_LABEL
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !ok {
            return Err(PolicyError::Invalid(format!(
                "{s:?} is not a host name (label {label:?})"
            )));
        }
    }
    if h.rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(PolicyError::Invalid(format!(
            "{s:?} is not a host name (it ends in a number); write an IP address as a.b.c.d or a CIDR"
        )));
    }
    Ok(h)
}

fn parse_port(p: &str, whole: &str) -> Result<u16, PolicyError> {
    match p.parse::<u16>() {
        Ok(n) if n > 0 && !p.starts_with('+') && !p.starts_with('0') => Ok(n),
        _ => Err(PolicyError::Invalid(format!(
            "{whole:?}: port {p:?} must be 1-65535"
        ))),
    }
}

impl FromStr for Resource {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(PolicyError::Invalid("empty resource".into()));
        }
        // [v6] or [v6]:port
        if let Some(rest) = s.strip_prefix('[') {
            let (addr, after) = rest
                .split_once(']')
                .ok_or_else(|| PolicyError::Invalid(format!("{s:?}: missing ']'")))?;
            let ip = addr
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| PolicyError::Invalid(format!("{s:?}: bad IPv6 address")))?;
            let port = match after {
                "" => None,
                p => Some(parse_port(
                    p.strip_prefix(':')
                        .ok_or_else(|| PolicyError::Invalid(format!("{s:?}: expected ':port'")))?,
                    s,
                )?),
            };
            return Ok(Self {
                target: Target::Net(Cidr::host(IpAddr::V6(ip))),
                port,
            });
        }
        // An IPv6 network (has '/' and more than one ':').
        if s.matches(':').count() > 1 {
            if s.contains('/') {
                return Ok(Self {
                    target: Target::Net(s.parse()?),
                    port: None,
                });
            }
            return Err(PolicyError::Invalid(format!(
                "{s:?}: write a single IPv6 address as [addr]:port or addr/128"
            )));
        }
        let (body, port) = match s.rsplit_once(':') {
            Some((b, p)) => (b, Some(parse_port(p, s)?)),
            None => (s, None),
        };
        let target = if body == "**" {
            Target::All
        } else if body == "*" {
            return Err(PolicyError::Invalid(
                "a bare '*' is not a rule; use \"**\" to mean every host".into(),
            ));
        } else if body.contains('/') || body.parse::<std::net::Ipv4Addr>().is_ok() {
            Target::Net(body.parse()?)
        } else if let Some(suffix) = body.strip_prefix("**.") {
            Target::Host(HostPattern::AnyDepth(normalise_host(suffix)?))
        } else if let Some(suffix) = body.strip_prefix("*.") {
            Target::Host(HostPattern::OneLevel(normalise_host(suffix)?))
        } else if body.contains('*') {
            return Err(PolicyError::Invalid(format!(
                "{s:?}: '*' and '**' are only allowed as the first label"
            )));
        } else {
            Target::Host(HostPattern::Exact(normalise_host(body)?))
        };
        Ok(Self { target, port })
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bracket_v6 =
            matches!(&self.target, Target::Net(c) if c.is_single_v6()) && self.port.is_some();
        match &self.target {
            Target::All => f.write_str("**")?,
            Target::Host(HostPattern::Exact(h)) => f.write_str(h)?,
            Target::Host(HostPattern::OneLevel(h)) => write!(f, "*.{h}")?,
            Target::Host(HostPattern::AnyDepth(h)) => write!(f, "**.{h}")?,
            Target::Net(c) if bracket_v6 => write!(f, "[{}]", c.addr())?,
            Target::Net(c) => write!(f, "{c}")?,
        }
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        Ok(())
    }
}

impl Serialize for Resource {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Resource {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl HostPattern {
    /// Whether `host` (normalised) matches.
    pub fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(h) => host == h,
            Self::OneLevel(suffix) => host
                .strip_suffix(suffix.as_str())
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
            Self::AnyDepth(suffix) => host
                .strip_suffix(suffix.as_str())
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|labels| !labels.is_empty()),
        }
    }
}

impl Resource {
    /// Whether this resource covers `dest`, on `port` when given (`None`:
    /// any port, as for "may this name resolve at all").
    pub fn matches(&self, dest: &Destination, port: Option<u16>) -> bool {
        if let (Some(want), Some(p)) = (self.port, port)
            && want != p
        {
            return false;
        }
        match (&self.target, dest) {
            (Target::All, _) => true,
            (Target::Host(p), Destination::Host(h)) => p.matches(h),
            (Target::Net(c), Destination::Ip(ip)) => c.contains(*ip),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn r(s: &str) -> Resource {
        s.parse().unwrap()
    }
    fn host(s: &str) -> Destination {
        Destination::parse(s).unwrap()
    }

    #[test]
    fn round_trips_canonically() {
        for (input, canon) in [
            ("Example.COM.", "example.com"),
            ("*.example.com", "*.example.com"),
            ("**.Example.com:443", "**.example.com:443"),
            ("**", "**"),
            ("**:22", "**:22"),
            ("10.1.2.3", "10.1.2.3/32"),
            ("10.1.2.3:22", "10.1.2.3/32:22"),
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("10.1.2.3/8", "10.0.0.0/8"),
            ("[2001:db8::1]:22", "[2001:db8::1]:22"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("[2001:db8::1]", "2001:db8::1/128"),
            ("1password.com", "1password.com"),
            ("123.example.com", "123.example.com"),
            ("example.c0m", "example.c0m"),
        ] {
            assert_eq!(r(input).to_string(), canon, "{input}");
            assert_eq!(r(canon), r(input), "{canon}");
        }
    }

    #[test]
    fn refuses_bad_resources() {
        for bad in [
            "",
            "*",
            "*:443",
            "a.*.com",
            "ex*ample.com",
            "example.com:0",
            "example.com:65536",
            "example.com:x",
            "2001:db8::1",
            "-bad.com",
            "bad-.com",
            "a..com",
            "a b.com",
            "10.0.0.0/33",
            "[::1",
            "[::1]x",
            "example.com:+1",
            "example.com:080",
            // A name that ends in a number would print as an IP address
            // (or as nothing like one) and re-parse as something else.
            "66.7.66.7.",
            "1.2.3.4.",
            "1.2.3",
            "*.0",
            "**.10:443",
            "example.123",
        ] {
            assert!(
                bad.parse::<Resource>().is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn host_patterns_match_like_docker() {
        let d = host("api.example.com");
        assert!(r("api.example.com").matches(&d, Some(443)));
        assert!(r("*.example.com").matches(&d, Some(443)));
        assert!(r("**.example.com").matches(&d, Some(443)));
        assert!(!r("example.com").matches(&d, Some(443)));

        let deep = host("a.b.example.com");
        assert!(!r("*.example.com").matches(&deep, None));
        assert!(r("**.example.com").matches(&deep, None));

        // Wildcards never cover the apex, and suffixes match on label edges.
        let apex = host("example.com");
        assert!(!r("*.example.com").matches(&apex, None));
        assert!(!r("**.example.com").matches(&apex, None));
        assert!(!r("**.example.com").matches(&host("badexample.com"), None));
        assert!(!r("*.example.com").matches(&host("x.badexample.com"), None));
    }

    #[test]
    fn ports_and_addresses() {
        let d = host("example.com");
        assert!(r("example.com").matches(&d, Some(22)));
        assert!(r("example.com:443").matches(&d, Some(443)));
        assert!(!r("example.com:443").matches(&d, Some(80)));
        assert!(r("example.com:443").matches(&d, None));
        assert!(r("**").matches(&d, Some(1)));
        assert!(r("**").matches(&host("10.0.0.1"), Some(1)));
        assert!(r("10.0.0.0/8").matches(&host("10.9.9.9"), Some(5)));
        assert!(!r("10.0.0.0/8").matches(&host("11.0.0.1"), Some(5)));
        // Names never match IP rules, and IPs never match name rules.
        assert!(!r("10.0.0.0/8").matches(&d, None));
        assert!(!r("example.com").matches(&host("10.0.0.1"), None));
        assert!(r("[2001:db8::1]:22").matches(&host("[2001:db8::1]"), Some(22)));
    }

    #[test]
    fn serde_uses_the_canonical_string() {
        let json = serde_json::to_string(&r("**.Example.com:443")).unwrap();
        assert_eq!(json, "\"**.example.com:443\"");
        assert_eq!(
            serde_json::from_str::<Resource>(&json).unwrap(),
            r("**.example.com:443")
        );
        assert!(serde_json::from_str::<Resource>("\"*\"").is_err());
    }
}
