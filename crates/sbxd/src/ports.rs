//! Published ports: host TCP ports forwarded into a sandbox, as Docker
//! Sandboxes' `sbx run -p` and `sbx port publish` do.
//!
//! A spec is `[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]`. The host
//! address defaults to 127.0.0.1, so a published port is reachable only from
//! this machine unless another address is named. A missing host port means
//! one the OS picks, anew each time the sandbox starts. The sandbox network
//! is IPv4 and TCP only, so the protocol is `tcp` or `tcp4` (the same thing
//! here); Docker's `tcp6` and `udp*` are refused with the reason.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// A published port as stored with its sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub host_ip: Ipv4Addr,
    /// 0: the OS picks one when the sandbox starts.
    pub host_port: u16,
    pub sandbox_port: u16,
}

impl Port {
    /// Whether two ports would want the same host socket. An unspecified
    /// address (0.0.0.0) takes the port on every address.
    pub fn overlaps(&self, other: &Port) -> bool {
        self.host_port != 0
            && self.host_port == other.host_port
            && (self.host_ip == other.host_ip
                || self.host_ip.is_unspecified()
                || other.host_ip.is_unspecified())
    }

    /// `127.0.0.1:8080->3000/tcp4`, with `bound` (the port the OS gave)
    /// standing in for an ephemeral host port, or `*` if there is none yet.
    pub fn display(&self, bound: Option<u16>) -> String {
        let host = match (self.host_port, bound) {
            (0, Some(p)) => p.to_string(),
            (0, None) => "*".into(),
            (p, _) => p.to_string(),
        };
        format!("{}:{host}->{}/tcp4", self.host_ip, self.sandbox_port)
    }
}

/// A port as asked for on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    pub host_ip: Ipv4Addr,
    /// `None`: not given (ephemeral when publishing, any when unpublishing).
    pub host_port: Option<u16>,
    pub sandbox_port: u16,
}

impl Spec {
    pub fn port(&self) -> Port {
        Port {
            host_ip: self.host_ip,
            host_port: self.host_port.unwrap_or(0),
            sandbox_port: self.sandbox_port,
        }
    }

    /// Whether unpublishing this spec removes `port`, which is bound to
    /// `bound` if it is listening. Without a host port, every host port for
    /// the sandbox port and host address matches, as in Docker.
    pub fn matches(&self, port: &Port, bound: Option<u16>) -> bool {
        self.host_ip == port.host_ip
            && self.sandbox_port == port.sandbox_port
            && self
                .host_port
                .is_none_or(|p| p == port.host_port || Some(p) == bound)
    }
}

impl fmt::Display for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host_port {
            Some(p) => write!(f, "{}:{p}:{}", self.host_ip, self.sandbox_port),
            None => write!(f, "{}::{}", self.host_ip, self.sandbox_port),
        }
    }
}

fn port_number(s: &str, what: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!(
            "{what} must be a number from 1 to 65535, not {s:?}"
        )),
        Ok(p) => Ok(p),
    }
}

/// Parses `[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]`.
pub fn parse(spec: &str) -> Result<Spec, String> {
    let bad = |why: &str| format!("port {spec:?}: {why}");
    let (body, protocol) = match spec.split_once('/') {
        Some((b, p)) => (b, p.to_ascii_lowercase()),
        None => (spec, "tcp4".to_owned()),
    };
    match protocol.as_str() {
        "tcp" | "tcp4" => {}
        "tcp6" => return Err(bad("the sandbox network is IPv4 only; use tcp or tcp4")),
        "udp" | "udp4" | "udp6" => {
            return Err(bad(
                "only TCP ports can be published (sandboxes have no UDP)",
            ));
        }
        _ => return Err(bad("protocol must be tcp or tcp4")),
    }
    if body.starts_with('[') || body.matches(':').count() > 2 {
        return Err(bad("host addresses are IPv4 only"));
    }
    let parts: Vec<&str> = body.split(':').collect();
    let (ip, host, sandbox) = match parts.as_slice() {
        [sandbox] => (None, None, *sandbox),
        [host, sandbox] => (None, Some(*host), *sandbox),
        [ip, host, sandbox] => (Some(*ip), Some(*host).filter(|h| !h.is_empty()), *sandbox),
        _ => return Err(bad("expected [[HOST_IP:]HOST_PORT:]SANDBOX_PORT")),
    };
    let host_ip = match ip {
        None => Ipv4Addr::LOCALHOST,
        Some(ip) => {
            let ip: Ipv4Addr = ip
                .parse()
                .map_err(|_| bad(&format!("{ip:?} is not an IPv4 address")))?;
            if ip.is_multicast() || ip.is_broadcast() {
                return Err(bad(&format!("{ip} cannot be listened on")));
            }
            ip
        }
    };
    let host_port = host
        .map(|h| port_number(h, "host port").map_err(|e| bad(&e)))
        .transpose()?;
    let sandbox_port = port_number(sandbox, "sandbox port").map_err(|e| bad(&e))?;
    Ok(Spec {
        host_ip,
        host_port,
        sandbox_port,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn spec(ip: [u8; 4], host: Option<u16>, sandbox: u16) -> Spec {
        Spec {
            host_ip: Ipv4Addr::from(ip),
            host_port: host,
            sandbox_port: sandbox,
        }
    }

    #[test]
    fn parses_dockers_forms() {
        assert_eq!(parse("3000").unwrap(), spec([127, 0, 0, 1], None, 3000));
        assert_eq!(
            parse("8080:3000").unwrap(),
            spec([127, 0, 0, 1], Some(8080), 3000)
        );
        assert_eq!(
            parse("0.0.0.0:8080:3000").unwrap(),
            spec([0, 0, 0, 0], Some(8080), 3000)
        );
        assert_eq!(
            parse("127.0.0.1::3000").unwrap(),
            spec([127, 0, 0, 1], None, 3000)
        );
        assert_eq!(parse("8080:3000/tcp").unwrap(), parse("8080:3000").unwrap());
        assert_eq!(
            parse("8080:3000/TCP4").unwrap(),
            parse("8080:3000").unwrap()
        );
    }

    #[test]
    fn refuses_what_cannot_work() {
        for (s, why) in [
            ("9090/udp", "only TCP"),
            ("9090/udp6", "only TCP"),
            ("9090/tcp6", "IPv4 only"),
            ("9090/sctp", "protocol"),
            ("[::1]:8080:3000", "IPv4 only"),
            ("::1:8080:3000", "IPv4 only"),
            ("localhost:8080:3000", "not an IPv4"),
            ("224.0.0.1:8080:3000", "cannot be listened"),
            ("0", "1 to 65535"),
            ("65536", "1 to 65535"),
            ("8080:", "sandbox port"),
            (":3000", "host port"),
            ("", "sandbox port"),
            ("abc", "sandbox port"),
        ] {
            let e = parse(s).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
    }

    #[test]
    fn overlap_and_display() {
        let a = parse("8080:3000").unwrap().port();
        let b = parse("8080:4000").unwrap().port();
        let any = parse("0.0.0.0:8080:5000").unwrap().port();
        let other_ip = parse("10.0.0.1:8080:3000").unwrap().port();
        let ephemeral = parse("3000").unwrap().port();
        assert!(a.overlaps(&b) && a.overlaps(&any) && any.overlaps(&other_ip));
        assert!(!a.overlaps(&other_ip));
        assert!(!ephemeral.overlaps(&ephemeral), "the OS keeps those apart");
        assert_eq!(a.display(None), "127.0.0.1:8080->3000/tcp4");
        assert_eq!(ephemeral.display(Some(53123)), "127.0.0.1:53123->3000/tcp4");
        assert_eq!(ephemeral.display(None), "127.0.0.1:*->3000/tcp4");
    }

    #[test]
    fn unpublish_matching() {
        let fixed = parse("8080:3000").unwrap().port();
        let ephemeral = parse("3000").unwrap().port();
        let by_sandbox_port = parse("3000").unwrap();
        assert!(by_sandbox_port.matches(&fixed, Some(8080)));
        assert!(by_sandbox_port.matches(&ephemeral, None));
        assert!(parse("8080:3000").unwrap().matches(&fixed, None));
        assert!(!parse("8081:3000").unwrap().matches(&fixed, Some(8080)));
        // An ephemeral port can be named by the port it was given.
        assert!(
            parse("53123:3000")
                .unwrap()
                .matches(&ephemeral, Some(53123))
        );
        assert!(
            !parse("0.0.0.0:8080:3000")
                .unwrap()
                .matches(&fixed, Some(8080))
        );
        assert!(!parse("8080:3001").unwrap().matches(&fixed, Some(8080)));
    }
}
