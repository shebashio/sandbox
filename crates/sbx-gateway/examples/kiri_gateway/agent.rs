//! Native provider egress. The operator stages /lab/upstream before /lab/start.
//! Never resolve guest names on the host or reload pins during a boot.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use rustls::server::Acceptor;
use sbx_gateway::{Config, Conn, HTTPS_PORT, HostNetwork, Upstream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{Result, https_policy};

// Snapshot of the reviewed agent endpoints in sbx_policy::presets::BALANCED.
// Adding a local policy rule must never implicitly expand native access.
pub(super) fn hosts(template: &str) -> Result<&'static [&'static str]> {
    match template {
        "claude" => Ok(&[
            "api.anthropic.com",
            "claude.ai",
            "claude.com",
            "platform.claude.com",
            "mcp-proxy.anthropic.com",
            "code.claude.com",
        ]),
        "codex" => Ok(&["api.openai.com", "auth.openai.com", "chatgpt.com"]),
        "gemini" => Ok(&[
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "cloudcode-pa.googleapis.com",
        ]),
        _ => Err("invalid agent template".into()),
    }
}

pub(super) const MAX_FILE: u64 = 64 * 1024;

pub(super) fn config(dir: &Path, slot: &str, template: &str) -> Result<Config> {
    if !matches!(slot, "a" | "b") {
        return Err("invalid allocation".into());
    }
    let approved = hosts(template)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("upstream"))?;
    if !file.metadata()?.is_file() {
        return Err("expected regular upstream file".into());
    }
    let mut data = String::new();
    file.take(MAX_FILE + 1).read_to_string(&mut data)?;
    let pins = Pins::parse(approved, &data)?;
    Ok(Config {
        sandbox: slot.into(),
        policy: https_policy(approved)?,
        events: Arc::new(super::Audit),
        interception: None,
        upstream: Arc::new(pins),
    })
}

pub(super) fn public(ip: Ipv4Addr) -> bool {
    // SBX also checks hard denies on each answer. Additionally exclude test
    // networks, the deprecated 6to4 relay prefix and Azure's platform VIP.
    sbx_policy::hard_deny(ip.into()).is_none()
        && !ip.is_documentation()
        && !matches!(ip.octets(), [192, 88, 99, _] | [168, 63, 129, 16])
}

#[derive(Debug)]
struct Pins(BTreeMap<&'static str, Vec<SocketAddr>>);

impl Pins {
    fn parse(approved: &'static [&'static str], data: &str) -> Result<Self> {
        if data.len() as u64 > MAX_FILE {
            return Err("oversized upstream file".into());
        }
        let mut pins: BTreeMap<_, _> = approved.iter().map(|&h| (h, Vec::new())).collect();
        for line in data.lines() {
            let (host, address) = line.split_once(' ').ok_or("invalid upstream line")?;
            let entries = pins.get_mut(host).ok_or("unapproved upstream name")?;
            let ip = address.parse::<Ipv4Addr>()?;
            if !public(ip) {
                return Err("non-public upstream address".into());
            }
            let addr = SocketAddr::from((ip, HTTPS_PORT));
            if !entries.contains(&addr) {
                entries.push(addr);
            }
        }
        if pins.values().any(Vec::is_empty) {
            return Err("incomplete upstream file".into());
        }
        Ok(Self(pins))
    }

    // SBX passes only a socket address to connect. On shared CDNs allow
    // exactly the approved names pinned to this particular address.
    fn names_for(&self, dest: SocketAddr) -> io::Result<Vec<&'static str>> {
        if let SocketAddr::V4(addr) = dest
            && addr.port() == HTTPS_PORT
            && public(*addr.ip())
        {
            let names: Vec<_> = self
                .0
                .iter()
                .filter(|(_, addresses)| addresses.contains(&dest))
                .map(|(&host, _)| host)
                .collect();
            if !names.is_empty() {
                return Ok(names);
            }
        }
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[async_trait::async_trait]
impl Upstream for Pins {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if port == HTTPS_PORT
            && let Some(addresses) = self.0.get(host)
        {
            return Ok(addresses.clone());
        }
        Err(io::ErrorKind::PermissionDenied.into())
    }

    async fn connect(&self, dest: SocketAddr) -> io::Result<Box<dyn Conn>> {
        let names = self.names_for(dest)?;
        // Only use the timed TCP dialer, never HostNetwork::resolve.
        let conn = HostNetwork.connect(dest).await?;
        Ok(Box::new(Https::new(conn, move |sni| names.contains(&sni))))
    }
}

// SBX's pump holds the entire first TLS record and passes it to write_all
// in one chunk. Its general-purpose relay also accepts plaintext and absent
// SNI. Require a readable, pinned ClientHello here before either direction
// can pass bytes. The guest still authenticates the provider end to end.
pub(super) struct Https {
    pinned: Box<dyn Fn(&str) -> bool + Send>,
    conn: Box<dyn Conn>,
    gate: Gate,
}

impl Https {
    pub(super) fn new(conn: Box<dyn Conn>, pinned: impl Fn(&str) -> bool + Send + 'static) -> Self {
        Self {
            conn,
            pinned: Box::new(pinned),
            gate: Gate::Waiting(None),
        }
    }

    // Recheck the negotiated name, even if a different name still uses
    // this IP. Once revoked, this socket cannot be reopened by a later edit.
    fn recheck(&mut self) {
        if let Gate::Open(name) = &self.gate
            && !(self.pinned)(name)
        {
            self.gate = Gate::Closed;
        }
    }
}

enum Gate {
    Waiting(Option<Waker>),
    Open(String),
    Closed,
}

impl Gate {
    fn finish(&mut self, next: Self) {
        if let Self::Waiting(reader) = self {
            if let Some(waker) = reader.take() {
                waker.wake();
            }
            *self = next;
        }
    }
}

impl AsyncRead for Https {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.recheck();
        match &mut self.gate {
            Gate::Waiting(waker) => {
                *waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Gate::Open(_) => Pin::new(&mut self.conn).poll_read(cx, buf),
            Gate::Closed => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Https {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.recheck();
        if matches!(self.gate, Gate::Open(_)) {
            return Pin::new(&mut self.conn).poll_write(cx, buf);
        }
        let Some(name) = hello_name(buf)
            .filter(|name| matches!(self.gate, Gate::Waiting(_)) && (self.pinned)(name))
        else {
            self.gate.finish(Gate::Closed);
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        };
        // Pending consumes nothing. A cancelled write may be retried with
        // different bytes, which must pass the same check.
        let result = std::task::ready!(Pin::new(&mut self.conn).poll_write(cx, buf));
        self.gate.finish(match result {
            Ok(1..) => Gate::Open(name),
            _ => Gate::Closed,
        });
        Poll::Ready(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.gate.finish(Gate::Closed);
        Pin::new(&mut self.conn).poll_shutdown(cx)
    }
}

fn hello_name(buf: &[u8]) -> Option<String> {
    let [22, 3, _, hi, lo, rest @ ..] = buf else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    if len > 16384 || rest.len() < len || clear_extensions(&rest[..len]).is_none() {
        return None;
    }
    let mut record = &buf[..5 + len];
    let mut tls = Acceptor::default();
    while !record.is_empty() {
        if !matches!(tls.read_tls(&mut record), Ok(1..)) {
            return None;
        }
        match tls.accept() {
            Ok(Some(accepted)) => {
                let hello = accepted.client_hello();
                // HTTPS clients may omit ALPN (HTTP/1.1). Do not offer
                // unrelated protocols on a shared TLS listener.
                if hello.alpn().is_some_and(|mut protocols| {
                    protocols.any(|p| !matches!(p, b"h2" | b"http/1.1"))
                }) {
                    return None;
                }
                return hello.server_name().map(str::to_ascii_lowercase);
            }
            Ok(None) => (),
            Err(_) => return None,
        }
    }
    None
}

// rustls exposes the outer SNI but not whether ECH hides another name.
// Check extension types at their actual boundaries, never in random bytes.
fn clear_extensions(record: &[u8]) -> Option<()> {
    fn skip_vector(input: &mut &[u8]) -> Option<()> {
        let (len, rest) = input.split_first_chunk::<2>()?;
        let n = usize::from(u16::from_be_bytes(*len));
        *input = rest.get(n..)?;
        Some(())
    }
    let [1, 0, hi, lo, body @ ..] = record else {
        return None;
    };
    if body.len() != usize::from(u16::from_be_bytes([*hi, *lo])) {
        return None;
    }
    let mut fields = body.get(34..)?; // version and random
    fields = fields.get(1 + usize::from(*fields.first()?)..)?; // session ID
    skip_vector(&mut fields)?; // cipher suites
    fields = fields.get(1 + usize::from(*fields.first()?)..)?; // compression methods
    let (length, mut extensions) = fields.split_first_chunk::<2>()?;
    if extensions.len() != usize::from(u16::from_be_bytes(*length)) {
        return None;
    }
    while !extensions.is_empty() {
        let (kind, rest) = extensions.split_first_chunk::<2>()?;
        if matches!(u16::from_be_bytes(*kind), 0xfe0d | 0xffce) {
            return None;
        }
        extensions = rest;
        skip_vector(&mut extensions)?;
    }
    Some(())
}

#[cfg(test)]
mod tests;
