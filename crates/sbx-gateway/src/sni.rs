//! Reads the server name a TLS client asks for, from the first record of a
//! connection, without decrypting anything. The gateway uses it to refuse a
//! connection made to an allowed name or address that asks the server for a
//! different, not-allowed name (domain fronting through a shared CDN).
//!
//! Fails closed: a connection that starts like TLS but whose ClientHello
//! cannot be read is [`Peek::Malformed`], and the gateway refuses it.

/// TLS record header: type, version, length.
const RECORD_HEADER: usize = 5;
/// Largest TLS plaintext record body (RFC 8446 §5.1).
const MAX_RECORD: usize = 1 << 14;
/// The most the gateway buffers before deciding.
pub(crate) const MAX_PEEK: usize = RECORD_HEADER + MAX_RECORD;

const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const NAME_TYPE_HOST: u8 = 0;
const MAX_HOST: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Peek {
    /// Not TLS: forward as is.
    NotTls,
    /// Could be TLS; need more bytes.
    Incomplete,
    /// A ClientHello, with the host name it asks for, if any (lowercase, no
    /// trailing dot).
    Hello(Option<String>),
    /// Starts like TLS but is not a ClientHello this parser can read.
    Malformed(&'static str),
}

/// A cursor over a byte slice that fails with a reason rather than panics.
struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.b.len() < n {
            return Err("ClientHello is truncated");
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// A vector with a `width`-byte length prefix.
    fn vec(&mut self, width: usize) -> Result<Reader<'a>, &'static str> {
        let len = match width {
            1 => usize::from(self.u8()?),
            _ => usize::from(self.u16()?),
        };
        Ok(Reader { b: self.take(len)? })
    }
}

/// Looks at the bytes a client has sent so far. See [`Peek`].
pub(crate) fn peek(buf: &[u8]) -> Peek {
    match buf {
        [] => return Peek::Incomplete,
        [first, ..] if *first != CONTENT_HANDSHAKE => return Peek::NotTls,
        [_, major, ..] if *major != 3 => return Peek::NotTls,
        _ if buf.len() < RECORD_HEADER => return Peek::Incomplete,
        _ => {}
    }
    let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if len > MAX_RECORD {
        return Peek::Malformed("TLS record is too long");
    }
    let Some(record) = buf.get(RECORD_HEADER..RECORD_HEADER + len) else {
        return Peek::Incomplete;
    };
    match client_hello(record) {
        Ok(name) => Peek::Hello(name),
        Err(why) => Peek::Malformed(why),
    }
}

fn client_hello(record: &[u8]) -> Result<Option<String>, &'static str> {
    let mut r = Reader { b: record };
    if r.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err("first TLS message is not a ClientHello");
    }
    let hs = r.take(3)?;
    let hs_len = usize::from(hs[0]) << 16 | usize::from(hs[1]) << 8 | usize::from(hs[2]);
    // A ClientHello split over several records is legal but never needed
    // for the names this reads; refusing it keeps the parser to one record.
    let mut body = Reader { b: r.take(hs_len)? };
    body.take(2 + 32)?; // legacy_version, random
    if body.vec(1)?.b.len() > 32 {
        return Err("ClientHello session id is too long");
    }
    let suites = body.vec(2)?;
    if suites.b.is_empty() || suites.b.len() % 2 != 0 {
        return Err("ClientHello cipher suites are malformed");
    }
    if body.vec(1)?.b.is_empty() {
        return Err("ClientHello has no compression methods");
    }
    if body.b.is_empty() {
        return Ok(None);
    }
    let mut exts = body.vec(2)?;
    if !body.b.is_empty() {
        return Err("ClientHello has bytes after its extensions");
    }
    let mut seen = std::collections::HashSet::new();
    let mut name = None;
    while !exts.b.is_empty() {
        let kind = exts.u16()?;
        let mut data = exts.vec(2)?;
        if !seen.insert(kind) {
            return Err("ClientHello repeats an extension");
        }
        if kind == EXT_SERVER_NAME {
            name = server_name(&mut data)?;
        }
    }
    Ok(name)
}

fn server_name(data: &mut Reader<'_>) -> Result<Option<String>, &'static str> {
    let mut list = data.vec(2)?;
    if !data.b.is_empty() {
        return Err("server_name extension has trailing bytes");
    }
    let mut host = None;
    while !list.b.is_empty() {
        let kind = list.u8()?;
        let value = list.vec(2)?.b;
        if kind != NAME_TYPE_HOST {
            continue;
        }
        if host.is_some() {
            return Err("server_name names two hosts");
        }
        let name = value.strip_suffix(b".").unwrap_or(value);
        if name.is_empty() || name.len() > MAX_HOST || !name.is_ascii() {
            return Err("server_name host is not a host name");
        }
        host = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
    }
    Ok(host)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn with_len(width: usize, body: &[u8]) -> Vec<u8> {
        let mut v = match width {
            1 => vec![u8::try_from(body.len()).unwrap()],
            2 => u16::try_from(body.len()).unwrap().to_be_bytes().to_vec(),
            _ => {
                let n = u32::try_from(body.len()).unwrap().to_be_bytes();
                n[1..].to_vec()
            }
        };
        v.extend_from_slice(body);
        v
    }

    /// A TLS record holding a ClientHello with these extensions.
    pub(crate) fn hello(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend(with_len(1, &[1; 32]));
        body.extend(with_len(2, &[0x13, 0x01, 0x13, 0x02]));
        body.extend(with_len(1, &[0]));
        let mut ext_bytes = Vec::new();
        for (kind, data) in exts {
            ext_bytes.extend_from_slice(&kind.to_be_bytes());
            ext_bytes.extend(with_len(2, data));
        }
        body.extend(with_len(2, &ext_bytes));
        let mut hs = vec![HANDSHAKE_CLIENT_HELLO];
        hs.extend(with_len(3, &body));
        let mut rec = vec![CONTENT_HANDSHAKE, 3, 1];
        rec.extend(with_len(2, &hs));
        rec
    }

    pub(crate) fn sni(host: &str) -> (u16, Vec<u8>) {
        let mut entry = vec![NAME_TYPE_HOST];
        entry.extend(with_len(2, host.as_bytes()));
        (EXT_SERVER_NAME, with_len(2, &entry))
    }

    #[test]
    fn reads_the_server_name() {
        let rec = hello(&[
            (10, vec![0, 2, 0, 29]),
            sni("API.GitHub.com."),
            (43, vec![2, 3, 4]),
        ]);
        assert_eq!(peek(&rec), Peek::Hello(Some("api.github.com".into())));
        assert_eq!(peek(&hello(&[(10, vec![0, 2, 0, 29])])), Peek::Hello(None));
        // Every proper prefix is incomplete, never a wrong answer.
        for n in 0..rec.len() {
            assert_eq!(peek(&rec[..n]), Peek::Incomplete, "prefix {n}");
        }
    }

    #[test]
    fn other_protocols_pass() {
        assert_eq!(peek(b"GET / HTTP/1.1\r\n"), Peek::NotTls);
        assert_eq!(peek(b"SSH-2.0-OpenSSH_9.9\r\n"), Peek::NotTls);
        assert_eq!(peek(&[0x16, 0x02]), Peek::NotTls);
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        let mut too_long = hello(&[sni("a.com")]);
        too_long[3] = 0x41;
        assert!(matches!(peek(&too_long), Peek::Malformed(_)));
        let twice = hello(&[sni("a.com"), sni("b.com")]);
        assert!(matches!(peek(&twice), Peek::Malformed(_)));
        let mut two_hosts = sni("a.com");
        let mut entry = vec![NAME_TYPE_HOST];
        entry.extend(with_len(2, b"b.com"));
        let mut list = two_hosts.1[2..].to_vec();
        list.extend(entry);
        two_hosts.1 = with_len(2, &list);
        assert!(matches!(peek(&hello(&[two_hosts])), Peek::Malformed(_)));
        assert!(matches!(peek(&hello(&[sni("")])), Peek::Malformed(_)));
        assert!(matches!(
            peek(&hello(&[sni("bücher.de")])),
            Peek::Malformed(_)
        ));
        // A ServerHello, or a handshake longer than its record.
        let mut server = hello(&[sni("a.com")]);
        server[5] = 2;
        assert!(matches!(peek(&server), Peek::Malformed(_)));
        let mut split = hello(&[sni("a.com")]);
        split[7] = split[7].wrapping_add(1);
        assert!(matches!(peek(&split), Peek::Malformed(_)));
    }

    #[test]
    fn never_panics_on_mutated_hellos() {
        let base = hello(&[
            (10, vec![0, 2, 0, 29]),
            sni("www.example.com"),
            (43, vec![2, 3, 4]),
        ]);
        let mut seed = 0xd1b5_4a32_d192_ed03u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200_000 {
            let mut b = base.clone();
            if next() % 4 == 0 {
                b.truncate(usize::try_from(next()).unwrap() % b.len());
            }
            for _ in 0..(1 + next() % 3) {
                if b.is_empty() {
                    break;
                }
                let at = usize::try_from(next()).unwrap() % b.len();
                b[at] = next() as u8;
            }
            let _ = peek(&b);
        }
    }
}
