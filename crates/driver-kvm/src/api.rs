//! A small client for Cloud Hypervisor's REST API on its unix socket.
//!
//! Each call is one HTTP/1.1 request on a fresh connection. Cloud Hypervisor
//! keeps the connection open after answering, whatever `Connection: close`
//! says, so the answer ends at its `Content-Length`, not at end of stream.
//! The API is local and answers in milliseconds; a timeout guards against a
//! hung VMM.

use std::io;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

/// Largest answer read (`vm.info` is a few KiB).
const MAX_ANSWER: u64 = 1 << 20;

/// One API answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: String,
}

impl Answer {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// `method /api/v1/<endpoint>` with an optional JSON body.
pub async fn call(
    socket: &Path,
    method: &str,
    endpoint: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<Answer> {
    tokio::time::timeout(timeout, call_inner(socket, method, endpoint, body))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("cloud-hypervisor API {endpoint}: no answer"),
            )
        })?
}

async fn call_inner(
    socket: &Path,
    method: &str,
    endpoint: &str,
    body: Option<&str>,
) -> io::Result<Answer> {
    let mut s = UnixStream::connect(socket).await?;
    s.write_all(request(method, endpoint, body).as_bytes())
        .await?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(n) = complete(&raw)
            && raw.len() >= n
        {
            raw.truncate(n);
            break;
        }
        let got = s.read(&mut buf).await?;
        if got == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..got]);
        if raw.len() as u64 > MAX_ANSWER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cloud-hypervisor API answer is too large",
            ));
        }
    }
    parse(&raw)
}

/// Once the header is in, the whole answer's length: header plus
/// `Content-Length` (0 when absent, as on CH's 204s). None until then.
fn complete(raw: &[u8]) -> Option<usize> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&raw[..end]);
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    Some(end + length)
}

fn request(method: &str, endpoint: &str, body: Option<&str>) -> String {
    let body = body.unwrap_or("");
    let ctype = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    format!(
        "{method} /api/v1/{endpoint} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n{ctype}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Status and body of an HTTP/1.1 answer (fixed length or until close;
/// Cloud Hypervisor does not use chunked answers).
fn parse(raw: &[u8]) -> io::Result<Answer> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| bad("cloud-hypervisor API answer has no header end"))?;
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(bad("cloud-hypervisor API answer is not HTTP/1.x"));
    }
    let status = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| bad("cloud-hypervisor API answer has no status"))?;
    let length = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    });
    let body = match length {
        Some(n) => body.get(..n).unwrap_or(body),
        None => body,
    };
    Ok(Answer {
        status,
        body: body.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn requests_are_well_formed() {
        assert_eq!(
            request("PUT", "vm.pause", None),
            "PUT /api/v1/vm.pause HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let r = request("PUT", "vm.snapshot", Some("{\"a\":1}"));
        assert!(r.contains("Content-Type: application/json\r\nContent-Length: 7\r\n"));
        assert!(r.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn answers_are_parsed() {
        let a =
            parse(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"state\":\"Run\"}junk").unwrap();
        assert_eq!(a.status, 200);
        assert_eq!(a.body, "{\"state\":\"Run\"}");
        assert!(a.ok());
        let a = parse(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert_eq!((a.status, a.body.as_str()), (204, ""));
        let a = parse(b"HTTP/1.0 500 Internal Server Error\r\n\r\nboom").unwrap();
        assert!(!a.ok());
        assert_eq!(a.body, "boom");
        assert!(parse(b"garbage").is_err());
    }

    #[tokio::test]
    async fn calls_a_server_on_a_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            // Like Cloud Hypervisor: answer, then keep the connection open.
            tokio::time::sleep(Duration::from_secs(3)).await;
            drop(s);
            req
        });
        let a = call(&path, "GET", "vm.info", None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!((a.status, a.body.as_str()), (200, "{}"));
        assert!(
            server
                .await
                .unwrap()
                .starts_with("GET /api/v1/vm.info HTTP/1.1\r\n")
        );
    }

    #[test]
    fn completeness_follows_content_length() {
        assert_eq!(complete(b"HTTP/1.1 200 OK\r\nContent-Len"), None);
        let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(complete(empty), Some(empty.len()));
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        assert_eq!(complete(head), Some(head.len() + 2));
    }
}
