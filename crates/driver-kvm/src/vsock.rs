//! Cloud Hypervisor's hybrid vsock, host side: the device is a unix socket,
//! and a connection to guest port `P` begins with `CONNECT P\n`, answered
//! by `OK <host port>\n` once the guest has accepted. Everything after that
//! line is the guest's stream.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Longest answer line accepted (`OK 4294967295\n` is 14 bytes).
const MAX_LINE: usize = 64;

/// Sends the `CONNECT` line on `stream` and reads the answer, one byte at a
/// time so nothing of the guest's stream is consumed. Returns the stream,
/// connected to the guest's `port`.
pub async fn handshake<S>(mut stream: S, port: u32) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    let mut line = Vec::with_capacity(16);
    loop {
        let b = match stream.read_u8().await {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("nothing listens on guest vsock port {port}"),
                ));
            }
            Err(e) => return Err(e),
        };
        if b == b'\n' {
            break;
        }
        line.push(b);
        if line.len() > MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hybrid vsock answer is too long",
            ));
        }
    }
    check_answer(&line, port)?;
    Ok(stream)
}

fn check_answer(line: &[u8], port: u32) -> io::Result<()> {
    let text = String::from_utf8_lossy(line);
    match text.strip_prefix("OK ") {
        Some(rest) if rest.trim().parse::<u32>().is_ok() => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("guest vsock port {port} refused: {text:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[tokio::test]
    async fn connects_and_leaves_the_guest_stream_untouched() {
        let (client, mut server) = tokio::io::duplex(256);
        let guest = tokio::spawn(async move {
            let mut buf = [0u8; 13];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"CONNECT 1024\n");
            server.write_all(b"OK 1073741824\nhello").await.unwrap();
            server
        });
        let mut s = handshake(client, 1024).await.unwrap();
        let mut rest = [0u8; 5];
        s.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"hello");
        guest.await.unwrap();
    }

    #[tokio::test]
    async fn a_closed_port_is_connection_refused() {
        let (client, server) = tokio::io::duplex(64);
        drop(server);
        let err = handshake(client, 7).await.unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::BrokenPipe
        ));
    }

    #[test]
    fn answers_are_checked() {
        assert!(check_answer(b"OK 5", 1).is_ok());
        assert!(check_answer(b"ERR", 1).is_err());
        assert!(check_answer(b"OK x", 1).is_err());
    }
}
