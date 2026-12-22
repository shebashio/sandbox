//! A frame is one big-endian u16 length followed by one Ethernet datagram.
//! Dropping either half tears down the connection, with no fallback network.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixDatagram;

const MTU: usize = 1514;

fn checked(n: usize) -> io::Result<usize> {
    if (14..=MTU).contains(&n) {
        Ok(n)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Ethernet frame length",
        ))
    }
}

pub async fn relay(stream: impl AsyncRead + AsyncWrite, nic: UnixDatagram) -> io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Separate futures keep partial TLS records intact while handling traffic
    // in the other direction. Only cancel pending reads on terminal failure.
    let to_nic = async {
        let mut frame = [0; MTU];
        loop {
            let n = checked(usize::from(reader.read_u16().await?))?;
            reader.read_exact(&mut frame[..n]).await?;
            // Observe only the lab's two fixed UDP canaries before the SBX
            // frame filter. Never record payloads or guest-supplied addresses.
            if n >= 42
                && frame[12..15] == [8, 0, 0x45]
                && frame[23] == 17
                && frame[30..34] == [192, 0, 2, 10]
            {
                let port = u16::from_be_bytes([frame[36], frame[37]]);
                if matches!(port, 53 | 443) {
                    eprintln!("UDP probe port={port}");
                }
            }
            if nic.send(&frame[..n]).await? != n {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
        }
    };
    let from_nic = async {
        // One extra byte detects datagram truncation.
        let mut frame = [0; MTU + 1];
        loop {
            let n = checked(nic.recv(&mut frame).await?)?;
            writer.write_u16(n as u16).await?;
            writer.write_all(&frame[..n]).await?;
            writer.flush().await?;
        }
    };
    tokio::select! { r = to_nic => r, r = from_nic => r }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn duplex_and_partial_frame() -> io::Result<()> {
        let (a, b) = UnixDatagram::pair()?;
        let (mut client, server) = tokio::io::duplex(256);
        let task = tokio::spawn(relay(server, a));
        client.write_all(&[0, 14, 1]).await?;
        b.send(&[2; 14]).await?;
        assert_eq!(client.read_u16().await?, 14);
        let mut buf = [0; 14];
        client.read_exact(&mut buf).await?;
        assert_eq!(buf, [2; 14]);
        client.write_all(&[1; 13]).await?;
        assert_eq!(b.recv(&mut buf).await?, 14);
        assert_eq!(buf, [1; 14]);
        drop(client);
        assert!(task.await?.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn malformed_stream_fails_closed() -> io::Result<()> {
        for n in [0, 13, 1515, u16::MAX] {
            let (a, _b) = UnixDatagram::pair()?;
            let (mut client, server) = tokio::io::duplex(16);
            client.write_u16(n).await?;
            assert_eq!(
                relay(server, a).await.err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidData)
            );
        }
        Ok(())
    }
}
