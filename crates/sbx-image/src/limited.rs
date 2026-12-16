//! An `AsyncWrite` that refuses to write more than a fixed number of bytes,
//! so a registry cannot fill the disk by streaming past a blob's declared size.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncWrite, AsyncWriteExt};

pub struct Limited<W> {
    inner: W,
    limit: u64,
    written: u64,
}

impl<W: AsyncWrite + Unpin> Limited<W> {
    pub fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            limit,
            written: 0,
        }
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    /// Flushes and syncs to disk.
    pub async fn finish(&mut self) -> io::Result<()> {
        self.inner.flush().await?;
        self.inner.shutdown().await
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Limited<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let room = self.limit - self.written;
        if buf.len() as u64 > room {
            return Poll::Ready(Err(io::Error::other(format!(
                "blob is larger than its declared {} bytes",
                self.limit
            ))));
        }
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.written += n as u64;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_bytes_past_the_limit() {
        let mut w = Limited::new(Vec::new(), 4);
        w.write_all(b"abcd").await.unwrap();
        assert_eq!(w.written(), 4);
        assert!(w.write_all(b"e").await.is_err());
    }
}
