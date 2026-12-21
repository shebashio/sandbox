//! An `AsyncWrite` that refuses to write more than a fixed number of bytes,
//! so a registry cannot fill the disk by streaming past a blob's declared size.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::Progress;

/// Shared across the sequential blob writers of a single pull.
pub struct Download {
    downloaded: u64,
    total: u64,
    progress: Option<Progress>,
}

impl Download {
    pub fn new(total: u64, progress: Option<Progress>) -> Self {
        Self {
            downloaded: 0,
            total,
            progress,
        }
    }

    fn advance(&mut self, bytes: u64) {
        if bytes != 0
            && let Some(report) = &self.progress
        {
            self.downloaded += bytes;
            report(self.downloaded, self.total);
        }
    }
}

pub struct Limited<'a, W> {
    inner: W,
    limit: u64,
    written: u64,
    download: &'a mut Download,
}

impl<'a, W: AsyncWrite + Unpin> Limited<'a, W> {
    pub fn new(inner: W, limit: u64, download: &'a mut Download) -> Self {
        Self {
            inner,
            limit,
            written: 0,
            download,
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

impl<W: AsyncWrite + Unpin> AsyncWrite for Limited<'_, W> {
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
                this.download.advance(n as u64);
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
        let mut download = Download::new(4, None);
        let mut w = Limited::new(Vec::new(), 4, &mut download);
        w.write_all(b"abcd").await.unwrap();
        assert_eq!(w.written(), 4);
        assert!(w.write_all(b"e").await.is_err());
    }

    #[tokio::test]
    async fn counts_only_successful_bytes_across_writers() {
        let (send, recv) = std::sync::mpsc::channel();
        let report: Progress = std::sync::Arc::new(move |n, total| send.send((n, total)).unwrap());
        let mut download = Download::new(5, Some(report));
        let (writer, reader) = tokio::io::duplex(2);
        let mut first = Limited::new(writer, 3, &mut download);
        // The pipe only accepts two bytes, then fails once the reader closes.
        assert_eq!(first.write(b"abc").await.unwrap(), 2);
        drop(reader);
        assert!(first.write(b"c").await.is_err());

        let mut second = Limited::new(Vec::new(), 3, &mut download);
        assert_eq!(second.write(b"").await.unwrap(), 0);
        second.write_all(b"x").await.unwrap();
        assert!(second.write_all(b"yz!").await.is_err());
        second.write_all(b"yz").await.unwrap();
        second.finish().await.unwrap();
        assert_eq!(
            recv.try_iter().collect::<Vec<_>>(),
            [(2, 5), (3, 5), (5, 5)]
        );
    }
}
