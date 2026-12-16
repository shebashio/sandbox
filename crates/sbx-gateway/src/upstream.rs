//! How the gateway reaches the outside world: name resolution and TCP
//! connections on the host. A trait so tests can stand in for the internet.

use std::fmt::Debug;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

/// One upstream byte stream.
pub trait Conn: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Conn for T {}

/// Resolution and connection on behalf of a sandbox.
#[async_trait::async_trait]
pub trait Upstream: Send + Sync + Debug + 'static {
    /// Addresses for `host`, in the order to try them.
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
    async fn connect(&self, addr: SocketAddr) -> io::Result<Box<dyn Conn>>;
}

/// Time allowed for one connection attempt.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The host's own resolver and network stack.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostNetwork;

#[async_trait::async_trait]
impl Upstream for HostNetwork {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<Box<dyn Conn>> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection timed out"))??;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}
