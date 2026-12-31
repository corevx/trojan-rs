use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use trojan_proto::{Address, TargetAddr};

use crate::dns::{CachedDnsResolver, is_private_or_reserved_ip};
use crate::stream::BoxedStream;

/// Default timeout for outbound TCP connection establishment.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time spent dialing a single resolved address when fallback addresses remain.
const PER_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Future returned by [`OutboundDialer::dial_tcp`].
pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>>;

/// Future returned by [`OutboundDialer::resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Abstraction for outbound TCP dialing and target address resolution.
///
/// Enables pluggable egress strategies (direct dial with DNS cache, multi-hop Trojan
/// cascading, or future rule-based outbound routing) without changing protocol handlers.
pub trait OutboundDialer: Send + Sync {
    /// Resolves `target` to candidate socket addresses, applying egress policy.
    fn resolve<'a>(&'a self, target: &'a TargetAddr, block_private: bool) -> ResolveFuture<'a>;

    /// Dials a TCP connection to `target`, applying egress policy.
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr, block_private: bool) -> DialFuture<'a>;
}

/// Direct outbound dialer backed by [`CachedDnsResolver`] with a zero-allocation
/// fast path for literal IPv4/IPv6 targets.
pub struct DirectDialer {
    dns: Arc<CachedDnsResolver>,
    connect_timeout: Duration,
}

impl Default for DirectDialer {
    fn default() -> Self {
        Self::new(Arc::new(CachedDnsResolver::default()), DEFAULT_CONNECT_TIMEOUT)
    }
}

impl DirectDialer {
    pub fn new(dns: Arc<CachedDnsResolver>, connect_timeout: Duration) -> Self {
        Self {
            dns,
            connect_timeout,
        }
    }

    pub fn dns(&self) -> &Arc<CachedDnsResolver> {
        &self.dns
    }

    /// Direct zero-allocation fast path for literal IP addresses; falls back to
    /// [`CachedDnsResolver`] for domain targets.
    pub async fn dial_tcp_direct(
        &self,
        target: &TargetAddr,
        block_private: bool,
    ) -> io::Result<TcpStream> {
        match &target.addr {
            Address::Ipv4(v4) => {
                let ip = std::net::IpAddr::V4(*v4);
                if block_private && is_private_or_reserved_ip(ip) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "egress to private/reserved IP blocked",
                    ));
                }
                let addr = SocketAddr::new(ip, target.port);
                tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect dial timed out"))?
            }
            Address::Ipv6(v6) => {
                let ip = std::net::IpAddr::V6(*v6);
                if block_private && is_private_or_reserved_ip(ip) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "egress to private/reserved IP blocked",
                    ));
                }
                let addr = SocketAddr::new(ip, target.port);
                tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect dial timed out"))?
            }
            Address::Domain(_) => {
                let addrs = self.dns.resolve(target, block_private).await?;
                let deadline = tokio::time::Instant::now() + self.connect_timeout;
                let mut last_err: Option<io::Error> = None;
                let total = addrs.len();
                for (idx, addr) in addrs.into_iter().enumerate() {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let attempt_timeout = if idx + 1 < total {
                        remaining.min(PER_ADDR_CONNECT_TIMEOUT)
                    } else {
                        remaining
                    };
                    match tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
                        Ok(Ok(stream)) => return Ok(stream),
                        Ok(Err(err)) => last_err = Some(err),
                        Err(_) => {
                            last_err = Some(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "connect dial timed out",
                            ));
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "connect dial timed out")
                }))
            }
        }
    }
}

impl OutboundDialer for DirectDialer {
    fn resolve<'a>(&'a self, target: &'a TargetAddr, block_private: bool) -> ResolveFuture<'a> {
        Box::pin(async move { self.dns.resolve(target, block_private).await })
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr, block_private: bool) -> DialFuture<'a> {
        Box::pin(async move {
            let stream = self.dial_tcp_direct(target, block_private).await?;
            Ok(BoxedStream::new(stream))
        })
    }
}
