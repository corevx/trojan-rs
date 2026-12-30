use std::time::Duration;

use tokio::sync::watch;

pub use transport_tls::{DEFAULT_SHUTDOWN_TIMEOUT, RelayOptions};
pub use trojan_proto::safe_hash_prefix;

/// Relay bytes bidirectionally between already-split halves (zero `BiLock` overhead),
/// preserving TCP half-close, flushing buffered transports on read-`Pending`,
/// cancelling the sibling direction on error, and bounding shutdown duration.
pub async fn relay_split_bidirectional<AR, AW, BR, BW>(
    ar: AR,
    aw: AW,
    br: BR,
    bw: BW,
    idle_timeout: Option<Duration>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<(u64, u64)>
where
    AR: tokio::io::AsyncRead + Unpin,
    AW: tokio::io::AsyncWrite + Unpin,
    BR: tokio::io::AsyncRead + Unpin,
    BW: tokio::io::AsyncWrite + Unpin,
{
    let opts = RelayOptions {
        idle_timeout,
        write_timeout: idle_timeout,
        shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
    };
    transport_tls::relay_split(ar, aw, br, bw, opts, Some(shutdown)).await
}

/// Relay bytes bidirectionally between `a` and `b`, preserving TCP half-close.
pub async fn relay_bidirectional<A, B>(
    mut a: A,
    mut b: B,
    idle_timeout: Option<Duration>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(&mut a);
    let (br, bw) = tokio::io::split(&mut b);
    relay_split_bidirectional(ar, aw, br, bw, idle_timeout, shutdown).await
}

/// Relay bytes bidirectionally between a single duplex stream `a` (e.g. `TlsStream`
/// or `WsStream`) and a split-capable pair `(br, bw)` WITHOUT `tokio::io::split`'s `BiLock`.
pub async fn relay_stream_and_split<A, BR, BW>(
    a: A,
    br: BR,
    bw: BW,
    idle_timeout: Option<Duration>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    BR: tokio::io::AsyncRead + Unpin,
    BW: tokio::io::AsyncWrite + Unpin,
{
    let opts = RelayOptions {
        idle_timeout,
        write_timeout: idle_timeout,
        shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
    };
    transport_tls::relay_stream_and_split(a, br, bw, opts, Some(shutdown)).await
}

pub async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Format a `host:port` target safely for IPv4, IPv6, or domain names.
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
