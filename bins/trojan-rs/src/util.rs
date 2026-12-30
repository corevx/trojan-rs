use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

const RELAY_BUF_SIZE: usize = 64 * 1024;

/// Return at most the first 8 bytes of a hex hash for safe logging.
/// Never log the full 56-byte Trojan hash.
pub fn safe_hash_prefix(hash: &str) -> &str {
    hash.get(..8).unwrap_or(hash)
}

/// Relay bytes bidirectionally between already-split halves (zero `BiLock` overhead),
/// preserving TCP half-close (`shutdown()` on the peer writer when one side hits EOF).
pub async fn relay_split_bidirectional<AR, AW, BR, BW>(
    mut ar: AR,
    mut aw: AW,
    mut br: BR,
    mut bw: BW,
    idle_timeout: Option<Duration>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let a_to_b = copy_with_idle_and_shutdown(&mut ar, &mut bw, idle_timeout, shutdown.clone());
    let b_to_a = copy_with_idle_and_shutdown(&mut br, &mut aw, idle_timeout, shutdown.clone());

    tokio::select! {
        res = async { tokio::join!(a_to_b, b_to_a) } => {
            let (r1, r2) = res;
            let sent = r1?;
            let recv = r2?;
            Ok((sent, recv))
        }
        _ = wait_shutdown(&mut shutdown) => {
            let _ = aw.shutdown().await;
            let _ = bw.shutdown().await;
            Ok((0, 0))
        }
    }
}

/// Relay bytes bidirectionally between `a` and `b`, preserving TCP half-close
/// (`shutdown()` on the peer writer when one side hits EOF).
/// Optionally enforces a per-direction idle timeout and a shutdown watch channel.
pub async fn relay_bidirectional<A, B>(
    mut a: A,
    mut b: B,
    idle_timeout: Option<Duration>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(&mut a);
    let (br, bw) = tokio::io::split(&mut b);
    relay_split_bidirectional(ar, aw, br, bw, idle_timeout, shutdown).await
}

/// Relay bytes bidirectionally between a generic stream `a` and a split-capable pair `(br, bw)`.
pub async fn relay_stream_and_split<A, BR, BW>(
    mut a: A,
    br: BR,
    bw: BW,
    idle_timeout: Option<Duration>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(&mut a);
    relay_split_bidirectional(ar, aw, br, bw, idle_timeout, shutdown).await
}

async fn copy_with_idle_and_shutdown<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Option<Duration>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total: u64 = 0;

    loop {
        let read_fut = reader.read(&mut buf);
        let n = match idle_timeout {
            Some(dur) => tokio::select! {
                res = tokio::time::timeout(dur, read_fut) => {
                    match res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(e),
                        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "stream idle timeout")),
                    }
                }
                _ = wait_shutdown(&mut shutdown) => {
                    break;
                }
            },
            None => tokio::select! {
                res = read_fut => res?,
                _ = wait_shutdown(&mut shutdown) => {
                    break;
                }
            },
        };

        if n == 0 {
            // Preserve half-close: signal EOF to writer without tearing down reader of the other direction.
            let _ = writer.shutdown().await;
            break;
        }
        let slice = buf.get(..n).ok_or_else(|| io::Error::other("short buffer slice"))?;
        writer.write_all(slice).await?;
        total = total.saturating_add(n as u64);
    }
    Ok(total)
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
