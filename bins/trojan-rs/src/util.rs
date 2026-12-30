use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

const INITIAL_RELAY_BUF_SIZE: usize = 8 * 1024;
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
    let a_to_b = copy_with_idle_and_shutdown(&mut ar, &mut bw, idle_timeout);
    let b_to_a = copy_with_idle_and_shutdown(&mut br, &mut aw, idle_timeout);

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

struct CopyBuf {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    read_done: bool,
    shutdown_done: bool,
    total: u64,
}

impl CopyBuf {
    fn new() -> Self {
        Self {
            buf: vec![0u8; INITIAL_RELAY_BUF_SIZE],
            pos: 0,
            cap: 0,
            read_done: false,
            shutdown_done: false,
            total: 0,
        }
    }

    fn poll_pump<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            if self.pos < self.cap {
                let slice = self.buf.get(self.pos..self.cap).unwrap_or(&[]);
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos = self.pos.saturating_add(n);
                        self.total = self.total.saturating_add(n as u64);
                        if self.pos >= self.cap {
                            self.pos = 0;
                            self.cap = 0;
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.read_done {
                if !self.shutdown_done {
                    match Pin::new(&mut *writer).poll_shutdown(cx) {
                        Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                            self.shutdown_done = true;
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }

            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        // Promote buffer to 64 KiB on first full read for bulk streams,
                        // keeping short echo connections at 8 KiB.
                        if n == self.buf.len() && self.buf.len() < RELAY_BUF_SIZE {
                            self.buf.resize(RELAY_BUF_SIZE, 0);
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Relay bytes bidirectionally between a single duplex stream `a` (e.g. `TlsStream`)
/// and a split-capable pair `(br, bw)` WITHOUT `tokio::io::split` (`BiLock`),
/// preserving TCP half-close semantics and adaptive 8 KiB → 64 KiB buffering.
pub async fn relay_stream_and_split<A, BR, BW>(
    mut a: A,
    mut br: BR,
    mut bw: BW,
    idle_timeout: Option<Duration>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    if idle_timeout.is_some() {
        let (ar, aw) = tokio::io::split(&mut a);
        return relay_split_bidirectional(ar, aw, br, bw, idle_timeout, shutdown).await;
    }

    let mut a_to_b = CopyBuf::new();
    let mut b_to_a = CopyBuf::new();
    let mut ab_done = false;
    let mut ba_done = false;

    let pump = poll_fn(|cx| {
        if !ab_done {
            match a_to_b.poll_pump(cx, &mut a, &mut bw) {
                Poll::Ready(Ok(())) => ab_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if !ba_done {
            match b_to_a.poll_pump(cx, &mut br, &mut a) {
                Poll::Ready(Ok(())) => ba_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if ab_done && ba_done {
            Poll::Ready(Ok((a_to_b.total, b_to_a.total)))
        } else {
            Poll::Pending
        }
    });

    tokio::select! {
        res = pump => res,
        _ = wait_shutdown(&mut shutdown) => {
            let _ = a.shutdown().await;
            let _ = bw.shutdown().await;
            Ok((0, 0))
        }
    }
}

async fn copy_with_idle_and_shutdown<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Option<Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; INITIAL_RELAY_BUF_SIZE];
    let mut total: u64 = 0;

    loop {
        let n = match idle_timeout {
            Some(dur) => match tokio::time::timeout(dur, reader.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "stream idle timeout")),
            },
            None => reader.read(&mut buf).await?,
        };

        if n == 0 {
            // Preserve half-close: signal EOF to writer without tearing down reader of the other direction.
            let _ = writer.shutdown().await;
            break;
        }
        let slice = buf.get(..n).ok_or_else(|| io::Error::other("short buffer slice"))?;
        writer.write_all(slice).await?;
        total = total.saturating_add(n as u64);

        if n == buf.len() && buf.len() < RELAY_BUF_SIZE {
            buf.resize(RELAY_BUF_SIZE, 0);
        }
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
