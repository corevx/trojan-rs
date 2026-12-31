use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};

const INITIAL_RELAY_BUF_SIZE: usize = 8 * 1024;
const RELAY_BUF_SIZE: usize = 64 * 1024;
const MAX_PUMP_ITERATIONS_PER_POLL: usize = 16;
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Options governing a bidirectional relay.
#[derive(Debug, Clone, Copy)]
pub struct RelayOptions {
    /// Shared activity idle timeout across both directions (`None` = disabled).
    pub idle_timeout: Option<Duration>,
    /// Per-direction flush/write stall timeout (`None` = follow `idle_timeout` or disabled).
    pub write_timeout: Option<Duration>,
    /// Bounded timeout for `AsyncWriteExt::shutdown()` on half-close or cancellation.
    pub shutdown_timeout: Duration,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            idle_timeout: None,
            write_timeout: None,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
        }
    }
}

struct CopyState {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    read_done: bool,
    shutdown_done: bool,
    shutdown_timer: Option<Pin<Box<Sleep>>>,
    write_timer: Option<Pin<Box<Sleep>>>,
    total: u64,
}

impl CopyState {
    fn new() -> Self {
        Self {
            buf: vec![0u8; INITIAL_RELAY_BUF_SIZE],
            pos: 0,
            cap: 0,
            need_flush: false,
            read_done: false,
            shutdown_done: false,
            shutdown_timer: None,
            write_timer: None,
            total: 0,
        }
    }

    fn clear_write_timer(&mut self) {
        self.write_timer = None;
    }

    fn poll_write_progress<W>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        write_timeout: Option<Duration>,
        last_activity: &mut Instant,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while self.pos < self.cap {
            let slice = self.buf.get(self.pos..self.cap).unwrap_or(&[]);
            match Pin::new(&mut *writer).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "writer returned 0 bytes written",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pos = self.pos.saturating_add(n);
                    self.total = self.total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    self.need_flush = true;
                    *last_activity = Instant::now();
                    self.clear_write_timer();
                    if self.pos >= self.cap {
                        self.pos = 0;
                        self.cap = 0;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if let Some(dur) = write_timeout {
                        let timer = self
                            .write_timer
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(dur)));
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "relay write timeout",
                            )));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending<W>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        write_timeout: Option<Duration>,
        last_activity: &mut Instant,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.need_flush {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.need_flush = false;
                self.clear_write_timer();
                *last_activity = Instant::now();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if let Some(dur) = write_timeout {
                    let timer = self
                        .write_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(dur)));
                    if timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "relay flush timeout",
                        )));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown_bounded<W>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        shutdown_timeout: Duration,
    ) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut *writer).poll_shutdown(cx) {
            Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                self.shutdown_done = true;
                self.shutdown_timer = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                if !shutdown_timeout.is_zero() {
                    let timer = self
                        .shutdown_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(shutdown_timeout)));
                    if timer.as_mut().poll(cx).is_ready() {
                        self.shutdown_done = true;
                        self.shutdown_timer = None;
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn poll_pump<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        opts: &RelayOptions,
        last_activity: &mut Instant,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let eff_write_timeout = opts.write_timeout.or(opts.idle_timeout);
        let mut iterations = 0usize;
        loop {
            if self.pos < self.cap {
                match self.poll_write_progress(cx, writer, eff_write_timeout, last_activity) {
                    Poll::Ready(Ok(())) => {
                        iterations += 1;
                        if iterations >= MAX_PUMP_ITERATIONS_PER_POLL {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    other => return other,
                }
            }

            if self.read_done {
                if self.need_flush {
                    match self.poll_flush_pending(cx, writer, eff_write_timeout, last_activity) {
                        Poll::Ready(Ok(())) => {}
                        other => return other,
                    }
                }
                return self.poll_shutdown_bounded(cx, writer, opts.shutdown_timeout);
            }

            if iterations >= MAX_PUMP_ITERATIONS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            iterations += 1;

            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        *last_activity = Instant::now();
                        if n == self.buf.len() && self.buf.len() < RELAY_BUF_SIZE {
                            self.buf.resize(RELAY_BUF_SIZE, 0);
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Crucial for buffered transports (WsStream, TlsStream): flush any
                    // partially written/buffered frame before parking on read!
                    if self.need_flush
                        && let Poll::Ready(Err(e)) =
                            self.poll_flush_pending(cx, writer, eff_write_timeout, last_activity)
                    {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    async fn drain_and_shutdown<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        shutdown_timeout: Duration,
    ) {
        let fut = async {
            while self.pos < self.cap {
                let slice = self.buf.get(self.pos..self.cap).unwrap_or(&[]);
                match writer.write(slice).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        self.pos = self.pos.saturating_add(n);
                        self.total = self
                            .total
                            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                        self.need_flush = true;
                    }
                }
            }
            if self.need_flush {
                let _ = writer.flush().await;
                self.need_flush = false;
            }
            let _ = writer.shutdown().await;
        };
        if shutdown_timeout.is_zero() {
            fut.await;
        } else {
            let _ = tokio::time::timeout(shutdown_timeout, fut).await;
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn poll_idle_check(
    cx: &mut Context<'_>,
    idle_timeout: Option<Duration>,
    last_activity: Instant,
    idle_timer: &mut Option<Pin<Box<Sleep>>>,
) -> Result<(), io::Error> {
    let Some(dur) = idle_timeout else {
        return Ok(());
    };
    if dur.is_zero() {
        return Ok(());
    }
    let deadline = last_activity + dur;
    let now = Instant::now();
    if now >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "relay idle timeout",
        ));
    }
    let timer = idle_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
    // Lazy reset: only mutate Tokio's timing wheel when the previous timer fires.
    if timer.as_mut().poll(cx).is_ready() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay idle timeout",
            ));
        }
        timer.as_mut().reset(deadline);
        if timer.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay idle timeout",
            ));
        }
    }
    Ok(())
}

/// Unified lock-free bidirectional relay for already-split halves.
///
/// Guarantees:
/// - Flush-on-read-`Pending` (prevents `WsStream`/`TlsStream` partial-write deadlocks).
/// - Strict TCP half-close propagation on clean EOF while keeping reverse direction alive.
/// - Immediate error-coupled cancellation when either side fails with an I/O error.
/// - Bounded `shutdown_timeout` on both half-close and graceful shutdown.
/// - Shared activity idle timeout across both directions.
pub async fn relay_split<AR, AW, BR, BW>(
    mut ar: AR,
    mut aw: AW,
    mut br: BR,
    mut bw: BW,
    opts: RelayOptions,
    shutdown: Option<watch::Receiver<bool>>,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let mut a_to_b = CopyState::new();
    let mut b_to_a = CopyState::new();
    let mut ab_done = false;
    let mut ba_done = false;
    let mut last_activity = Instant::now();
    let mut idle_timer: Option<Pin<Box<Sleep>>> = None;

    let pump = poll_fn(|cx| {
        if !ab_done {
            match a_to_b.poll_pump(cx, &mut ar, &mut bw, &opts, &mut last_activity) {
                Poll::Ready(Ok(())) => ab_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if !ba_done {
            match b_to_a.poll_pump(cx, &mut br, &mut aw, &opts, &mut last_activity) {
                Poll::Ready(Ok(())) => ba_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if ab_done && ba_done {
            return Poll::Ready(Ok((a_to_b.total, b_to_a.total)));
        }
        if let Err(e) = poll_idle_check(cx, opts.idle_timeout, last_activity, &mut idle_timer) {
            return Poll::Ready(Err(e));
        }
        Poll::Pending
    });

    if let Some(mut shut) = shutdown {
        tokio::select! {
            res = pump => res,
            _ = wait_shutdown(&mut shut) => {
                tokio::join!(
                    b_to_a.drain_and_shutdown(&mut aw, opts.shutdown_timeout),
                    a_to_b.drain_and_shutdown(&mut bw, opts.shutdown_timeout),
                );
                Ok((a_to_b.total, b_to_a.total))
            }
        }
    } else {
        pump.await
    }
}

/// Unified lock-free bidirectional relay between a single duplex stream `a`
/// (e.g. `TlsStream` or `WsStream`) and a split-capable pair `(br, bw)` WITHOUT
/// `tokio::io::split`'s `BiLock`.
pub async fn relay_stream_and_split<A, BR, BW>(
    mut a: A,
    mut br: BR,
    mut bw: BW,
    opts: RelayOptions,
    shutdown: Option<watch::Receiver<bool>>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    let mut a_to_b = CopyState::new();
    let mut b_to_a = CopyState::new();
    let mut ab_done = false;
    let mut ba_done = false;
    let mut last_activity = Instant::now();
    let mut idle_timer: Option<Pin<Box<Sleep>>> = None;

    let pump = poll_fn(|cx| {
        if !ab_done {
            match a_to_b.poll_pump(cx, &mut a, &mut bw, &opts, &mut last_activity) {
                Poll::Ready(Ok(())) => ab_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if !ba_done {
            match b_to_a.poll_pump(cx, &mut br, &mut a, &opts, &mut last_activity) {
                Poll::Ready(Ok(())) => ba_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if ab_done && ba_done {
            return Poll::Ready(Ok((a_to_b.total, b_to_a.total)));
        }
        if let Err(e) = poll_idle_check(cx, opts.idle_timeout, last_activity, &mut idle_timer) {
            return Poll::Ready(Err(e));
        }
        Poll::Pending
    });

    if let Some(mut shut) = shutdown {
        tokio::select! {
            res = pump => res,
            _ = wait_shutdown(&mut shut) => {
                tokio::join!(
                    b_to_a.drain_and_shutdown(&mut a, opts.shutdown_timeout),
                    a_to_b.drain_and_shutdown(&mut bw, opts.shutdown_timeout),
                );
                Ok((a_to_b.total, b_to_a.total))
            }
        }
    } else {
        pump.await
    }
}

/// Unified bidirectional relay between two duplex streams, preserving TCP half-close.
pub async fn relay_half_close<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let idle = (!idle_timeout.is_zero()).then_some(idle_timeout);
    let opts = RelayOptions {
        idle_timeout: idle,
        write_timeout: idle,
        shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
    };
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    relay_split(ar, aw, br, bw, opts, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_and_shutdown_flushes_remaining_buffered_bytes() {
        let mut state = CopyState::new();
        let payload = b"hello-tail-bytes";
        if let Some(dst) = state.buf.get_mut(..payload.len()) {
            dst.copy_from_slice(payload);
        }
        state.pos = 0;
        state.cap = payload.len();

        let (mut writer, mut reader) = tokio::io::duplex(64);
        state
            .drain_and_shutdown(&mut writer, Duration::from_secs(1))
            .await;

        let mut received = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut received).await;
        assert_eq!(received, payload);
        assert_eq!(state.total, payload.len() as u64);
    }
}
