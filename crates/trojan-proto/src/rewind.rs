use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::auth::{Authenticator, HASH_LEN, UserHash, is_lower_hex_byte};
use crate::wire::{CRLF, HEADER_PREFIX_LEN, TrojanRequest, read_trojan_tail};

/// Hard cap on `RewindStream` buffer memory (64 KiB).
pub const MAX_REWIND_CAP: usize = 64 * 1024;

/// Default sniff window when client sends only valid lowercase hex bytes (< 58B).
pub const DEFAULT_PROBE_SNIFF_WINDOW: Duration = Duration::from_millis(2500);

/// Default timeout for completing the Trojan tail (`[Cmd][Addr][Port][CRLF]`).
pub const DEFAULT_TAIL_TIMEOUT: Duration = Duration::from_secs(30);

/// Stream wrapper that buffers initial bytes up to `max_cap` (clamped to 64 KiB)
/// so protocol sniffers can inspect and either consume or losslessly rewind them
/// to a fallback relay.
///
/// Forwards `poll_shutdown` directly so TCP half-close semantics are preserved.
pub struct RewindStream<S> {
    inner: S,
    buf: BytesMut,
    read_pos: usize,
    max_cap: usize,
    buffering: bool,
    rewound: bool,
}

impl<S> RewindStream<S> {
    /// Creates a new `RewindStream` with the maximum 64 KiB buffer cap.
    pub fn new(inner: S) -> Self {
        Self::with_capacity_limit(inner, MAX_REWIND_CAP)
    }

    /// Creates a `RewindStream` with a custom cap clamped to `MAX_REWIND_CAP`.
    pub fn with_capacity_limit(inner: S, max_cap: usize) -> Self {
        Self {
            inner,
            buf: BytesMut::new(),
            read_pos: 0,
            max_cap: max_cap.min(MAX_REWIND_CAP),
            buffering: true,
            rewound: false,
        }
    }

    /// Creates a `RewindStream` pre-seeded with already-buffered prefix bytes
    /// (e.g., from an upper TLS/HTTP sniffer). The prefix is marked as rewound
    /// and still buffering up to `MAX_REWIND_CAP`.
    pub fn from_prefixed(inner: S, prefix: BytesMut) -> Self {
        let len = prefix.len();
        let mut s = Self {
            inner,
            buf: prefix,
            read_pos: 0,
            max_cap: MAX_REWIND_CAP,
            buffering: len < MAX_REWIND_CAP,
            rewound: len > 0,
        };
        if s.buf.len() > s.max_cap {
            s.buffering = false;
        }
        s
    }

    /// Rewinds the read cursor to byte 0 so all buffered bytes are replayed verbatim.
    pub fn rewind(&mut self) {
        self.read_pos = 0;
        self.rewound = !self.buf.is_empty();
    }

    /// Stops appending future reads to the buffer. Any unread buffered bytes
    /// (`read_pos..buf.len()`) remain available and are freed once drained.
    /// Any already-consumed prefix (e.g., Trojan credential hash) is zeroized.
    pub fn stop_buffering(&mut self) {
        self.buffering = false;
        if self.read_pos >= self.buf.len() {
            self.release();
        } else if self.read_pos > 0 {
            if let Some(consumed) = self.buf.get_mut(..self.read_pos) {
                consumed.zeroize();
            }
            self.buf.advance(self.read_pos);
            self.read_pos = 0;
            self.rewound = true;
        }
    }

    /// Immediately zeroizes and drops the internal buffer (call only when bytes
    /// will never be replayed).
    pub fn release(&mut self) {
        self.buffering = false;
        self.rewound = false;
        self.read_pos = 0;
        self.buf.zeroize();
        // Replace with empty allocation so peak capacity is returned to allocator.
        self.buf = BytesMut::new();
    }

    /// Returns the number of bytes currently held in the rewind buffer.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Returns the currently buffered bytes slice.
    pub fn buffered(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the configured hard buffer cap.
    pub fn max_cap(&self) -> usize {
        self.max_cap
    }

    /// Sets the read cursor within buffered bytes (clamped to `buf.len()`).
    pub fn set_read_pos(&mut self, pos: usize) {
        self.read_pos = pos.min(self.buf.len());
        self.rewound = self.read_pos < self.buf.len();
    }

    /// Returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> RewindStream<S> {
    /// Reads up to `max_chunk` bytes from `inner` into the rewind buffer without
    /// advancing `read_pos`. Returns `0` on EOF.
    ///
    /// Returns `Ok(None)` if the buffer cap (`max_cap`) has already been reached.
    pub async fn pull_into_buffer(&mut self, max_chunk: usize) -> io::Result<Option<usize>> {
        if self.buf.len() >= self.max_cap {
            return Ok(None);
        }
        let remaining = self.max_cap - self.buf.len();
        let to_read = max_chunk.min(remaining).min(4096);
        let mut scratch = [0u8; 4096];
        let n = if let Some(target) = scratch.get_mut(..to_read) {
            self.inner.read(target).await?
        } else {
            self.inner.read(&mut scratch).await?
        };
        if n == 0 {
            return Ok(Some(0));
        }
        if let Some(read_bytes) = scratch.get(..n) {
            self.buf.extend_from_slice(read_bytes);
        }
        Ok(Some(n))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RewindStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.rewound && this.read_pos < this.buf.len() {
            let avail = this.buf.get(this.read_pos..).unwrap_or(&[]);
            let to_copy = avail.len().min(out.remaining());
            if let Some(slice) = avail.get(..to_copy) {
                out.put_slice(slice);
            }
            this.read_pos += to_copy;
            if this.read_pos >= this.buf.len() {
                this.rewound = false;
                if !this.buffering {
                    this.buf.zeroize();
                    this.buf = BytesMut::new();
                    this.read_pos = 0;
                }
            }
            return Poll::Ready(Ok(()));
        }

        let filled_before = out.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, out) {
            Poll::Ready(Ok(())) => {
                let filled = out.filled();
                let new_bytes = filled.get(filled_before..).unwrap_or(&[]);
                if !new_bytes.is_empty() && this.buffering {
                    if this.buf.len().saturating_add(new_bytes.len()) <= this.max_cap {
                        this.buf.extend_from_slice(new_bytes);
                        this.read_pos = this.buf.len();
                    } else {
                        // Stop buffering once hard cap is exceeded to prevent OOM.
                        this.buffering = false;
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RewindStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Output of the pure, incremental anti-probing header prefix scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderScanState {
    /// All bytes seen so far are valid prefix bytes; awaiting more data up to 58B.
    NeedMore,
    /// Exactly 58 bytes validated: 56 lowercase hex bytes followed by `\r\n`.
    ValidPrefix { hash_bytes: [u8; HASH_LEN] },
    /// Immediately invalid byte encountered (non-lowercase-hex in `0..56` or non-CRLF at `56..58`).
    InvalidImmediate,
}

/// Zero-allocation incremental scanner for the first 58 bytes of a Trojan header.
///
/// Defeats the `DEAD / HTTP/1.1` vs `GET /` timing oracle: ANY non-lowercase-hex
/// byte in positions `0..56`, or non-`\r\n` at positions `56..58`, triggers
/// `InvalidImmediate` on the very chunk in which it arrives (zero delay).
/// Zeroizes captured credential hash bytes on drop.
#[derive(Debug, Clone)]
pub struct HeaderScanner {
    pos: usize,
    hash_buf: [u8; HASH_LEN],
    state: HeaderScanState,
}

impl Drop for HeaderScanner {
    fn drop(&mut self) {
        self.hash_buf.zeroize();
        if let HeaderScanState::ValidPrefix { hash_bytes } = &mut self.state {
            hash_bytes.zeroize();
        }
    }
}

impl Default for HeaderScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl HeaderScanner {
    pub const fn new() -> Self {
        Self {
            pos: 0,
            hash_buf: [0u8; HASH_LEN],
            state: HeaderScanState::NeedMore,
        }
    }

    /// Current scan state.
    pub fn state(&self) -> &HeaderScanState {
        &self.state
    }

    /// Number of prefix bytes consumed so far (0..=58).
    pub fn consumed(&self) -> usize {
        self.pos
    }

    /// Feeds the next chunk of bytes into the state machine.
    pub fn feed(&mut self, chunk: &[u8]) -> &HeaderScanState {
        for &b in chunk {
            if self.state != HeaderScanState::NeedMore {
                break;
            }
            if self.pos < HASH_LEN {
                if !is_lower_hex_byte(b) {
                    self.state = HeaderScanState::InvalidImmediate;
                    break;
                }
                if let Some(slot) = self.hash_buf.get_mut(self.pos) {
                    *slot = b;
                }
                self.pos += 1;
            } else if self.pos == HASH_LEN {
                let [cr, _] = CRLF;
                if b != cr {
                    self.state = HeaderScanState::InvalidImmediate;
                    break;
                }
                self.pos += 1;
            } else if self.pos == HASH_LEN + 1 {
                let [_, lf] = CRLF;
                if b != lf {
                    self.state = HeaderScanState::InvalidImmediate;
                    break;
                }
                self.pos += 1;
                self.state = HeaderScanState::ValidPrefix {
                    hash_bytes: self.hash_buf,
                };
                break;
            }
        }
        &self.state
    }
}

/// Configuration for `sniff_and_auth`.
#[derive(Debug, Clone, Copy)]
pub struct SniffConfig {
    /// Short timeout when peer sends valid lowercase hex bytes but fewer than 58B.
    pub sniff_window: Duration,
    /// Deadline for reading `[Cmd][ATYP][Addr][Port BE][CRLF]` after authentication.
    pub tail_timeout: Duration,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            sniff_window: DEFAULT_PROBE_SNIFF_WINDOW,
            tail_timeout: DEFAULT_TAIL_TIMEOUT,
        }
    }
}

/// Why a connection was routed to fallback instead of Trojan handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    /// Non-lowercase-hex byte or invalid CRLF detected immediately (zero delay).
    InvalidHeader,
    /// Valid lowercase hex prefix stalled before 58 bytes until `sniff_window` expired.
    SniffTimeout,
    /// Peer closed before sending a valid 58-byte prefix.
    EarlyEof,
    /// 58-byte prefix was syntactically valid, but hash did not match any configured user.
    AuthFailed,
    /// Deprecated: post-auth malformed tails now return
    /// [`SniffOutcome::MalformedAuthenticatedRequest`] and are never replayed to fallback.
    MalformedTail,
}

/// Outcome of sniffing and authenticating an inbound connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffOutcome {
    /// Validated Trojan request. Unconsumed pipelined bytes remain readable from `stream`.
    Trojan { request: TrojanRequest },
    /// Invalid or non-Trojan connection (pre-auth only). `stream` has been rewound
    /// to byte 0 and stopped buffering so it can be forwarded verbatim to fallback.
    Fallback { reason: FallbackReason },
    /// The 58-byte prefix authenticated a valid user, but the tail
    /// `[Cmd][ATYP][Addr][Port BE][CRLF]` was malformed or timed out.
    /// `stream`'s rewind buffer has been zeroized and released; callers MUST close
    /// the connection immediately and NEVER replay it to fallback.
    MalformedAuthenticatedRequest,
}

/// Incrementally sniffs and authenticates a Trojan connection wrapped in `RewindStream`.
///
/// Guarantees:
/// - Any non-lowercase-hex byte in the first 56B (e.g. `DEAD / HTTP/1.1`, `GET /`,
///   uppercase hex) or invalid bytes at 56–57B immediately rewinds and returns `Fallback`.
/// - A short probe of all lowercase hex (`<58B`) waits at most `cfg.sniff_window`
///   (default 2.5s) then rewinds and replays ALL received bytes verbatim to fallback.
/// - Valid pipelined payload bytes immediately following the Trojan header stay intact
///   in the stream for the upper layer.
pub async fn sniff_and_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut RewindStream<S>,
    auth: &Authenticator,
    cfg: &SniffConfig,
) -> io::Result<SniffOutcome> {
    let mut scanner = HeaderScanner::new();
    let mut scanned_pos: usize = 0;
    let deadline = Instant::now() + cfg.sniff_window;

    let user_hash: UserHash = loop {
        // First scan any bytes already buffered (e.g. from from_prefixed or previous pull).
        if scanned_pos < stream.buffered_len() {
            let chunk = stream.buffered().get(scanned_pos..).unwrap_or(&[]);
            let scan_slice = chunk
                .get(..HEADER_PREFIX_LEN.saturating_sub(scanner.consumed()))
                .unwrap_or(chunk);
            scanner.feed(scan_slice);
            scanned_pos = stream.buffered_len();

            match scanner.state() {
                HeaderScanState::InvalidImmediate => {
                    stream.rewind();
                    stream.stop_buffering();
                    return Ok(SniffOutcome::Fallback {
                        reason: FallbackReason::InvalidHeader,
                    });
                }
                HeaderScanState::ValidPrefix { hash_bytes } => {
                    let mut candidate = *hash_bytes;
                    let verified = auth.verify(&candidate);
                    candidate.zeroize();
                    match verified {
                        Some(h) => break h,
                        None => {
                            stream.rewind();
                            stream.stop_buffering();
                            return Ok(SniffOutcome::Fallback {
                                reason: FallbackReason::AuthFailed,
                            });
                        }
                    }
                }
                HeaderScanState::NeedMore => {}
            }
        }

        // Need more bytes before hitting 58B.
        let pull_res = tokio::time::timeout_at(deadline, stream.pull_into_buffer(256)).await;
        match pull_res {
            Err(_elapsed) => {
                stream.rewind();
                stream.stop_buffering();
                return Ok(SniffOutcome::Fallback {
                    reason: FallbackReason::SniffTimeout,
                });
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => {
                stream.rewind();
                stream.stop_buffering();
                return Ok(SniffOutcome::Fallback {
                    reason: FallbackReason::InvalidHeader,
                });
            }
            Ok(Ok(Some(0))) => {
                stream.rewind();
                stream.stop_buffering();
                return Ok(SniffOutcome::Fallback {
                    reason: FallbackReason::EarlyEof,
                });
            }
            Ok(Ok(Some(_))) => {}
        }
    };

    // Advance stream cursor right past the 58-byte prefix and zeroize/drop the
    // prefix bytes immediately: once `auth.verify()` has succeeded, we MUST NOT
    // rewind or replay the verified credential hash to any fallback target.
    stream.set_read_pos(HEADER_PREFIX_LEN);
    stream.stop_buffering();

    let tail_res = tokio::time::timeout(cfg.tail_timeout, read_trojan_tail(stream)).await;
    match tail_res {
        Ok(Ok((command, target))) => {
            Ok(SniffOutcome::Trojan {
                request: TrojanRequest {
                    user_hash,
                    command,
                    target,
                },
            })
        }
        _ => {
            stream.release();
            Ok(SniffOutcome::MalformedAuthenticatedRequest)
        }
    }
}
