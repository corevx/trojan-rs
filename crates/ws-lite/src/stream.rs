use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    HIGH_WATER_MARK, MAX_CONTROL_PAYLOAD, MAX_MESSAGE_SIZE, MAX_PENDING_CTRL_FRAMES, OP_BINARY,
    OP_CLOSE, OP_CONTINUATION, OP_PING, OP_PONG, OP_TEXT, READ_CHUNK_SIZE, SHRINK_TARGET_CAPACITY,
    WsError, mask_xor,
};

#[derive(Debug, Clone, Copy)]
enum ReadState {
    Header,
    DataPayload {
        remaining: usize,
        masked: bool,
        mask_key: [u8; 4],
        mask_pos: usize,
        fin: bool,
    },
    ControlPayload {
        opcode: u8,
        remaining: usize,
        total: usize,
        masked: bool,
        mask_key: [u8; 4],
    },
}

/// Maximum non-data frames (zero-len/Ping/Pong) processed per `poll_read` call.
const MAX_NON_DATA_FRAMES_PER_POLL: usize = 32;

/// Maximum consecutive zero-length data/continuation frames before rejecting peer.
const MAX_CONSECUTIVE_EMPTY_FRAMES: usize = 16;

/// Maximum single outbound WebSocket frame payload size to cap per-connection spike.
const MAX_WRITE_FRAME_SIZE: usize = 256 * 1024;

/// Framed RFC 6455 stream implementing [`AsyncRead`] and [`AsyncWrite`].
///
/// Key properties:
/// - **Legacy compatibility**: incoming `opText(0x1)` and `opBinary(0x2)` (and
///   `opContinuation(0x0)`) are delivered as raw bytes without UTF-8 validation.
/// - **Anti-OOM incremental reads**: never allocates `declared_len`; streams
///   data frames directly into the caller's `ReadBuf` in chunks up to 64 KiB
///   and buffers control frames on the stack (max 125 B).
/// - **Coalesced writes**: encodes RFC 6455 header and payload into a single
///   contiguous buffer before writing to the underlying transport.
/// - **High-water shrink**: reclaims oversized internal buffers once drained.
pub struct WsStream<S> {
    inner: S,
    is_client: bool,
    require_client_mask: bool,
    require_server_unmasked: bool,
    auto_pong: bool,
    max_message_size: usize,

    read_buf: BytesMut,
    read_state: ReadState,
    in_fragment: bool,
    frag_msg_bytes: usize,
    empty_data_streak: usize,
    ctrl_buf: [u8; MAX_CONTROL_PAYLOAD],
    read_closed: bool,

    write_buf: BytesMut,
    pending_ctrl: VecDeque<Bytes>,
    ctrl_offset: usize,
    close_sent: bool,
    write_closed: bool,
}

impl<S> WsStream<S> {
    /// Creates a server-side framed WebSocket stream from an already-upgraded
    /// transport and any pipelined bytes buffered during handshake.
    pub fn new_server(inner: S, preread: BytesMut, require_client_mask: bool) -> Self {
        Self {
            inner,
            is_client: false,
            require_client_mask,
            require_server_unmasked: true,
            auto_pong: true,
            max_message_size: MAX_MESSAGE_SIZE,
            read_buf: preread,
            read_state: ReadState::Header,
            in_fragment: false,
            frag_msg_bytes: 0,
            empty_data_streak: 0,
            ctrl_buf: [0u8; MAX_CONTROL_PAYLOAD],
            read_closed: false,
            write_buf: BytesMut::new(),
            pending_ctrl: VecDeque::new(),
            ctrl_offset: 0,
            close_sent: false,
            write_closed: false,
        }
    }

    /// Creates a client-side framed WebSocket stream from an already-upgraded
    /// transport and any pipelined bytes buffered during handshake.
    pub fn new_client(inner: S, preread: BytesMut) -> Self {
        Self {
            inner,
            is_client: true,
            require_client_mask: true,
            require_server_unmasked: true,
            auto_pong: true,
            max_message_size: MAX_MESSAGE_SIZE,
            read_buf: preread,
            read_state: ReadState::Header,
            in_fragment: false,
            frag_msg_bytes: 0,
            empty_data_streak: 0,
            ctrl_buf: [0u8; MAX_CONTROL_PAYLOAD],
            read_closed: false,
            write_buf: BytesMut::new(),
            pending_ctrl: VecDeque::new(),
            ctrl_offset: 0,
            close_sent: false,
            write_closed: false,
        }
    }

    /// Overrides the maximum frame / aggregated message size (capped at [`MAX_MESSAGE_SIZE`]).
    #[must_use]
    pub fn with_max_message_size(mut self, max: usize) -> Self {
        self.max_message_size = max.clamp(1, MAX_MESSAGE_SIZE);
        self
    }

    /// Enables or disables automatic `Ping` → `Pong` responses.
    pub fn set_auto_pong(&mut self, enabled: bool) {
        self.auto_pong = enabled;
    }

    /// Enables or disables strict rejection of masked server-to-client frames.
    pub fn set_require_server_unmasked(&mut self, required: bool) {
        self.require_server_unmasked = required;
    }

    /// Returns a shared reference to the underlying stream.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consumes the `WsStream` and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn shrink_if_needed(buf: &mut BytesMut) {
        if buf.is_empty() && buf.capacity() > HIGH_WATER_MARK {
            *buf = BytesMut::with_capacity(SHRINK_TARGET_CAPACITY);
        }
    }

    fn encode_frame(&self, out: &mut BytesMut, opcode: u8, payload: &[u8]) {
        let len = payload.len();
        let mask_bit = if self.is_client { 0x80u8 } else { 0x00u8 };
        let header_cap = 2 + 8 + 4;
        out.reserve(header_cap + len);
        out.extend_from_slice(&[0x80 | opcode]);

        if len <= 125 {
            out.extend_from_slice(&[mask_bit | (len as u8)]);
        } else if len <= u16::MAX as usize {
            out.extend_from_slice(&[mask_bit | 126]);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.extend_from_slice(&[mask_bit | 127]);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }

        if self.is_client {
            let mut key = [0u8; 4];
            rand::rng().fill_bytes(&mut key);
            out.extend_from_slice(&key);
            let start = out.len();
            out.extend_from_slice(payload);
            if let Some(slice) = out.get_mut(start..) {
                mask_xor(slice, key, 0);
            }
        } else {
            out.extend_from_slice(payload);
        }
    }

    fn queue_control_frame(&mut self, opcode: u8, payload: &[u8]) {
        let capped_len = payload.len().min(MAX_CONTROL_PAYLOAD);
        let Some(slice) = payload.get(..capped_len) else {
            return;
        };
        if opcode == OP_CLOSE {
            if self.close_sent {
                return;
            }
            self.close_sent = true;
            // Never drop OP_CLOSE; if full and front isn't partially written, evict oldest Pong.
            if self.pending_ctrl.len() >= MAX_PENDING_CTRL_FRAMES && self.ctrl_offset == 0 {
                self.pending_ctrl.pop_front();
            }
        } else if self.pending_ctrl.len() >= MAX_PENDING_CTRL_FRAMES {
            // Bound outbound control queue under Ping flood when peer stops reading.
            return;
        }
        let mut frame = BytesMut::with_capacity(capped_len + 6);
        self.encode_frame(&mut frame, opcode, slice);
        self.pending_ctrl.push_back(frame.freeze());
    }

    /// Tries to parse a complete RFC 6455 frame header from `self.read_buf`.
    /// Returns `Ok(None)` when more bytes are needed.
    fn try_parse_header(&mut self) -> Result<Option<ReadState>, WsError> {
        let (Some(&b0), Some(&b1)) = (self.read_buf.first(), self.read_buf.get(1)) else {
            return Ok(None);
        };

        // RSV1..RSV3 must be 0 (no extensions negotiated).
        if b0 & 0x70 != 0 {
            return Err(WsError::ReservedBitsSet);
        }

        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let len7 = b1 & 0x7F;

        let is_control = opcode >= 0x8;
        if is_control {
            if opcode != OP_CLOSE && opcode != OP_PING && opcode != OP_PONG {
                return Err(WsError::InvalidOpcode(opcode));
            }
            if !fin {
                return Err(WsError::FragmentedControlFrame);
            }
            if len7 > MAX_CONTROL_PAYLOAD as u8 {
                return Err(WsError::ControlFrameTooLarge(usize::from(len7)));
            }
        } else if opcode != OP_CONTINUATION && opcode != OP_TEXT && opcode != OP_BINARY {
            return Err(WsError::InvalidOpcode(opcode));
        }

        if !self.is_client && self.require_client_mask && !masked {
            return Err(WsError::UnmaskedClientFrame);
        }
        if self.is_client && self.require_server_unmasked && masked {
            return Err(WsError::MaskedServerFrame);
        }

        let (ext_len, payload_len_u64): (usize, u64) = match len7 {
            0..=125 => (0, u64::from(len7)),
            126 => {
                let Some(ext) = self.read_buf.get(2..4) else {
                    return Ok(None);
                };
                let Ok(arr) = <[u8; 2]>::try_from(ext) else {
                    return Ok(None);
                };
                (2, u64::from(u16::from_be_bytes(arr)))
            }
            _ => {
                let Some(ext) = self.read_buf.get(2..10) else {
                    return Ok(None);
                };
                let Ok(arr) = <[u8; 8]>::try_from(ext) else {
                    return Ok(None);
                };
                let val = u64::from_be_bytes(arr);
                // RFC 6455 §5.2: MSB of 64-bit payload length must be 0.
                if val & (1u64 << 63) != 0 {
                    return Err(WsError::FrameTooLarge(val));
                }
                (8, val)
            }
        };

        if payload_len_u64 > self.max_message_size as u64 {
            return Err(WsError::FrameTooLarge(payload_len_u64));
        }
        let payload_len = usize::try_from(payload_len_u64)
            .map_err(|_| WsError::FrameTooLarge(payload_len_u64))?;

        let mask_len = if masked { 4 } else { 0 };
        let header_len = 2 + ext_len + mask_len;
        if self.read_buf.len() < header_len {
            return Ok(None);
        }

        let mask_key = if masked {
            let mask_slice = self
                .read_buf
                .get(2 + ext_len..header_len)
                .ok_or_else(|| WsError::InvalidHttp("truncated mask key".to_string()))?;
            <[u8; 4]>::try_from(mask_slice)
                .map_err(|_| WsError::InvalidHttp("invalid mask key length".to_string()))?
        } else {
            [0u8; 4]
        };

        if is_control {
            self.read_buf.advance(header_len);
            return Ok(Some(ReadState::ControlPayload {
                opcode,
                remaining: payload_len,
                total: 0,
                masked,
                mask_key,
            }));
        }

        // Validate fragmentation state transitions before accepting header.
        if opcode == OP_CONTINUATION {
            if !self.in_fragment {
                return Err(WsError::UnexpectedContinuation);
            }
            let new_total = self
                .frag_msg_bytes
                .checked_add(payload_len)
                .ok_or(WsError::MessageTooLarge(usize::MAX))?;
            if new_total > self.max_message_size {
                return Err(WsError::MessageTooLarge(new_total));
            }
            self.frag_msg_bytes = new_total;
        } else {
            if self.in_fragment {
                return Err(WsError::UnexpectedDataFrame);
            }
            self.in_fragment = !fin;
            self.frag_msg_bytes = payload_len;
        }

        self.read_buf.advance(header_len);
        Ok(Some(ReadState::DataPayload {
            remaining: payload_len,
            masked,
            mask_key,
            mask_pos: 0,
            fin,
        }))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Flushes queued control frames and any partial buffered write frame.
    fn poll_drain_outbound(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Finish any partially written data frame first so control frames never
        // interleave inside an in-flight frame.
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying stream returned 0 bytes written",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Self::shrink_if_needed(&mut self.write_buf);

        while let Some(front) = self.pending_ctrl.front() {
            let Some(slice) = front.get(self.ctrl_offset..) else {
                self.pending_ctrl.pop_front();
                self.ctrl_offset = 0;
                continue;
            };
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying stream returned 0 bytes written",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.ctrl_offset = self.ctrl_offset.saturating_add(n);
                    if self.ctrl_offset >= front.len() {
                        self.pending_ctrl.pop_front();
                        self.ctrl_offset = 0;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn poll_read_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.read_buf.capacity().saturating_sub(self.read_buf.len()) < 16 * 1024 {
            self.read_buf.reserve(READ_CHUNK_SIZE);
        }
        tokio_util::io::poll_read_buf(Pin::new(&mut self.inner), cx, &mut self.read_buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_closed {
            return Poll::Ready(Ok(()));
        }

        // Best-effort flush of any partially written data frame or queued control
        // frame (prevents deadlock when a caller writes without flushing and then reads).
        if (!this.write_buf.is_empty() || !this.pending_ctrl.is_empty())
            && let Poll::Ready(Err(e)) = this.poll_drain_outbound(cx)
        {
            return Poll::Ready(Err(e));
        }

        let mut non_data_this_poll = 0usize;
        loop {
            match this.read_state {
                ReadState::Header => {
                    match this.try_parse_header() {
                        Ok(Some(next_state)) => {
                            this.read_state = next_state;
                            continue;
                        }
                        Ok(None) => {}
                        Err(err) => return Poll::Ready(Err(err.into())),
                    }

                    Self::shrink_if_needed(&mut this.read_buf);
                    match this.poll_read_more(cx) {
                        Poll::Ready(Ok(0)) => {
                            if !this.read_buf.is_empty() || this.in_fragment {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF inside truncated WebSocket frame",
                                )));
                            }
                            this.read_closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }

                ReadState::DataPayload {
                    remaining,
                    masked,
                    mask_key,
                    mask_pos,
                    fin,
                } => {
                    if remaining == 0 {
                        this.empty_data_streak = this.empty_data_streak.saturating_add(1);
                        if this.empty_data_streak > MAX_CONSECUTIVE_EMPTY_FRAMES {
                            return Poll::Ready(Err(WsError::InvalidHttp(
                                "too many consecutive empty WebSocket frames".to_string(),
                            )
                            .into()));
                        }
                        if fin {
                            this.in_fragment = false;
                            this.frag_msg_bytes = 0;
                        }
                        this.read_state = ReadState::Header;
                        non_data_this_poll = non_data_this_poll.saturating_add(1);
                        if non_data_this_poll >= MAX_NON_DATA_FRAMES_PER_POLL {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }

                    if !this.read_buf.is_empty() {
                        this.empty_data_streak = 0;
                        let take = remaining
                            .min(this.read_buf.len())
                            .min(buf.remaining())
                            .min(READ_CHUNK_SIZE);
                        let mut chunk = this.read_buf.split_to(take);
                        if masked {
                            mask_xor(&mut chunk, mask_key, mask_pos);
                        }
                        buf.put_slice(&chunk);
                        let new_rem = remaining.saturating_sub(take);
                        if new_rem == 0 {
                            if fin {
                                this.in_fragment = false;
                                this.frag_msg_bytes = 0;
                            }
                            this.read_state = ReadState::Header;
                            Self::shrink_if_needed(&mut this.read_buf);
                        } else {
                            this.read_state = ReadState::DataPayload {
                                remaining: new_rem,
                                masked,
                                mask_key,
                                mask_pos: mask_pos.wrapping_add(take),
                                fin,
                            };
                        }
                        return Poll::Ready(Ok(()));
                    }

                    match this.poll_read_more(cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF inside WebSocket data frame",
                            )));
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }

                ReadState::ControlPayload {
                    opcode,
                    remaining,
                    total,
                    masked,
                    mask_key,
                } => {
                    if remaining > 0 {
                        if !this.read_buf.is_empty() {
                            let take = remaining.min(this.read_buf.len());
                            let end = total.saturating_add(take);
                            let Some(dst) = this.ctrl_buf.get_mut(total..end) else {
                                return Poll::Ready(Err(
                                    WsError::ControlFrameTooLarge(end).into()
                                ));
                            };
                            let Some(src) = this.read_buf.get(..take) else {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "short control frame buffer",
                                )));
                            };
                            dst.copy_from_slice(src);
                            this.read_buf.advance(take);
                            this.read_state = ReadState::ControlPayload {
                                opcode,
                                remaining: remaining.saturating_sub(take),
                                total: end,
                                masked,
                                mask_key,
                            };
                            continue;
                        }
                        match this.poll_read_more(cx) {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF inside WebSocket control frame",
                                )));
                            }
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }

                    // Control frame payload fully received (<= 125B).
                    let payload_copy = if let Some(slice) = this.ctrl_buf.get_mut(..total) {
                        if masked {
                            mask_xor(slice, mask_key, 0);
                        }
                        let mut tmp = [0u8; MAX_CONTROL_PAYLOAD];
                        if let Some(dst) = tmp.get_mut(..total) {
                            dst.copy_from_slice(slice);
                        }
                        (tmp, total)
                    } else {
                        ([0u8; MAX_CONTROL_PAYLOAD], 0)
                    };
                    this.read_state = ReadState::Header;

                    match opcode {
                        OP_PING => {
                            if this.auto_pong
                                && let Some(p) = payload_copy.0.get(..payload_copy.1)
                            {
                                this.queue_control_frame(OP_PONG, p);
                                if let Poll::Ready(Err(err)) = this.poll_drain_outbound(cx) {
                                    return Poll::Ready(Err(err));
                                }
                            }
                            non_data_this_poll = non_data_this_poll.saturating_add(1);
                            if non_data_this_poll >= MAX_NON_DATA_FRAMES_PER_POLL {
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                        }
                        OP_PONG => {
                            non_data_this_poll = non_data_this_poll.saturating_add(1);
                            if non_data_this_poll >= MAX_NON_DATA_FRAMES_PER_POLL {
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                        }
                        OP_CLOSE => {
                            if payload_copy.1 == 1 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid 1-byte WebSocket close frame payload",
                                )));
                            }
                            this.read_closed = true;
                            // Echo status code if present (>= 2 bytes), else empty Close.
                            let close_payload = if payload_copy.1 >= 2 {
                                payload_copy.0.get(..2).unwrap_or(&[])
                            } else {
                                &[]
                            };
                            this.queue_control_frame(OP_CLOSE, close_payload);
                            let _ = this.poll_drain_outbound(cx);
                            return Poll::Ready(Ok(()));
                        }
                        other => return Poll::Ready(Err(WsError::InvalidOpcode(other).into())),
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any pending frame or control frame first to preserve frame
        // boundaries and honor AsyncWrite retry semantics on Pending.
        match this.poll_drain_outbound(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket write half is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let frame_len = buf
            .len()
            .min(this.max_message_size)
            .min(MAX_WRITE_FRAME_SIZE);
        let Some(payload) = buf.get(..frame_len) else {
            return Poll::Ready(Ok(0));
        };

        this.write_buf.clear();
        let mut frame_buf = std::mem::take(&mut this.write_buf);
        this.encode_frame(&mut frame_buf, OP_BINARY, payload);
        this.write_buf = frame_buf;

        // Immediately push the coalesced [header + payload] buffer in a single
        // poll_write call (one TLS record). Any remainder stays buffered for
        // the next poll_write/poll_flush/poll_shutdown.
        match this.poll_drain_outbound(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(frame_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_outbound(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            this.write_closed = true;
            this.queue_control_frame(OP_CLOSE, &1000u16.to_be_bytes());
        }
        match this.poll_drain_outbound(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
