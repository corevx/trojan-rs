#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

//! Zero-copy, panic-free RFC 6455 WebSocket handshake and frame codec.
//!
//! Designed specifically for trojan-rs compatibility with legacy `trojan-go`
//! `v1.1.0` `ws_plain` peers (which transmit raw binary payloads inside
//! `TextFrame(0x1)` without UTF-8 validation):
//! - Read side accepts both `opText(0x1)` and `opBinary(0x2)` (plus
//!   `opContinuation(0x0)`) as raw byte streams with **no** UTF-8 validation.
//! - Write side always emits `opBinary(0x2)` with header and payload coalesced
//!   into a single contiguous write to avoid split TLS records.

mod handshake;
mod stream;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha1::{Digest, Sha1};
use thiserror::Error;

pub use handshake::{
    ClientConfig, RejectReason, ServerConfig, ServerHandshakeOutcome, accept,
    accept_with_preread, connect,
};
pub use stream::WsStream;

/// RFC 6455 §1.3 fixed GUID for `Sec-WebSocket-Accept` derivation.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Hard upper bound on a single frame or aggregated fragmented message (16 MiB).
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// RFC 6455 §5.5 maximum payload size for control frames (Ping/Pong/Close).
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// Default maximum HTTP/1.1 upgrade header size buffered during handshake (16 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Hard upper bound on HTTP/1.1 upgrade header buffering (64 KiB).
pub const HARD_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum read chunk size when reading frame payloads incrementally (64 KiB).
pub const READ_CHUNK_SIZE: usize = 64 * 1024;

/// Buffer capacity threshold above which idle buffers shrink back down.
pub const HIGH_WATER_MARK: usize = 256 * 1024;

/// Steady-state capacity retained when shrinking an oversized buffer.
pub const SHRINK_TARGET_CAPACITY: usize = 64 * 1024;

/// Hard upper bound on queued outbound control frames (prevents Ping-flood OOM
/// when the peer stops reading).
pub const MAX_PENDING_CTRL_FRAMES: usize = 32;

/// RFC 6455 opcodes.
pub(crate) const OP_CONTINUATION: u8 = 0x0;
pub(crate) const OP_TEXT: u8 = 0x1;
pub(crate) const OP_BINARY: u8 = 0x2;
pub(crate) const OP_CLOSE: u8 = 0x8;
pub(crate) const OP_PING: u8 = 0x9;
pub(crate) const OP_PONG: u8 = 0xA;

/// Errors produced by WebSocket handshake or framing.
#[derive(Debug, Error)]
pub enum WsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP upgrade header exceeded limit of {limit} bytes")]
    HeaderTooLarge { limit: usize },

    #[error("invalid HTTP handshake: {0}")]
    InvalidHttp(String),

    #[error("missing required header: {0}")]
    MissingHeader(&'static str),

    #[error("invalid Sec-WebSocket-Accept value")]
    BadAcceptKey,

    #[error("unexpected HTTP status code: {0}")]
    UnexpectedStatus(u16),

    #[error("WebSocket reserved bits (RSV) must be zero")]
    ReservedBitsSet,

    #[error("WebSocket control frame must not be fragmented")]
    FragmentedControlFrame,

    #[error("WebSocket control frame payload too large: {0} bytes")]
    ControlFrameTooLarge(usize),

    #[error("WebSocket frame length exceeds limit: {0} bytes")]
    FrameTooLarge(u64),

    #[error("WebSocket fragmented message exceeds limit: {0} bytes")]
    MessageTooLarge(usize),

    #[error("client-to-server WebSocket frame must be masked")]
    UnmaskedClientFrame,

    #[error("server-to-client WebSocket frame must not be masked")]
    MaskedServerFrame,

    #[error("unexpected continuation frame without initial data frame")]
    UnexpectedContinuation,

    #[error("unexpected new data frame during fragmented message")]
    UnexpectedDataFrame,

    #[error("invalid or unsupported WebSocket opcode: 0x{0:x}")]
    InvalidOpcode(u8),

    #[error("WebSocket connection closed")]
    ConnectionClosed,
}

impl From<WsError> for std::io::Error {
    fn from(err: WsError) -> Self {
        match err {
            WsError::Io(io_err) => io_err,
            WsError::ConnectionClosed => Self::new(std::io::ErrorKind::UnexpectedEof, err),
            other => Self::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}

/// Computes `base64(SHA-1(key + WS_GUID))` per RFC 6455 §4.2.2.
#[must_use]
pub fn compute_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    BASE64_STANDARD.encode(hasher.finalize())
}

/// Applies RFC 6455 XOR masking in place starting at byte phase `pos & 3`.
///
/// Uses 64-bit (8-byte) and 32-byte unrolled chunks so LLVM auto-vectorizes to
/// AVX2/SSE2/NEON with zero unsafe code and zero indexing.
#[inline]
pub(crate) fn mask_xor(payload: &mut [u8], key: [u8; 4], pos: usize) {
    let phase = pos & 3;
    let rotated = if phase == 0 {
        key
    } else {
        let [k0, k1, k2, k3] = key;
        match phase {
            1 => [k1, k2, k3, k0],
            2 => [k2, k3, k0, k1],
            _ => [k3, k0, k1, k2],
        }
    };
    let [r0, r1, r2, r3] = rotated;
    let mask_u64 = u64::from_ne_bytes([r0, r1, r2, r3, r0, r1, r2, r3]);

    let mut chunks32 = payload.chunks_exact_mut(32);
    for block in &mut chunks32 {
        for word in block.chunks_exact_mut(8) {
            if let Ok(arr) = <&mut [u8; 8]>::try_from(word) {
                let val = u64::from_ne_bytes(*arr) ^ mask_u64;
                *arr = val.to_ne_bytes();
            }
        }
    }
    let mut chunks8 = chunks32.into_remainder().chunks_exact_mut(8);
    for word in &mut chunks8 {
        if let Ok(arr) = <&mut [u8; 8]>::try_from(word) {
            let val = u64::from_ne_bytes(*arr) ^ mask_u64;
            *arr = val.to_ne_bytes();
        }
    }
    let rem = chunks8.into_remainder();
    for (i, byte) in rem.iter_mut().enumerate() {
        if let Some(&mask_byte) = rotated.get(i & 3) {
            *byte ^= mask_byte;
        }
    }
}
