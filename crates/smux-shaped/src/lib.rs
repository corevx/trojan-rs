#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

//! Wire-compatible async implementation of `smux@v1.5.57-frameshape.1`.
//!
//! Features:
//! - Full support for both `Version::V1` (legacy `trojan-go` / `frpbin`
//!   interop) and `Version::V2` (per-stream sliding window flow control via
//!   `cmdUPD`).
//! - Strict stream ID role/parity validation (`Client` = odd, `Server` = even;
//!   remember that in trojan `reverse`, Agent is `Role::Server` and Server is
//!   `Role::Client`).
//! - `frameshape` randomized `cmdPSH` sizing and jittered `cmdNOP` keepalives
//!   driven by `rand_chacha::ChaCha20Rng` (OS CSPRNG seeded).
//! - Single-buffer coalesced writes (`[8B hdr | payload]` in one `write_all`),
//!   eliminating the 8-byte TLS record length fingerprint (no `stickyConn`).
//! - Bounded concurrency (`max_streams`), per-stream receive buffer hard cap
//!   (`256 KiB` default), bounded send queues with true backpressure, and
//!   reserved per-stream `FIN` slots so `SYN`/`FIN` are never silently dropped.

mod frame;
mod session;

use std::time::Duration;

use thiserror::Error;

pub use frame::{CMD_FIN, CMD_NOP, CMD_PSH, CMD_SYN, CMD_UPD, CMD_UPD_SIZE, Frame, HEADER_SIZE, UpdPayload};
pub use session::{Session, Stream, StreamReadHalf, StreamWriteHalf};

/// Initial peer window assumed by smux v2 before the first `cmdUPD`.
pub const INITIAL_PEER_WINDOW: usize = 262_144;

/// Default maximum `cmdPSH` payload size (32 KiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 32_768;

/// Default hard cap on buffered unread bytes per stream (256 KiB).
pub const DEFAULT_MAX_STREAM_BUFFER: usize = 262_144;

/// Default session-wide receive buffer cap (4 MiB).
pub const DEFAULT_MAX_RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

/// Default maximum concurrent active streams per session.
pub const DEFAULT_MAX_STREAMS: usize = 1024;

/// Default bounded send queue capacity (in frames).
pub const DEFAULT_SEND_QUEUE_CAPACITY: usize = 1024;

/// Default keepalive probe interval.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Default keepalive idle timeout.
pub const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// smux protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Version {
    V1 = 1,
    V2 = 2,
}

impl Version {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

/// Endpoint role determining allocated/accepted stream ID parity.
///
/// Remember: in trojan `reverse`, the **Agent** acts as `Role::Server` (even
/// stream IDs: 2, 4, 6...) and the **Server** acts as `Role::Client` (odd
/// stream IDs: 1, 3, 5...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    /// Returns whether a locally originated stream ID has valid parity.
    #[must_use]
    pub const fn is_valid_local_sid(self, sid: u32) -> bool {
        sid != 0
            && match self {
                Self::Client => sid & 1 == 1,
                Self::Server => sid & 1 == 0,
            }
    }

    /// Returns whether a peer-originated stream ID has valid parity.
    #[must_use]
    pub const fn is_valid_remote_sid(self, sid: u32) -> bool {
        sid != 0
            && match self {
                Self::Client => sid & 1 == 0,
                Self::Server => sid & 1 == 1,
            }
    }
}

/// Traffic-shaping configuration matching `smux@v1.5.57-frameshape.1`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ShapingConfig {
    /// Minimum randomized `cmdPSH` payload size (0 = disabled).
    pub frame_min: usize,
    /// Maximum randomized `cmdPSH` payload size (0 = disabled).
    pub frame_max: usize,
    /// Keepalive interval jitter fraction in `[0.0, 1.0)` (0.0 = disabled).
    pub keepalive_jitter: f64,
}

impl ShapingConfig {
    /// Returns `true` when randomized `cmdPSH` sizing is enabled.
    #[must_use]
    pub const fn frame_randomization_enabled(&self) -> bool {
        self.frame_min > 0 && self.frame_max >= self.frame_min
    }
}

/// Session configuration for `smux-shaped`.
#[derive(Debug, Clone)]
pub struct Config {
    /// Protocol version (`V1` or `V2`). Defaults to `V1` for legacy compat.
    pub version: Version,
    /// Disable periodic `cmdNOP` keepalives and idle timeout.
    pub keepalive_disabled: bool,
    /// Interval between outgoing `cmdNOP` probes.
    pub keepalive_interval: Duration,
    /// Idle timeout before closing an unresponsive session.
    pub keepalive_timeout: Duration,
    /// Maximum `cmdPSH` payload size in bytes (`1..=65535`).
    pub max_frame_size: usize,
    /// Hard cap on total buffered unread bytes across the session.
    pub max_receive_buffer: usize,
    /// Hard cap on buffered unread bytes per stream (defaults to 256 KiB).
    pub max_stream_buffer: usize,
    /// Maximum concurrent active streams per session (defaults to 1024).
    pub max_streams: usize,
    /// Maximum queued outgoing data frames before applying backpressure.
    pub send_queue_capacity: usize,
    /// Optional `frameshape` parameters.
    pub shaping: ShapingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: Version::V1,
            keepalive_disabled: false,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            keepalive_timeout: DEFAULT_KEEPALIVE_TIMEOUT,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_receive_buffer: DEFAULT_MAX_RECEIVE_BUFFER,
            max_stream_buffer: DEFAULT_MAX_STREAM_BUFFER,
            max_streams: DEFAULT_MAX_STREAMS,
            send_queue_capacity: DEFAULT_SEND_QUEUE_CAPACITY,
            shaping: ShapingConfig::default(),
        }
    }
}

impl Config {
    /// Validates configuration invariants (aligned with Go `smux.VerifyConfig`).
    pub fn validate(&self) -> Result<(), SmuxError> {
        if !self.keepalive_disabled {
            if self.keepalive_interval.is_zero() {
                return Err(SmuxError::InvalidConfig(
                    "keepalive_interval must be positive",
                ));
            }
            if self.keepalive_timeout < self.keepalive_interval {
                return Err(SmuxError::InvalidConfig(
                    "keepalive_timeout must be >= keepalive_interval",
                ));
            }
        }
        if self.max_frame_size == 0 || self.max_frame_size > usize::from(u16::MAX) {
            return Err(SmuxError::InvalidConfig(
                "max_frame_size must be in 1..=65535",
            ));
        }
        let has_min = self.shaping.frame_min > 0;
        let has_max = self.shaping.frame_max > 0;
        if has_min != has_max {
            return Err(SmuxError::InvalidConfig(
                "frame_min and frame_max must both be set or both be 0",
            ));
        }
        if has_min {
            if self.shaping.frame_min > self.shaping.frame_max {
                return Err(SmuxError::InvalidConfig(
                    "frame_min must not exceed frame_max",
                ));
            }
            if self.shaping.frame_max > self.max_frame_size {
                return Err(SmuxError::InvalidConfig(
                    "frame_max must not exceed max_frame_size",
                ));
            }
        }
        if !self.shaping.keepalive_jitter.is_finite()
            || self.shaping.keepalive_jitter < 0.0
            || self.shaping.keepalive_jitter >= 1.0
        {
            return Err(SmuxError::InvalidConfig(
                "keepalive_jitter must be in [0.0, 1.0)",
            ));
        }
        if self.max_receive_buffer == 0 || self.max_receive_buffer > i32::MAX as usize {
            return Err(SmuxError::InvalidConfig(
                "max_receive_buffer must be in 1..=i32::MAX",
            ));
        }
        if self.max_stream_buffer == 0 || self.max_stream_buffer > self.max_receive_buffer {
            return Err(SmuxError::InvalidConfig(
                "max_stream_buffer must be in 1..=max_receive_buffer",
            ));
        }
        if self.max_streams == 0 {
            return Err(SmuxError::InvalidConfig("max_streams must be positive"));
        }
        if self.send_queue_capacity == 0 {
            return Err(SmuxError::InvalidConfig(
                "send_queue_capacity must be positive",
            ));
        }
        Ok(())
    }
}

/// Errors returned by `smux-shaped`.
#[derive(Debug, Error)]
pub enum SmuxError {
    #[error("invalid smux configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid protocol: {0}")]
    InvalidProtocol(String),

    #[error("invalid stream ID {0} for peer role")]
    InvalidStreamId(u32),

    #[error("duplicate or replayed stream ID {0}")]
    DuplicateStreamId(u32),

    #[error("maximum concurrent streams limit ({0}) reached")]
    MaxStreamsReached(usize),

    #[error("stream ID space exhausted (go away)")]
    GoAway,

    #[error("peer consumed more bytes than sent")]
    ConsumedMoreThanSent,

    #[error("session keepalive timeout")]
    KeepAliveTimeout,

    #[error("session closed")]
    SessionClosed,
}

impl From<SmuxError> for std::io::Error {
    fn from(err: SmuxError) -> Self {
        match err {
            SmuxError::Io(io_err) => io_err,
            SmuxError::SessionClosed => Self::new(std::io::ErrorKind::BrokenPipe, err),
            SmuxError::KeepAliveTimeout => Self::new(std::io::ErrorKind::TimedOut, err),
            other => Self::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}
