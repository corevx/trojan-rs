use thiserror::Error;

/// Errors produced by `trojan-proto` parsing, encoding, authentication, or state machines.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("unexpected end of input")]
    UnexpectedEof,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid user hash format (expected 56 lowercase hex bytes)")]
    InvalidHashFormat,

    #[error("invalid CRLF terminator")]
    InvalidCrlf,

    #[error("unknown trojan command: 0x{0:02x}")]
    UnknownCommand(u8),

    #[error("invalid address type: 0x{0:02x}")]
    InvalidAddressType(u8),

    #[error("invalid domain name: {0}")]
    InvalidDomain(&'static str),

    #[error("udp packet size {size} exceeds maximum {max}")]
    UdpPacketTooLarge { size: usize, max: usize },

    #[error("reverse protocol version mismatch: 0x{0:02x}")]
    InvalidReverseVersion(u8),

    #[error("unknown reverse frame type: 0x{0:02x}")]
    UnknownReverseFrame(u8),

    #[error("reverse frame payload size {size} exceeds maximum {max}")]
    ReverseFrameTooLarge { size: usize, max: usize },

    #[error("malformed reverse frame payload: {0}")]
    MalformedReversePayload(&'static str),

    #[error("unknown reverse bind response code: {0}")]
    UnknownBindCode(u8),

    #[error("invalid port range specification: {0}")]
    InvalidPortRange(String),

    #[error("invalid UTF-8 string")]
    InvalidUtf8,
}
