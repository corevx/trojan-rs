#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod auth;
pub mod error;
pub mod quota;
pub mod reverse;
pub mod rewind;
pub mod wire;

pub use auth::{
    Authenticator, HASH_LEN, HASH_PREFIX_LEN, UserHash, hash_password, is_lower_hex_byte,
    is_valid_hash_bytes, safe_hash_prefix, sanitize_prefix_hex,
};
pub use error::ProtoError;
pub use quota::{IpQuotaGuard, IpQuotaTracker};
pub use reverse::{
    BindCode, BindResult, DEFAULT_MAX_LISTENER_CONNS, DEFAULT_PREEMPT_ALERT_WINDOW,
    DEFAULT_PREEMPT_COOLDOWN, FRAME_BIND_REQ, FRAME_BIND_RESP, FRAME_PING, FRAME_PONG,
    FRAME_UNBIND_REQ, MAX_REVERSE_FRAME_PAYLOAD, PortGuard, PortRange, PortRegistry, PreemptEvent,
    REVERSE_PROTO_VERSION, ReverseFrame, ReverseUserAcl, parse_port_ranges, read_frame,
    write_frame,
};
pub use rewind::{
    DEFAULT_PROBE_SNIFF_WINDOW, DEFAULT_TAIL_TIMEOUT, FallbackReason, HeaderScanState,
    HeaderScanner, MAX_REWIND_CAP, RewindStream, SniffConfig, SniffOutcome, sniff_and_auth,
};
pub use wire::{
    Address, CRLF, Command, HEADER_PREFIX_LEN, MAX_UDP_PACKET_SIZE, MUX_CONN_DOMAIN,
    REVERSE_CONN_DOMAIN, TargetAddr, TrojanRequest, UDP_CONN_DOMAIN, UdpPacket,
    build_request_header, build_request_with_payload, build_reverse_header,
    build_udp_associate_header, decode_udp_packet, encode_udp_packet, parse_request_header,
    parse_simplesocks_header, read_simplesocks_header, read_trojan_tail, read_udp_packet,
};

/// Pure fuzz-entry helpers (invoked by `fuzz/fuzz_targets/*` and unit tests).
pub mod fuzz_entries {
    use crate::reverse::ReverseFrame;
    use crate::rewind::HeaderScanner;
    use crate::wire::{decode_udp_packet, parse_request_header};

    /// Exercises Trojan request header parsing on arbitrary bytes.
    pub fn fuzz_trojan_header(data: &[u8]) {
        let mut scanner = HeaderScanner::new();
        let _ = scanner.feed(data);
        let _ = parse_request_header(data);
    }

    /// Exercises Trojan UDP frame parsing on arbitrary bytes.
    pub fn fuzz_udp_packet(data: &[u8]) {
        let _ = decode_udp_packet(data);
    }

    /// Exercises reverse control frame parsing on arbitrary bytes.
    pub fn fuzz_reverse_frame(data: &[u8]) {
        let _ = ReverseFrame::decode(data);
    }
}
