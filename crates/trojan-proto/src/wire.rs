use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::auth::{HASH_LEN, UserHash};
use crate::error::ProtoError;

/// Standard CRLF wire delimiter required twice in the Trojan header and once per UDP packet.
pub const CRLF: [u8; 2] = [0x0d, 0x0a];

/// Maximum UDP payload size supported by `trojan-go` (`MaxPacketSize = 1024 * 8`).
pub const MAX_UDP_PACKET_SIZE: usize = 8192;

/// Sentinel domain used by `trojan-go` multiplexed connections over `Command::Connect`.
pub const MUX_CONN_DOMAIN: &str = "MUX_CONN";

/// Sentinel domain used by `trojan-go` / `frpbin` reverse tunnel connections.
pub const REVERSE_CONN_DOMAIN: &str = "REVERSE_CONN";

/// Sentinel domain used by `trojan-go` UDP associate handshakes.
pub const UDP_CONN_DOMAIN: &str = "UDP_CONN";

/// Minimum header length for a valid Trojan prefix (`56B hash + CRLF`).
pub const HEADER_PREFIX_LEN: usize = HASH_LEN + 2;

/// Trojan protocol command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    Connect = 0x01,
    UdpAssociate = 0x03,
    Reverse = 0x04,
    /// Reserved for `smux v2` reverse negotiation (keeps `Reverse = 0x04` locked to `smux v1`).
    ReverseV2 = 0x05,
    Mux = 0x7f,
}

impl TryFrom<u8> for Command {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Connect),
            0x03 => Ok(Self::UdpAssociate),
            0x04 => Ok(Self::Reverse),
            0x05 => Ok(Self::ReverseV2),
            0x7f => Ok(Self::Mux),
            other => Err(ProtoError::UnknownCommand(other)),
        }
    }
}

/// SOCKS5 / Trojan address variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

impl Address {
    /// Returns the wire ATYP byte (`0x01` IPv4, `0x03` Domain, `0x04` IPv6).
    pub const fn atyp(&self) -> u8 {
        match self {
            Self::Ipv4(_) => 0x01,
            Self::Domain(_) => 0x03,
            Self::Ipv6(_) => 0x04,
        }
    }

    /// Creates an `Address` from a string, parsing IP literals into `Ipv4`/`Ipv6`.
    pub fn from_host(host: &str) -> Self {
        if let Ok(ip) = host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => Self::Ipv4(v4),
                IpAddr::V6(v6) => Self::Ipv6(v6),
            }
        } else {
            Self::Domain(host.to_owned())
        }
    }
}

/// Target address + port encoded as `[ATYP][Addr][Port BE]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddr {
    pub addr: Address,
    pub port: u16,
}

impl TargetAddr {
    pub fn new(addr: Address, port: u16) -> Self {
        Self { addr, port }
    }

    pub fn domain(name: impl Into<String>, port: u16) -> Self {
        Self {
            addr: Address::Domain(name.into()),
            port,
        }
    }

    pub fn from_ip_port(ip: IpAddr, port: u16) -> Self {
        let addr = match ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        };
        Self { addr, port }
    }

    /// Encodes `[ATYP][Addr][Port BE]` into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match &self.addr {
            Address::Ipv4(v4) => {
                dst.reserve(1 + 4 + 2);
                dst.put_u8(0x01);
                dst.put_slice(&v4.octets());
            }
            Address::Domain(domain) => {
                let bytes = domain.as_bytes();
                let len = u8::try_from(bytes.len())
                    .map_err(|_| ProtoError::InvalidDomain("domain exceeds 255 bytes"))?;
                if len == 0 {
                    return Err(ProtoError::InvalidDomain("domain cannot be empty"));
                }
                if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err(ProtoError::InvalidDomain(
                        "domain contains ASCII control character",
                    ));
                }
                dst.reserve(1 + 1 + usize::from(len) + 2);
                dst.put_u8(0x03);
                dst.put_u8(len);
                dst.put_slice(bytes);
            }
            Address::Ipv6(v6) => {
                dst.reserve(1 + 16 + 2);
                dst.put_u8(0x04);
                dst.put_slice(&v6.octets());
            }
        }
        dst.put_u16(self.port);
        Ok(())
    }

    /// Parses `[ATYP][Addr][Port BE]` from `input`, returning `(TargetAddr, bytes_consumed)`.
    ///
    /// Matches `trojan-go/tunnel/metadata.go`: domain strings that parse as IP literals
    /// are normalized to `Address::Ipv4` / `Address::Ipv6`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtoError> {
        let (&atyp, rest) = input.split_first().ok_or(ProtoError::UnexpectedEof)?;
        match atyp {
            0x01 => {
                let (bytes, _) = rest.split_at_checked(6).ok_or(ProtoError::UnexpectedEof)?;
                let [a, b, c, d, p0, p1] = *bytes else {
                    return Err(ProtoError::UnexpectedEof);
                };
                Ok((
                    Self {
                        addr: Address::Ipv4(Ipv4Addr::new(a, b, c, d)),
                        port: u16::from_be_bytes([p0, p1]),
                    },
                    7,
                ))
            }
            0x04 => {
                let (bytes, _) = rest.split_at_checked(18).ok_or(ProtoError::UnexpectedEof)?;
                let (ip_bytes, port_bytes) = bytes
                    .split_at_checked(16)
                    .ok_or(ProtoError::UnexpectedEof)?;
                let ip_arr: [u8; 16] = ip_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                let port_arr: [u8; 2] = port_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                Ok((
                    Self {
                        addr: Address::Ipv6(Ipv6Addr::from(ip_arr)),
                        port: u16::from_be_bytes(port_arr),
                    },
                    19,
                ))
            }
            0x03 => {
                let (&len_u8, after_len) = rest.split_first().ok_or(ProtoError::UnexpectedEof)?;
                if len_u8 == 0 {
                    return Err(ProtoError::InvalidDomain("domain cannot be empty"));
                }
                let len = usize::from(len_u8);
                let (host_and_port, _) = after_len
                    .split_at_checked(len + 2)
                    .ok_or(ProtoError::UnexpectedEof)?;
                let (host_bytes, port_bytes) = host_and_port
                    .split_at_checked(len)
                    .ok_or(ProtoError::UnexpectedEof)?;
                if host_bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err(ProtoError::InvalidDomain(
                        "domain contains ASCII control character",
                    ));
                }
                let host = std::str::from_utf8(host_bytes).map_err(|_| ProtoError::InvalidUtf8)?;
                let port_arr: [u8; 2] = port_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                Ok((
                    Self {
                        addr: Address::from_host(host),
                        port: u16::from_be_bytes(port_arr),
                    },
                    2 + len + 2,
                ))
            }
            other => Err(ProtoError::InvalidAddressType(other)),
        }
    }

    /// Reads `[ATYP][Addr][Port BE]` incrementally from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, ProtoError> {
        let atyp = reader.read_u8().await.map_err(map_eof)?;
        match atyp {
            0x01 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await.map_err(map_eof)?;
                let [a, b, c, d, p0, p1] = buf;
                Ok(Self {
                    addr: Address::Ipv4(Ipv4Addr::new(a, b, c, d)),
                    port: u16::from_be_bytes([p0, p1]),
                })
            }
            0x04 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await.map_err(map_eof)?;
                let (ip_bytes, port_bytes) =
                    buf.split_at_checked(16).ok_or(ProtoError::UnexpectedEof)?;
                let ip_arr: [u8; 16] = ip_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                let port_arr: [u8; 2] = port_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                Ok(Self {
                    addr: Address::Ipv6(Ipv6Addr::from(ip_arr)),
                    port: u16::from_be_bytes(port_arr),
                })
            }
            0x03 => {
                let len_u8 = reader.read_u8().await.map_err(map_eof)?;
                if len_u8 == 0 {
                    return Err(ProtoError::InvalidDomain("domain cannot be empty"));
                }
                let len = usize::from(len_u8);
                // len <= 255, bounded allocation.
                let mut buf = vec![0u8; len + 2];
                reader.read_exact(&mut buf).await.map_err(map_eof)?;
                let (host_bytes, port_bytes) =
                    buf.split_at_checked(len).ok_or(ProtoError::UnexpectedEof)?;
                if host_bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err(ProtoError::InvalidDomain(
                        "domain contains ASCII control character",
                    ));
                }
                let host = std::str::from_utf8(host_bytes).map_err(|_| ProtoError::InvalidUtf8)?;
                let port_arr: [u8; 2] = port_bytes
                    .try_into()
                    .map_err(|_| ProtoError::UnexpectedEof)?;
                Ok(Self {
                    addr: Address::from_host(host),
                    port: u16::from_be_bytes(port_arr),
                })
            }
            other => Err(ProtoError::InvalidAddressType(other)),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.addr {
            Address::Ipv4(v4) => write!(f, "{v4}:{}", self.port),
            Address::Ipv6(v6) => write!(f, "[{v6}]:{}", self.port),
            Address::Domain(d) => write!(f, "{d}:{}", self.port),
        }
    }
}

/// Parsed Trojan inbound request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    pub user_hash: UserHash,
    pub command: Command,
    pub target: TargetAddr,
}

impl TrojanRequest {
    /// Returns `true` for either `Command::Mux (0x7f)` or `Command::Connect` to `MUX_CONN`.
    pub fn is_mux_conn(&self) -> bool {
        self.command == Command::Mux
            || (self.command == Command::Connect
                && matches!(&self.target.addr, Address::Domain(d) if d == MUX_CONN_DOMAIN))
    }

    /// Returns `true` for `Command::Reverse (0x04)` or `Command::ReverseV2 (0x05)`
    /// addressed to `REVERSE_CONN`.
    pub fn is_reverse_conn(&self) -> bool {
        matches!(self.command, Command::Reverse | Command::ReverseV2)
            && matches!(&self.target.addr, Address::Domain(d) if d == REVERSE_CONN_DOMAIN)
    }

    /// Returns `true` if this reverse connection requests `smux v2` (`Command::ReverseV2`).
    pub fn is_reverse_v2(&self) -> bool {
        self.command == Command::ReverseV2 && self.is_reverse_conn()
    }
}

/// Builds a complete Trojan client request header (`[56B hex][CRLF][Cmd][ATYP][Addr][Port BE][CRLF]`)
/// in one contiguous buffer with zero delay.
pub fn build_request_header(
    user_hash: &UserHash,
    command: Command,
    target: &TargetAddr,
) -> Result<BytesMut, ProtoError> {
    let mut buf = BytesMut::with_capacity(HASH_LEN + 2 + 1 + 258 + 2);
    buf.put_slice(user_hash.expose_bytes());
    buf.put_slice(&CRLF);
    buf.put_u8(command as u8);
    target.encode(&mut buf)?;
    buf.put_slice(&CRLF);
    Ok(buf)
}

/// Builds a Trojan request header concatenated with an optional initial payload
/// so the client can flush everything in a single write syscall.
pub fn build_request_with_payload(
    user_hash: &UserHash,
    command: Command,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<BytesMut, ProtoError> {
    let mut buf = build_request_header(user_hash, command, target)?;
    if !payload.is_empty() {
        buf.reserve(payload.len());
        buf.put_slice(payload);
    }
    Ok(buf)
}

/// Builds a Trojan `Reverse` (`0x04`, `smux v1`) or `ReverseV2` (`0x05`, `smux v2`)
/// request header targeting `REVERSE_CONN:<remote_port>`.
pub fn build_reverse_header(
    user_hash: &UserHash,
    remote_port: u16,
    use_v2: bool,
) -> Result<BytesMut, ProtoError> {
    let cmd = if use_v2 {
        Command::ReverseV2
    } else {
        Command::Reverse
    };
    build_request_header(user_hash, cmd, &TargetAddr::domain(REVERSE_CONN_DOMAIN, remote_port))
}

/// Builds a Trojan `UdpAssociate` (`0x03`) handshake header targeting `UDP_CONN:0`.
pub fn build_udp_associate_header(user_hash: &UserHash) -> Result<BytesMut, ProtoError> {
    build_request_header(
        user_hash,
        Command::UdpAssociate,
        &TargetAddr::domain(UDP_CONN_DOMAIN, 0),
    )
}

/// Parses a complete Trojan request header from a byte slice (strict CRLF validation).
pub fn parse_request_header(input: &[u8]) -> Result<(TrojanRequest, usize), ProtoError> {
    let (hash_bytes, rest) = input
        .split_at_checked(HASH_LEN)
        .ok_or(ProtoError::UnexpectedEof)?;
    let user_hash = UserHash::from_hex_bytes(hash_bytes)?;

    let (crlf1, rest) = rest.split_at_checked(2).ok_or(ProtoError::UnexpectedEof)?;
    if crlf1 != CRLF {
        return Err(ProtoError::InvalidCrlf);
    }

    let (&cmd_byte, rest) = rest.split_first().ok_or(ProtoError::UnexpectedEof)?;
    let command = Command::try_from(cmd_byte)?;

    let (target, addr_consumed) = TargetAddr::decode(rest)?;
    let rest = rest
        .get(addr_consumed..)
        .ok_or(ProtoError::UnexpectedEof)?;

    let (crlf2, _) = rest.split_at_checked(2).ok_or(ProtoError::UnexpectedEof)?;
    if crlf2 != CRLF {
        return Err(ProtoError::InvalidCrlf);
    }

    let total = HASH_LEN + 2 + 1 + addr_consumed + 2;
    Ok((
        TrojanRequest {
            user_hash,
            command,
            target,
        },
        total,
    ))
}

/// Reads `[Cmd][ATYP][Addr][Port BE]` (without a trailing CRLF), matching
/// `trojan-go/tunnel/simplesocks/server.go` for multiplexed (`MUX_CONN` / `0x7f`) sub-streams.
pub async fn read_simplesocks_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Command, TargetAddr), ProtoError> {
    let cmd_byte = reader.read_u8().await.map_err(map_eof)?;
    let command = Command::try_from(cmd_byte)?;
    let target = TargetAddr::read_from(reader).await?;
    Ok((command, target))
}

/// Parses `[Cmd][ATYP][Addr][Port BE]` (without a trailing CRLF) from a byte slice,
/// returning `(Command, TargetAddr, bytes_consumed)`.
pub fn parse_simplesocks_header(input: &[u8]) -> Result<(Command, TargetAddr, usize), ProtoError> {
    let (&cmd_byte, rest) = input.split_first().ok_or(ProtoError::UnexpectedEof)?;
    let command = Command::try_from(cmd_byte)?;
    let (target, consumed) = TargetAddr::decode(rest)?;
    Ok((command, target, 1 + consumed))
}

/// Reads `[Cmd][ATYP][Addr][Port BE][CRLF]` from an async reader after the 58-byte prefix
/// has been validated, strictly checking the trailing CRLF bytes.
pub async fn read_trojan_tail<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Command, TargetAddr), ProtoError> {
    let (command, target) = read_simplesocks_header(reader).await?;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await.map_err(map_eof)?;
    if crlf != CRLF {
        return Err(ProtoError::InvalidCrlf);
    }
    Ok((command, target))
}

/// Decoded Trojan UDP packet: `[ATYP][Addr][Port BE][2B Len BE][CRLF][Payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub target: TargetAddr,
    pub payload: Bytes,
}

/// Encodes a Trojan UDP packet frame, rejecting payloads exceeding `MAX_UDP_PACKET_SIZE`
/// (preventing the `uint16(len)` silent truncation bug in Go `trojan-go`).
pub fn encode_udp_packet(target: &TargetAddr, payload: &[u8]) -> Result<BytesMut, ProtoError> {
    if payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(ProtoError::UdpPacketTooLarge {
            size: payload.len(),
            max: MAX_UDP_PACKET_SIZE,
        });
    }
    let len_u16 = u16::try_from(payload.len()).map_err(|_| ProtoError::UdpPacketTooLarge {
        size: payload.len(),
        max: MAX_UDP_PACKET_SIZE,
    })?;
    let mut buf = BytesMut::with_capacity(262 + payload.len());
    target.encode(&mut buf)?;
    buf.put_u16(len_u16);
    buf.put_slice(&CRLF);
    buf.put_slice(payload);
    Ok(buf)
}

/// Parses a single Trojan UDP packet frame from a byte slice.
pub fn decode_udp_packet(input: &[u8]) -> Result<(UdpPacket, usize), ProtoError> {
    let (target, addr_consumed) = TargetAddr::decode(input)?;
    let rest = input
        .get(addr_consumed..)
        .ok_or(ProtoError::UnexpectedEof)?;
    let (hdr, rest) = rest.split_at_checked(4).ok_or(ProtoError::UnexpectedEof)?;
    let [l0, l1, c0, c1] = *hdr else {
        return Err(ProtoError::UnexpectedEof);
    };
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    if [c0, c1] != CRLF {
        return Err(ProtoError::InvalidCrlf);
    }
    if len > MAX_UDP_PACKET_SIZE {
        return Err(ProtoError::UdpPacketTooLarge {
            size: len,
            max: MAX_UDP_PACKET_SIZE,
        });
    }
    let (payload, _) = rest.split_at_checked(len).ok_or(ProtoError::UnexpectedEof)?;
    let total = addr_consumed + 4 + len;
    Ok((
        UdpPacket {
            target,
            payload: Bytes::copy_from_slice(payload),
        },
        total,
    ))
}

/// Reads a single Trojan UDP packet incrementally from an async reader, strictly
/// verifying CRLF and enforcing `MAX_UDP_PACKET_SIZE` before allocating.
pub async fn read_udp_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<UdpPacket, ProtoError> {
    let target = TargetAddr::read_from(reader).await?;
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await.map_err(map_eof)?;
    let [l0, l1, c0, c1] = hdr;
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    if [c0, c1] != CRLF {
        return Err(ProtoError::InvalidCrlf);
    }
    if len > MAX_UDP_PACKET_SIZE {
        return Err(ProtoError::UdpPacketTooLarge {
            size: len,
            max: MAX_UDP_PACKET_SIZE,
        });
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await.map_err(map_eof)?;
    }
    Ok(UdpPacket {
        target,
        payload: Bytes::from(payload),
    })
}

fn map_eof(err: std::io::Error) -> ProtoError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        ProtoError::UnexpectedEof
    } else {
        ProtoError::Io(err)
    }
}
