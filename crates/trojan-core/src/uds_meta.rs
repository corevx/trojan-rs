use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Magic prefix for [`ConnMeta`] headers (`inbound-transport` -> `trojan-rs`).
pub const CONN_META_MAGIC: &[u8; 4] = b"TRPM";
/// Wire format version for [`ConnMeta`].
pub const CONN_META_VERSION: u8 = 1;

/// Magic prefix for [`OutboundDialMeta`] headers (`trojan-rs` -> `outbound-transport`).
pub const OUTBOUND_DIAL_META_MAGIC: &[u8; 4] = b"TROD";
/// Wire format version for [`OutboundDialMeta`].
pub const OUTBOUND_DIAL_META_VERSION: u8 = 1;

/// Maximum UTF-8 byte length for hostnames in UDS metadata headers.
pub const MAX_HOST_LEN: usize = 255;
/// Maximum UTF-8 byte length for SNI values in UDS metadata headers.
pub const MAX_SNI_LEN: usize = 255;

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn validate_no_control_chars(s: &str, label: &str) -> io::Result<()> {
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid_data(format!(
            "{label} must not contain ASCII control characters"
        )));
    }
    Ok(())
}

fn read_u8_at(buf: &[u8], offset: usize, label: &str) -> io::Result<u8> {
    buf.get(offset)
        .copied()
        .ok_or_else(|| invalid_data(format!("truncated {label}")))
}

fn read_slice<'a>(buf: &'a [u8], start: usize, len: usize, label: &str) -> io::Result<&'a [u8]> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| invalid_data(format!("{label} length overflow")))?;
    buf.get(start..end)
        .ok_or_else(|| invalid_data(format!("truncated {label}")))
}

/// Connection metadata prepended by `inbound-transport` plugins on each UDS stream
/// so `trojan-rs` preserves real client IP (`IpQuotaTracker` / audit logs) and SNI.
///
/// Wire format (byte-compatible with `plugin-host`):
/// `MAGIC("TRPM", 4B) | VER(1B=1) | IP_FAMILY(1B: 4|6) | IP(4|16B) | PORT(2B BE) | SNI_LEN(1B) | SNI(UTF-8)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnMeta {
    pub peer_addr: SocketAddr,
    pub sni: Option<String>,
}

impl ConnMeta {
    /// Encodes metadata into its fixed-header TLV wire representation.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let sni_str = self.sni.as_deref().unwrap_or("");
        validate_no_control_chars(sni_str, "ConnMeta SNI")?;
        let sni_bytes = sni_str.as_bytes();
        if sni_bytes.len() > MAX_SNI_LEN {
            return Err(invalid_data(format!("sni exceeds {MAX_SNI_LEN} bytes")));
        }
        let sni_len =
            u8::try_from(sni_bytes.len()).map_err(|_| invalid_data("sni length overflow"))?;
        let mut out = Vec::with_capacity(4 + 1 + 1 + 16 + 2 + 1 + sni_bytes.len());
        out.extend_from_slice(CONN_META_MAGIC);
        out.push(CONN_META_VERSION);
        match self.peer_addr.ip() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&self.peer_addr.port().to_be_bytes());
        out.push(sni_len);
        out.extend_from_slice(sni_bytes);
        Ok(out)
    }

    /// Decodes a [`ConnMeta`] from the start of `input`, returning `(meta, bytes_consumed)`.
    pub fn decode_prefix(input: &[u8]) -> io::Result<(Self, usize)> {
        let magic = read_slice(input, 0, 4, "ConnMeta magic")?;
        if magic != CONN_META_MAGIC.as_slice() {
            return Err(invalid_data("invalid ConnMeta magic"));
        }
        let ver = read_u8_at(input, 4, "ConnMeta version")?;
        if ver != CONN_META_VERSION {
            return Err(invalid_data(format!("unsupported ConnMeta version {ver}")));
        }
        let family = read_u8_at(input, 5, "ConnMeta IP family")?;
        let mut offset = 6usize;
        let ip = match family {
            4 => {
                let raw = read_slice(input, offset, 4, "ConnMeta IPv4")?;
                let octets: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| invalid_data("invalid ConnMeta IPv4 length"))?;
                offset = offset
                    .checked_add(4)
                    .ok_or_else(|| invalid_data("ConnMeta offset overflow"))?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            6 => {
                let raw = read_slice(input, offset, 16, "ConnMeta IPv6")?;
                let octets: [u8; 16] = raw
                    .try_into()
                    .map_err(|_| invalid_data("invalid ConnMeta IPv6 length"))?;
                offset = offset
                    .checked_add(16)
                    .ok_or_else(|| invalid_data("ConnMeta offset overflow"))?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            other => {
                return Err(invalid_data(format!("invalid ConnMeta IP family {other}")));
            }
        };
        let port_raw = read_slice(input, offset, 2, "ConnMeta port")?;
        let port_bytes: [u8; 2] = port_raw
            .try_into()
            .map_err(|_| invalid_data("invalid ConnMeta port length"))?;
        let port = u16::from_be_bytes(port_bytes);
        offset = offset
            .checked_add(2)
            .ok_or_else(|| invalid_data("ConnMeta offset overflow"))?;

        let sni_len = usize::from(read_u8_at(input, offset, "ConnMeta SNI length")?);
        offset = offset
            .checked_add(1)
            .ok_or_else(|| invalid_data("ConnMeta offset overflow"))?;

        let sni = if sni_len == 0 {
            None
        } else {
            let sni_raw = read_slice(input, offset, sni_len, "ConnMeta SNI")?;
            offset = offset
                .checked_add(sni_len)
                .ok_or_else(|| invalid_data("ConnMeta offset overflow"))?;
            let s = std::str::from_utf8(sni_raw)
                .map_err(|_| invalid_data("invalid UTF-8 in ConnMeta SNI"))?;
            validate_no_control_chars(s, "ConnMeta SNI")?;
            Some(s.to_owned())
        };
        Ok((
            Self {
                peer_addr: SocketAddr::new(ip, port),
                sni,
            },
            offset,
        ))
    }

    /// Decodes a [`ConnMeta`] from an exact slice, rejecting trailing bytes.
    pub fn decode(input: &[u8]) -> io::Result<Self> {
        let (meta, consumed) = Self::decode_prefix(input)?;
        if consumed != input.len() {
            return Err(invalid_data("trailing bytes after ConnMeta"));
        }
        Ok(meta)
    }

    /// Writes the encoded metadata frame to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> io::Result<()> {
        let encoded = self.encode()?;
        w.write_all(&encoded).await?;
        Ok(())
    }

    /// Reads and decodes a metadata frame from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let mut prefix = [0u8; 6];
        r.read_exact(&mut prefix).await?;
        if prefix.get(..4) != Some(CONN_META_MAGIC.as_slice()) {
            return Err(invalid_data("invalid ConnMeta magic"));
        }
        let ver = prefix.get(4).copied().unwrap_or(0);
        if ver != CONN_META_VERSION {
            return Err(invalid_data(format!("unsupported ConnMeta version {ver}")));
        }
        let family = prefix.get(5).copied().unwrap_or(0);
        let ip = match family {
            4 => {
                let mut octets = [0u8; 4];
                r.read_exact(&mut octets).await?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            6 => {
                let mut octets = [0u8; 16];
                r.read_exact(&mut octets).await?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            other => {
                return Err(invalid_data(format!("invalid ConnMeta IP family {other}")));
            }
        };
        let mut tail = [0u8; 3];
        r.read_exact(&mut tail).await?;
        let port = u16::from_be_bytes([
            tail.first().copied().unwrap_or(0),
            tail.get(1).copied().unwrap_or(0),
        ]);
        let sni_len = usize::from(tail.get(2).copied().unwrap_or(0));
        let sni = if sni_len == 0 {
            None
        } else {
            let mut sni_buf = vec![0u8; sni_len];
            r.read_exact(&mut sni_buf).await?;
            let s = String::from_utf8(sni_buf)
                .map_err(|_| invalid_data("invalid UTF-8 in ConnMeta SNI"))?;
            validate_no_control_chars(&s, "ConnMeta SNI")?;
            Some(s)
        };
        Ok(Self {
            peer_addr: SocketAddr::new(ip, port),
            sni,
        })
    }
}

/// Dial metadata prepended by `trojan-rs` on each UDS stream to an `outbound-transport`
/// plugin so the plugin knows the target host, port, and TLS SNI.
///
/// Wire format:
/// `MAGIC("TROD", 4B) | VER(1B=1) | HOST_LEN(1B) | HOST(UTF-8) | PORT(2B BE) | SNI_LEN(1B) | SNI(UTF-8)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDialMeta {
    pub host: String,
    pub port: u16,
    pub sni: String,
}

impl OutboundDialMeta {
    /// Creates a new [`OutboundDialMeta`].
    pub fn new(host: impl Into<String>, port: u16, sni: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            sni: sni.into(),
        }
    }

    /// Encodes dial metadata into its fixed-header TLV wire representation.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        validate_no_control_chars(&self.host, "OutboundDialMeta host")?;
        validate_no_control_chars(&self.sni, "OutboundDialMeta SNI")?;
        let host_bytes = self.host.as_bytes();
        if host_bytes.is_empty() {
            return Err(invalid_data("OutboundDialMeta host must not be empty"));
        }
        if host_bytes.len() > MAX_HOST_LEN {
            return Err(invalid_data(format!(
                "OutboundDialMeta host exceeds {MAX_HOST_LEN} bytes"
            )));
        }
        let sni_bytes = self.sni.as_bytes();
        if sni_bytes.len() > MAX_SNI_LEN {
            return Err(invalid_data(format!(
                "OutboundDialMeta sni exceeds {MAX_SNI_LEN} bytes"
            )));
        }
        let host_len = u8::try_from(host_bytes.len())
            .map_err(|_| invalid_data("OutboundDialMeta host length overflow"))?;
        let sni_len = u8::try_from(sni_bytes.len())
            .map_err(|_| invalid_data("OutboundDialMeta sni length overflow"))?;

        let mut out = Vec::with_capacity(4 + 1 + 1 + host_bytes.len() + 2 + 1 + sni_bytes.len());
        out.extend_from_slice(OUTBOUND_DIAL_META_MAGIC);
        out.push(OUTBOUND_DIAL_META_VERSION);
        out.push(host_len);
        out.extend_from_slice(host_bytes);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(sni_len);
        out.extend_from_slice(sni_bytes);
        Ok(out)
    }

    /// Decodes an [`OutboundDialMeta`] from the start of `input`, returning `(meta, bytes_consumed)`.
    pub fn decode_prefix(input: &[u8]) -> io::Result<(Self, usize)> {
        let magic = read_slice(input, 0, 4, "OutboundDialMeta magic")?;
        if magic != OUTBOUND_DIAL_META_MAGIC.as_slice() {
            return Err(invalid_data("invalid OutboundDialMeta magic"));
        }
        let ver = read_u8_at(input, 4, "OutboundDialMeta version")?;
        if ver != OUTBOUND_DIAL_META_VERSION {
            return Err(invalid_data(format!(
                "unsupported OutboundDialMeta version {ver}"
            )));
        }
        let host_len = usize::from(read_u8_at(input, 5, "OutboundDialMeta host length")?);
        if host_len == 0 {
            return Err(invalid_data("OutboundDialMeta host must not be empty"));
        }
        let mut offset = 6usize;
        let host_raw = read_slice(input, offset, host_len, "OutboundDialMeta host")?;
        let host = std::str::from_utf8(host_raw)
            .map_err(|_| invalid_data("invalid UTF-8 in OutboundDialMeta host"))?;
        validate_no_control_chars(host, "OutboundDialMeta host")?;
        let host = host.to_owned();
        offset = offset
            .checked_add(host_len)
            .ok_or_else(|| invalid_data("OutboundDialMeta offset overflow"))?;

        let port_raw = read_slice(input, offset, 2, "OutboundDialMeta port")?;
        let port_bytes: [u8; 2] = port_raw
            .try_into()
            .map_err(|_| invalid_data("invalid OutboundDialMeta port length"))?;
        let port = u16::from_be_bytes(port_bytes);
        offset = offset
            .checked_add(2)
            .ok_or_else(|| invalid_data("OutboundDialMeta offset overflow"))?;

        let sni_len = usize::from(read_u8_at(input, offset, "OutboundDialMeta SNI length")?);
        offset = offset
            .checked_add(1)
            .ok_or_else(|| invalid_data("OutboundDialMeta offset overflow"))?;

        let sni = if sni_len == 0 {
            String::new()
        } else {
            let sni_raw = read_slice(input, offset, sni_len, "OutboundDialMeta SNI")?;
            offset = offset
                .checked_add(sni_len)
                .ok_or_else(|| invalid_data("OutboundDialMeta offset overflow"))?;
            let s = std::str::from_utf8(sni_raw)
                .map_err(|_| invalid_data("invalid UTF-8 in OutboundDialMeta SNI"))?;
            validate_no_control_chars(s, "OutboundDialMeta SNI")?;
            s.to_owned()
        };

        Ok((Self { host, port, sni }, offset))
    }

    /// Decodes an [`OutboundDialMeta`] from an exact slice, rejecting trailing bytes.
    pub fn decode(input: &[u8]) -> io::Result<Self> {
        let (meta, consumed) = Self::decode_prefix(input)?;
        if consumed != input.len() {
            return Err(invalid_data("trailing bytes after OutboundDialMeta"));
        }
        Ok(meta)
    }

    /// Writes the encoded dial metadata frame to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> io::Result<()> {
        let encoded = self.encode()?;
        w.write_all(&encoded).await?;
        Ok(())
    }

    /// Reads and decodes a dial metadata frame from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let mut prefix = [0u8; 6];
        r.read_exact(&mut prefix).await?;
        if prefix.get(..4) != Some(OUTBOUND_DIAL_META_MAGIC.as_slice()) {
            return Err(invalid_data("invalid OutboundDialMeta magic"));
        }
        let ver = prefix.get(4).copied().unwrap_or(0);
        if ver != OUTBOUND_DIAL_META_VERSION {
            return Err(invalid_data(format!(
                "unsupported OutboundDialMeta version {ver}"
            )));
        }
        let host_len = usize::from(prefix.get(5).copied().unwrap_or(0));
        if host_len == 0 {
            return Err(invalid_data("OutboundDialMeta host must not be empty"));
        }
        let mut host_buf = vec![0u8; host_len];
        r.read_exact(&mut host_buf).await?;
        let host = String::from_utf8(host_buf)
            .map_err(|_| invalid_data("invalid UTF-8 in OutboundDialMeta host"))?;
        validate_no_control_chars(&host, "OutboundDialMeta host")?;

        let mut tail = [0u8; 3];
        r.read_exact(&mut tail).await?;
        let port = u16::from_be_bytes([
            tail.first().copied().unwrap_or(0),
            tail.get(1).copied().unwrap_or(0),
        ]);
        let sni_len = usize::from(tail.get(2).copied().unwrap_or(0));
        let sni = if sni_len == 0 {
            String::new()
        } else {
            let mut sni_buf = vec![0u8; sni_len];
            r.read_exact(&mut sni_buf).await?;
            let s = String::from_utf8(sni_buf)
                .map_err(|_| invalid_data("invalid UTF-8 in OutboundDialMeta SNI"))?;
            validate_no_control_chars(&s, "OutboundDialMeta SNI")?;
            s
        };
        Ok(Self { host, port, sni })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn assert_ok<T>(res: io::Result<T>) -> T {
        match res {
            Ok(v) => v,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    fn assert_err<T: std::fmt::Debug>(res: io::Result<T>) {
        if let Ok(v) = res {
            panic!("expected error, got Ok({v:?})");
        }
    }

    #[tokio::test]
    async fn conn_meta_ipv4_and_ipv6_roundtrip() {
        let cases = [
            ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 443),
                sni: Some("example.com".to_owned()),
            },
            ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
                sni: None,
            },
            ConnMeta {
                peer_addr: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                    10443,
                ),
                sni: Some("v6.example.org".to_owned()),
            },
        ];

        for meta in cases {
            let encoded = assert_ok(meta.encode());
            assert_eq!(encoded.get(..4), Some(b"TRPM".as_slice()));
            assert_eq!(encoded.get(4), Some(&1));

            let decoded = assert_ok(ConnMeta::decode(&encoded));
            assert_eq!(decoded, meta);

            let mut with_payload = encoded.clone();
            with_payload.extend_from_slice(b"tail");
            let (pref, consumed) = assert_ok(ConnMeta::decode_prefix(&with_payload));
            assert_eq!(pref, meta);
            assert_eq!(consumed, encoded.len());
            assert_err(ConnMeta::decode(&with_payload));

            let mut wire = Vec::new();
            assert_ok(meta.write_to(&mut wire).await);
            assert_eq!(wire, encoded);
            let mut reader = Cursor::new(wire);
            let async_decoded = assert_ok(ConnMeta::read_from(&mut reader).await);
            assert_eq!(async_decoded, meta);
        }
    }

    #[test]
    fn conn_meta_wire_format_exact_bytes() {
        let meta = ConnMeta {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 0x01BB),
            sni: Some("a.b".to_owned()),
        };
        let encoded = assert_ok(meta.encode());
        let expected: Vec<u8> = vec![
            b'T', b'R', b'P', b'M', // magic
            1,    // version
            4,    // IPv4 family
            1, 2, 3, 4, // IP
            0x01, 0xBB, // port 443 BE
            3,    // SNI len
            b'a', b'.', b'b',
        ];
        assert_eq!(encoded, expected);
    }

    #[tokio::test]
    async fn conn_meta_rejects_malformed_inputs() {
        // SNI too long
        let long_sni = ConnMeta {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            sni: Some("a".repeat(MAX_SNI_LEN + 1)),
        };
        assert_err(long_sni.encode());

        // Bad magic
        let mut bad_magic = assert_ok(
            ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                sni: None,
            }
            .encode(),
        );
        if let Some(b) = bad_magic.first_mut() {
            *b = b'X';
        }
        assert_err(ConnMeta::decode(&bad_magic));
        assert_err(ConnMeta::read_from(&mut Cursor::new(bad_magic)).await);

        // Bad version
        let mut bad_ver = assert_ok(
            ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                sni: None,
            }
            .encode(),
        );
        if let Some(b) = bad_ver.get_mut(4) {
            *b = 2;
        }
        assert_err(ConnMeta::decode(&bad_ver));
        assert_err(ConnMeta::read_from(&mut Cursor::new(bad_ver)).await);

        // Bad IP family
        let mut bad_fam = assert_ok(
            ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                sni: None,
            }
            .encode(),
        );
        if let Some(b) = bad_fam.get_mut(5) {
            *b = 5;
        }
        assert_err(ConnMeta::decode(&bad_fam));
        assert_err(ConnMeta::read_from(&mut Cursor::new(bad_fam)).await);

        // Invalid UTF-8 in SNI
        let mut bad_utf8 = vec![b'T', b'R', b'P', b'M', 1, 4, 127, 0, 0, 1, 0, 80, 1, 0xFF];
        assert_err(ConnMeta::decode(&bad_utf8));
        assert_err(ConnMeta::read_from(&mut Cursor::new(bad_utf8.clone())).await);

        // Truncated
        bad_utf8.truncate(7);
        assert_err(ConnMeta::decode(&bad_utf8));
        assert_err(ConnMeta::read_from(&mut Cursor::new(bad_utf8)).await);
    }

    #[tokio::test]
    async fn outbound_dial_meta_roundtrip() {
        let cases = [
            OutboundDialMeta::new("example.com", 443, "cdn.example.com"),
            OutboundDialMeta::new("198.51.100.10", 8443, ""),
            OutboundDialMeta::new("a".repeat(MAX_HOST_LEN), 65535, "b".repeat(MAX_SNI_LEN)),
        ];

        for meta in cases {
            let encoded = assert_ok(meta.encode());
            assert_eq!(encoded.get(..4), Some(b"TROD".as_slice()));
            assert_eq!(encoded.get(4), Some(&1));

            let decoded = assert_ok(OutboundDialMeta::decode(&encoded));
            assert_eq!(decoded, meta);

            let mut with_payload = encoded.clone();
            with_payload.extend_from_slice(b"hello");
            let (pref, consumed) = assert_ok(OutboundDialMeta::decode_prefix(&with_payload));
            assert_eq!(pref, meta);
            assert_eq!(consumed, encoded.len());
            assert_err(OutboundDialMeta::decode(&with_payload));

            let mut wire = Vec::new();
            assert_ok(meta.write_to(&mut wire).await);
            assert_eq!(wire, encoded);
            let async_decoded = assert_ok(OutboundDialMeta::read_from(&mut Cursor::new(wire)).await);
            assert_eq!(async_decoded, meta);
        }
    }

    #[test]
    fn outbound_dial_meta_wire_format_exact_bytes() {
        let meta = OutboundDialMeta::new("ex", 0x01BB, "s");
        let encoded = assert_ok(meta.encode());
        let expected: Vec<u8> = vec![
            b'T', b'R', b'O', b'D', // magic
            1,    // version
            2,    // host len
            b'e', b'x', // host
            0x01, 0xBB, // port 443 BE
            1,    // sni len
            b's', // sni
        ];
        assert_eq!(encoded, expected);
    }

    #[tokio::test]
    async fn outbound_dial_meta_rejects_malformed_inputs() {
        // Empty host
        assert_err(OutboundDialMeta::new("", 443, "sni").encode());
        // Host too long
        assert_err(OutboundDialMeta::new("h".repeat(MAX_HOST_LEN + 1), 443, "").encode());
        // SNI too long
        assert_err(OutboundDialMeta::new("example.com", 443, "s".repeat(MAX_SNI_LEN + 1)).encode());

        // Bad magic
        let mut bad_magic = assert_ok(OutboundDialMeta::new("ex", 443, "").encode());
        if let Some(b) = bad_magic.first_mut() {
            *b = b'Z';
        }
        assert_err(OutboundDialMeta::decode(&bad_magic));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(bad_magic)).await);

        // Bad version
        let mut bad_ver = assert_ok(OutboundDialMeta::new("ex", 443, "").encode());
        if let Some(b) = bad_ver.get_mut(4) {
            *b = 9;
        }
        assert_err(OutboundDialMeta::decode(&bad_ver));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(bad_ver)).await);

        // Zero host length on wire
        let zero_host = vec![b'T', b'R', b'O', b'D', 1, 0, 0x01, 0xBB, 0];
        assert_err(OutboundDialMeta::decode(&zero_host));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(zero_host)).await);

        // Invalid UTF-8 in host
        let bad_host_utf8 = vec![b'T', b'R', b'O', b'D', 1, 1, 0xFF, 0x01, 0xBB, 0];
        assert_err(OutboundDialMeta::decode(&bad_host_utf8));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(bad_host_utf8)).await);

        // Invalid UTF-8 in SNI
        let bad_sni_utf8 = vec![b'T', b'R', b'O', b'D', 1, 1, b'a', 0x01, 0xBB, 1, 0xFF];
        assert_err(OutboundDialMeta::decode(&bad_sni_utf8));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(bad_sni_utf8)).await);

        // Truncated
        let truncated = vec![b'T', b'R', b'O', b'D', 1, 4, b'a', b'b'];
        assert_err(OutboundDialMeta::decode(&truncated));
        assert_err(OutboundDialMeta::read_from(&mut Cursor::new(truncated)).await);
    }

    #[tokio::test]
    async fn uds_meta_rejects_control_characters() {
        for bad in ["evil.com\r\nX-Injected: 1", "evil\n.com", "evil\0.com", "evil\x7f.com"] {
            let conn = ConnMeta {
                peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                sni: Some(bad.to_owned()),
            };
            assert_err(conn.encode());

            let raw_conn = [
                b"TRPM".as_slice(),
                &[1, 4, 127, 0, 0, 1, 0, 80, bad.len() as u8],
                bad.as_bytes(),
            ]
            .concat();
            assert_err(ConnMeta::decode(&raw_conn));
            assert_err(ConnMeta::read_from(&mut Cursor::new(raw_conn)).await);

            assert_err(OutboundDialMeta::new(bad, 443, "").encode());
            assert_err(OutboundDialMeta::new("ok.com", 443, bad).encode());

            let raw_host = [
                b"TROD".as_slice(),
                &[1, bad.len() as u8],
                bad.as_bytes(),
                &[0x01, 0xBB, 0],
            ]
            .concat();
            assert_err(OutboundDialMeta::decode(&raw_host));
            assert_err(OutboundDialMeta::read_from(&mut Cursor::new(raw_host)).await);

            let raw_sni = [
                b"TROD".as_slice(),
                &[1, 6],
                b"ok.com",
                &[0x01, 0xBB, bad.len() as u8],
                bad.as_bytes(),
            ]
            .concat();
            assert_err(OutboundDialMeta::decode(&raw_sni));
            assert_err(OutboundDialMeta::read_from(&mut Cursor::new(raw_sni)).await);
        }
    }
}
