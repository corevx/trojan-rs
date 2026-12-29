use bytes::{BufMut, Bytes, BytesMut};

use crate::{SmuxError, Version};

/// `cmdSYN`: stream open (v1 & v2).
pub const CMD_SYN: u8 = 0;
/// `cmdFIN`: stream close / EOF mark (v1 & v2).
pub const CMD_FIN: u8 = 1;
/// `cmdPSH`: data push (v1 & v2).
pub const CMD_PSH: u8 = 2;
/// `cmdNOP`: keepalive no-op (v1 & v2).
pub const CMD_NOP: u8 = 3;
/// `cmdUPD`: window update signal (v2 only).
pub const CMD_UPD: u8 = 4;

/// Size of the fixed smux frame header in bytes.
pub const HEADER_SIZE: usize = 8;

/// Size of the `cmdUPD` payload in bytes (`consumed: u32 LE` + `window: u32 LE`).
pub const CMD_UPD_SIZE: usize = 8;

/// Decoded smux frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: Version,
    pub cmd: u8,
    pub length: u16,
    pub sid: u32,
}

impl FrameHeader {
    /// Decodes an 8-byte little-endian smux header.
    pub fn decode(raw: [u8; HEADER_SIZE]) -> Result<Self, SmuxError> {
        let [ver, cmd, len0, len1, sid0, sid1, sid2, sid3] = raw;
        let version = Version::from_u8(ver)
            .ok_or_else(|| SmuxError::InvalidProtocol(format!("unsupported version {ver}")))?;
        let length = u16::from_le_bytes([len0, len1]);
        let sid = u32::from_le_bytes([sid0, sid1, sid2, sid3]);
        Ok(Self {
            version,
            cmd,
            length,
            sid,
        })
    }

    /// Encodes this header into an 8-byte little-endian array.
    #[must_use]
    pub const fn encode(self) -> [u8; HEADER_SIZE] {
        let [len0, len1] = self.length.to_le_bytes();
        let [s0, s1, s2, s3] = self.sid.to_le_bytes();
        [self.version.as_u8(), self.cmd, len0, len1, s0, s1, s2, s3]
    }
}

/// Decoded `cmdUPD` payload (v2 flow control).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdPayload {
    pub consumed: u32,
    pub window: u32,
}

impl UpdPayload {
    /// Decodes an 8-byte little-endian `cmdUPD` payload.
    #[must_use]
    pub const fn decode(raw: [u8; CMD_UPD_SIZE]) -> Self {
        let [c0, c1, c2, c3, w0, w1, w2, w3] = raw;
        Self {
            consumed: u32::from_le_bytes([c0, c1, c2, c3]),
            window: u32::from_le_bytes([w0, w1, w2, w3]),
        }
    }

    /// Encodes this `cmdUPD` payload into 8 little-endian bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; CMD_UPD_SIZE] {
        let [c0, c1, c2, c3] = self.consumed.to_le_bytes();
        let [w0, w1, w2, w3] = self.window.to_le_bytes();
        [c0, c1, c2, c3, w0, w1, w2, w3]
    }
}

/// Complete smux frame carrying header metadata and optional payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: Version,
    pub cmd: u8,
    pub sid: u32,
    pub data: Bytes,
}

impl Frame {
    /// Encodes header and payload contiguously into `out` so they are written
    /// in a single syscall / TLS record.
    pub fn encode_into(&self, out: &mut BytesMut) -> Result<(), SmuxError> {
        let len = u16::try_from(self.data.len())
            .map_err(|_| SmuxError::InvalidProtocol("frame payload exceeds u16::MAX".to_string()))?;
        let hdr = FrameHeader {
            version: self.version,
            cmd: self.cmd,
            length: len,
            sid: self.sid,
        };
        out.clear();
        out.reserve(HEADER_SIZE + self.data.len());
        out.put_slice(&hdr.encode());
        out.put_slice(&self.data);
        Ok(())
    }
}
