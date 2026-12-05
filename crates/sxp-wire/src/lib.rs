#![no_std]

//! Zero-copy `#[repr(C)]` binary wire framing for SXP (9X).
//!
//! Designed for both SexOS `sexnet` PDX servers (in-place NIC ring validation before
//! PKU domain key flip) and userspace QUIC/UDP transports on macOS/Linux/WASM.

#[cfg(test)]
extern crate std;

mod mutate;

/// Magic number `"SXP9"` in little-endian (`0x3950_5853`).
pub const SXP_MAGIC: u32 = u32::from_le_bytes(*b"SXP9");

/// Current SXP protocol major version.
pub const SXP_VERSION: u8 = 1;

/// Fixed byte size of [`FrameHeader`].
pub const FRAME_HEADER_LEN: usize = 32;

/// Fixed byte size of [`OpHeader`].
pub const OP_HEADER_LEN: usize = 16;

/// Frame flag bits.
pub mod flags {
    /// Payload contains `op_count` pipelined operations back-to-back.
    pub const COMPOUND: u8 = 0x01;
    /// Frame is a response corresponding to `seq`.
    pub const RESPONSE: u8 = 0x02;
    /// Payload is aligned for direct SexOS PKU domain key handoff.
    pub const PKU_HANDOFF: u8 = 0x04;
    /// Unsolicited server-pushed stream frame (`live://` subscription).
    pub const STREAM_PUSH: u8 = 0x08;
    /// Transport encryption (Noise/AEAD) active; cleared on local PDX IPC.
    pub const ENCRYPTED: u8 = 0x10;
    /// Frame payload is compressed using [`crate::compress::compress_block`].
    pub const COMPRESSED: u8 = 0x20;
}

/// Core SXP operation codes (Plan 9 9P fused with streaming, capabilities, and BLAKE3 swarms).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Attach = 0x01,
    Walk = 0x02,
    Mount = 0x03,
    Read = 0x04,
    Write = 0x05,
    StreamSub = 0x06,
    StreamData = 0x07,
    CapGrant = 0x08,
    HashFetch = 0x09,
    HashChunk = 0x0A,
    Clunk = 0x0B,
    Stat = 0x0C,
    HashPut = 0x0D,
    /// Make a file or directory under a directory fid ([`payload::CreateReq`]).
    Create = 0x0E,
    /// Remove a file or empty directory under a directory fid ([`payload::UnlinkReq`]).
    Unlink = 0x0F,
    /// Move/rename between directory fids, optionally replacing ([`payload::RenameReq`]).
    Rename = 0x10,
    /// Begin or resume a BLAKE3-verified upload to a path ([`payload::StageOpenReq`]).
    StageOpen = 0x11,
    /// Append in-order bytes to an open stage ([`payload::StageChunkReq`]).
    StageChunk = 0x12,
    /// Verify size + BLAKE3 and atomically link the staged file at its path.
    CommitPath = 0x13,
    /// Page through a directory's entries ([`payload::ListReq`], [`payload::DirEntry`]).
    List = 0x14,
    Error = 0xFF,
}

impl Opcode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Attach),
            0x02 => Some(Self::Walk),
            0x03 => Some(Self::Mount),
            0x04 => Some(Self::Read),
            0x05 => Some(Self::Write),
            0x06 => Some(Self::StreamSub),
            0x07 => Some(Self::StreamData),
            0x08 => Some(Self::CapGrant),
            0x09 => Some(Self::HashFetch),
            0x0A => Some(Self::HashChunk),
            0x0B => Some(Self::Clunk),
            0x0C => Some(Self::Stat),
            0x0D => Some(Self::HashPut),
            0x0E => Some(Self::Create),
            0x0F => Some(Self::Unlink),
            0x10 => Some(Self::Rename),
            0x11 => Some(Self::StageOpen),
            0x12 => Some(Self::StageChunk),
            0x13 => Some(Self::CommitPath),
            0x14 => Some(Self::List),
            0xFF => Some(Self::Error),
            _ => None,
        }
    }
}

/// Wire status codes stored in [`OpHeader::status`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    NotFound = 1,
    PermissionDenied = 2,
    InvalidFid = 3,
    InvalidFrame = 4,
    CapExpired = 5,
    PkuViolation = 6,
    Busy = 7,
    Unsupported = 8,
    NotModified = 9,
    Revoked = 10,
    /// The name is already taken (Create, Rename without REPLACE, commit without REPLACE).
    Exists = 11,
    /// A directory still holds entries.
    NotEmpty = 12,
    /// Staged bytes do not match the announced size or BLAKE3 digest.
    HashMismatch = 13,
    /// Out-of-order stage chunk: resend from the server's byte count.
    WrongOffset = 14,
    Internal = 255,
}

impl Status {
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::NotFound,
            2 => Self::PermissionDenied,
            3 => Self::InvalidFid,
            4 => Self::InvalidFrame,
            5 => Self::CapExpired,
            6 => Self::PkuViolation,
            7 => Self::Busy,
            8 => Self::Unsupported,
            9 => Self::NotModified,
            10 => Self::Revoked,
            11 => Self::Exists,
            12 => Self::NotEmpty,
            13 => Self::HashMismatch,
            14 => Self::WrongOffset,
            _ => Self::Internal,
        }
    }
}

/// Canonical MIME content type identifiers stored in [`NodeStat::mime`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimeType {
    Unknown = 0,
    OctetStream = 1,
    Utf8 = 2,
    Sxui = 3,
    Wasm = 4,
    Png = 5,
    Webp = 6,
    Mp4 = 7,
    Audio = 8,
    Json = 9,
    Markdown = 10,
}

impl MimeType {
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::OctetStream,
            2 => Self::Utf8,
            3 => Self::Sxui,
            4 => Self::Wasm,
            5 => Self::Png,
            6 => Self::Webp,
            7 => Self::Mp4,
            8 => Self::Audio,
            9 => Self::Json,
            10 => Self::Markdown,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "application/octet-stream",
            Self::OctetStream => "application/octet-stream",
            Self::Utf8 => "text/plain; charset=utf-8",
            Self::Sxui => "application/vnd.sxp.ui",
            Self::Wasm => "application/wasm",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
            Self::Mp4 => "video/mp4",
            Self::Audio => "audio/mpeg",
            Self::Json => "application/json",
            Self::Markdown => "text/markdown",
        }
    }
}

/// Node access/capability mode bitflags stored in [`NodeStat::mode`].
pub mod node_mode {
    pub const READABLE: u16 = 0x01;
    pub const WRITABLE: u16 = 0x02;
    pub const STREAMABLE: u16 = 0x04;
    pub const IMMUTABLE: u16 = 0x08;
}

/// Fixed 64-byte synthetic node metadata returned by [`Opcode::Stat`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStat {
    pub size: u64,
    pub mtime: u64,
    pub etag: [u8; 32],
    pub mime: u16,
    pub mode: u16,
    pub reserved: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<NodeStat>() == 64);

impl NodeStat {
    pub const ENCODED_LEN: usize = 64;

    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        if dst.len() < Self::ENCODED_LEN {
            return Err(WireError::BufferTooSmall);
        }
        dst[0..8].copy_from_slice(&self.size.to_le_bytes());
        dst[8..16].copy_from_slice(&self.mtime.to_le_bytes());
        dst[16..48].copy_from_slice(&self.etag);
        dst[48..50].copy_from_slice(&self.mime.to_le_bytes());
        dst[50..52].copy_from_slice(&self.mode.to_le_bytes());
        dst[52..64].copy_from_slice(&self.reserved);
        Ok(Self::ENCODED_LEN)
    }

    pub fn decode(src: &[u8]) -> Result<Self, WireError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(WireError::TruncatedPayload);
        }
        let size = u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        let mtime = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        let mut etag = [0u8; 32];
        etag.copy_from_slice(&src[16..48]);
        let mime = u16::from_le_bytes([src[48], src[49]]);
        let mode = u16::from_le_bytes([src[50], src[51]]);
        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&src[52..64]);
        Ok(Self {
            size,
            mtime,
            etag,
            mime,
            mode,
            reserved,
        })
    }
}

/// Wire validation and framing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BufferTooSmall,
    BadMagic,
    UnsupportedVersion(u8),
    ZeroOpCount,
    TruncatedPayload,
    UnknownOpcode(u8),
    OpCountMismatch,
    UnalignedBuffer,
    InvalidUtf8,
    CorruptCompressedData,
}

/// 32-byte, 8-byte aligned SXP frame header.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u32,
    pub version: u8,
    pub flags: u8,
    pub op_count: u16,
    pub payload_len: u32,
    pub pku_domain: u32,
    pub session_id: u64,
    pub seq: u64,
}

const _: () = assert!(core::mem::size_of::<FrameHeader>() == FRAME_HEADER_LEN);
const _: () = assert!(core::mem::align_of::<FrameHeader>() == 8);

impl FrameHeader {
    pub const fn new(session_id: u64, seq: u64, pku_domain: u32, flags: u8) -> Self {
        Self {
            magic: SXP_MAGIC,
            version: SXP_VERSION,
            flags,
            op_count: 0,
            payload_len: 0,
            pku_domain,
            session_id,
            seq,
        }
    }

    /// Returns `true` if [`flags::COMPRESSED`] is set on this frame header.
    #[inline]
    pub const fn is_compressed(&self) -> bool {
        (self.flags & flags::COMPRESSED) != 0
    }

    pub fn write_to(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < FRAME_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4] = self.version;
        dst[5] = self.flags;
        dst[6..8].copy_from_slice(&self.op_count.to_le_bytes());
        dst[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
        dst[12..16].copy_from_slice(&self.pku_domain.to_le_bytes());
        dst[16..24].copy_from_slice(&self.session_id.to_le_bytes());
        dst[24..32].copy_from_slice(&self.seq.to_le_bytes());
        Ok(())
    }

    pub fn read_from(src: &[u8]) -> Result<Self, WireError> {
        if src.len() < FRAME_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        let magic = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
        if magic != SXP_MAGIC {
            return Err(WireError::BadMagic);
        }
        let version = src[4];
        if version != SXP_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let flags = src[5];
        let op_count = u16::from_le_bytes([src[6], src[7]]);
        if op_count == 0 {
            return Err(WireError::ZeroOpCount);
        }
        let payload_len = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        let pku_domain = u32::from_le_bytes([src[12], src[13], src[14], src[15]]);
        let session_id = u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        let seq = u64::from_le_bytes([
            src[24], src[25], src[26], src[27], src[28], src[29], src[30], src[31],
        ]);
        Ok(Self {
            magic,
            version,
            flags,
            op_count,
            payload_len,
            pku_domain,
            session_id,
            seq,
        })
    }
}

/// 16-byte, 8-byte aligned operation header inside a compound SXP frame.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpHeader {
    pub opcode: u8,
    pub op_flags: u8,
    pub status: u16,
    pub fid: u32,
    pub body_len: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<OpHeader>() == OP_HEADER_LEN);
const _: () = assert!(core::mem::align_of::<OpHeader>() == 4);

impl OpHeader {
    pub const fn new(opcode: Opcode, fid: u32, body_len: u32) -> Self {
        Self {
            opcode: opcode as u8,
            op_flags: 0,
            status: Status::Ok as u16,
            fid,
            body_len,
            reserved: 0,
        }
    }

    pub const fn with_status(mut self, status: Status) -> Self {
        self.status = status as u16;
        self
    }

    pub fn opcode_enum(&self) -> Result<Opcode, WireError> {
        Opcode::from_u8(self.opcode).ok_or(WireError::UnknownOpcode(self.opcode))
    }

    pub fn write_to(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < OP_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        dst[0] = self.opcode;
        dst[1] = self.op_flags;
        dst[2..4].copy_from_slice(&self.status.to_le_bytes());
        dst[4..8].copy_from_slice(&self.fid.to_le_bytes());
        dst[8..12].copy_from_slice(&self.body_len.to_le_bytes());
        dst[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        Ok(())
    }

    pub fn read_from(src: &[u8]) -> Result<Self, WireError> {
        if src.len() < OP_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        let opcode = src[0];
        if Opcode::from_u8(opcode).is_none() {
            return Err(WireError::UnknownOpcode(opcode));
        }
        Ok(Self {
            opcode,
            op_flags: src[1],
            status: u16::from_le_bytes([src[2], src[3]]),
            fid: u32::from_le_bytes([src[4], src[5], src[6], src[7]]),
            body_len: u32::from_le_bytes([src[8], src[9], src[10], src[11]]),
            reserved: u32::from_le_bytes([src[12], src[13], src[14], src[15]]),
        })
    }
}

/// Round `len` up to the next 8-byte alignment boundary.
#[inline]
pub const fn align8(len: usize) -> usize {
    (len + 7) & !7
}

/// Zero-copy borrowed view of a single validated operation inside a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpView<'a> {
    pub header: OpHeader,
    pub body: &'a [u8],
}

/// Zero-copy validated view of an entire SXP frame.
///
/// Validation walks every `OpHeader` in-place so `sexnet` can safely hand off the
/// backing buffer across a SexOS PKU domain boundary without copying bytes.
#[derive(Debug, Clone, Copy)]
pub struct FrameView<'a> {
    pub header: FrameHeader,
    payload: &'a [u8],
}

impl<'a> FrameView<'a> {
    /// Validate an incoming wire buffer in-place with zero heap allocations.
    pub fn parse_and_validate(buf: &'a [u8]) -> Result<Self, WireError> {
        let header = FrameHeader::read_from(buf)?;
        let payload_len = header.payload_len as usize;
        let total = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(WireError::TruncatedPayload)?;
        if buf.len() < total {
            return Err(WireError::TruncatedPayload);
        }
        let payload = &buf[FRAME_HEADER_LEN..total];

        // Walk all operations in-place to verify structural integrity before PKU handoff.
        let mut cursor = 0usize;
        let mut seen = 0u16;
        while seen < header.op_count {
            let op_end = cursor
                .checked_add(OP_HEADER_LEN)
                .ok_or(WireError::TruncatedPayload)?;
            if op_end > payload.len() {
                return Err(WireError::TruncatedPayload);
            }
            let op = OpHeader::read_from(&payload[cursor..])?;
            cursor = op_end;
            let body_len = op.body_len as usize;
            let padded = body_len
                .checked_add(7)
                .map(|v| v & !7)
                .ok_or(WireError::TruncatedPayload)?;
            if cursor
                .checked_add(padded)
                .map_or(true, |end| end > payload.len())
            {
                return Err(WireError::TruncatedPayload);
            }
            cursor += padded;
            seen += 1;
        }
        if cursor != payload.len() {
            return Err(WireError::OpCountMismatch);
        }

        Ok(Self { header, payload })
    }

    /// Iterate over all validated operations in this frame without allocating.
    pub fn ops(&self) -> OpIter<'a> {
        OpIter {
            payload: self.payload,
            cursor: 0,
            remaining: self.header.op_count,
        }
    }
}

/// Zero-allocation iterator over operations inside a [`FrameView`].
pub struct OpIter<'a> {
    payload: &'a [u8],
    cursor: usize,
    remaining: u16,
}

impl<'a> Iterator for OpIter<'a> {
    type Item = OpView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.cursor + OP_HEADER_LEN > self.payload.len() {
            return None;
        }
        let header = OpHeader::read_from(&self.payload[self.cursor..]).ok()?;
        self.cursor += OP_HEADER_LEN;
        let body_len = header.body_len as usize;
        let body = &self.payload[self.cursor..self.cursor + body_len];
        self.cursor += align8(body_len);
        self.remaining -= 1;
        Some(OpView { header, body })
    }
}

/// Zero-allocation encoder that writes a compound SXP frame directly into a caller-supplied buffer.
pub struct FrameWriter<'a> {
    buf: &'a mut [u8],
    header: FrameHeader,
    cursor: usize,
}

impl<'a> FrameWriter<'a> {
    pub fn new(
        buf: &'a mut [u8],
        session_id: u64,
        seq: u64,
        pku_domain: u32,
        flags: u8,
    ) -> Result<Self, WireError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        Ok(Self {
            buf,
            header: FrameHeader::new(session_id, seq, pku_domain, flags),
            cursor: FRAME_HEADER_LEN,
        })
    }

    /// Append a pipelined operation and its payload (zero-padded to 8-byte alignment).
    pub fn push_op(
        &mut self,
        opcode: Opcode,
        fid: u32,
        status: Status,
        body: &[u8],
    ) -> Result<&mut Self, WireError> {
        let padded = align8(body.len());
        let needed = OP_HEADER_LEN + padded;
        if self.cursor + needed > self.buf.len() {
            return Err(WireError::BufferTooSmall);
        }
        let op = OpHeader::new(opcode, fid, body.len() as u32).with_status(status);
        op.write_to(&mut self.buf[self.cursor..])?;
        self.cursor += OP_HEADER_LEN;
        self.buf[self.cursor..self.cursor + body.len()].copy_from_slice(body);
        for b in &mut self.buf[self.cursor + body.len()..self.cursor + padded] {
            *b = 0;
        }
        self.cursor += padded;
        self.header.op_count = self
            .header
            .op_count
            .checked_add(1)
            .ok_or(WireError::BufferTooSmall)?;
        if self.header.op_count > 1 {
            self.header.flags |= flags::COMPOUND;
        }
        Ok(self)
    }

    /// Finalize the 32-byte header and return the exact encoded byte length.
    pub fn finish(mut self) -> Result<usize, WireError> {
        if self.header.op_count == 0 {
            return Err(WireError::ZeroOpCount);
        }
        self.header.payload_len = (self.cursor - FRAME_HEADER_LEN) as u32;
        self.header.write_to(self.buf)?;
        Ok(self.cursor)
    }
}

/// Compact, `no_std`, little-endian typed binary codecs for SXP operation payloads.
///
/// Every codec encodes into and decodes from caller-supplied byte slices with
/// zero heap allocation.
pub mod payload {
    use super::WireError;
    pub use crate::mutate::*;

    /// Payload for [`Opcode::Walk`](super::Opcode::Walk):
    /// `[new_fid: u32 LE][utf8 path bytes...]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WalkReq<'a> {
        pub new_fid: u32,
        pub path: &'a str,
    }

    impl<'a> WalkReq<'a> {
        pub const fn encoded_len(&self) -> usize {
            4 + self.path.len()
        }

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            let len = self.encoded_len();
            if dst.len() < len {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..4].copy_from_slice(&self.new_fid.to_le_bytes());
            dst[4..len].copy_from_slice(self.path.as_bytes());
            Ok(len)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() < 4 {
                return Err(WireError::TruncatedPayload);
            }
            let new_fid = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let path = core::str::from_utf8(&src[4..]).map_err(|_| WireError::InvalidUtf8)?;
            Ok(Self { new_fid, path })
        }
    }

    /// Payload for [`Opcode::Read`](super::Opcode::Read):
    /// `[offset: u32 LE][max_len: u32 LE]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ReadReq {
        pub offset: u32,
        pub max_len: u32,
    }

    impl ReadReq {
        pub const ENCODED_LEN: usize = 8;

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            if dst.len() < Self::ENCODED_LEN {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..4].copy_from_slice(&self.offset.to_le_bytes());
            dst[4..8].copy_from_slice(&self.max_len.to_le_bytes());
            Ok(Self::ENCODED_LEN)
        }

        pub fn decode(src: &[u8]) -> Result<Self, WireError> {
            if src.len() < Self::ENCODED_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let offset = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let max_len = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
            Ok(Self { offset, max_len })
        }
    }

    /// Payload for [`Opcode::StreamSub`](super::Opcode::StreamSub):
    /// `[interval_ms: u32 LE][flags: u32 LE]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StreamSubReq {
        pub interval_ms: u32,
        pub flags: u32,
    }

    impl StreamSubReq {
        pub const ENCODED_LEN: usize = 8;

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            if dst.len() < Self::ENCODED_LEN {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..4].copy_from_slice(&self.interval_ms.to_le_bytes());
            dst[4..8].copy_from_slice(&self.flags.to_le_bytes());
            Ok(Self::ENCODED_LEN)
        }

        pub fn decode(src: &[u8]) -> Result<Self, WireError> {
            if src.len() < Self::ENCODED_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let interval_ms = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let flags = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
            Ok(Self { interval_ms, flags })
        }
    }

    /// Payload for [`Opcode::HashFetch`](super::Opcode::HashFetch):
    /// `[digest: [u8; 32]][chunk_index: u32 LE]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HashFetchReq {
        pub digest: [u8; 32],
        pub chunk_index: u32,
    }

    impl HashFetchReq {
        pub const ENCODED_LEN: usize = 36;

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            if dst.len() < Self::ENCODED_LEN {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..32].copy_from_slice(&self.digest);
            dst[32..36].copy_from_slice(&self.chunk_index.to_le_bytes());
            Ok(Self::ENCODED_LEN)
        }

        pub fn decode(src: &[u8]) -> Result<Self, WireError> {
            if src.len() < Self::ENCODED_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&src[0..32]);
            let chunk_index = u32::from_le_bytes([src[32], src[33], src[34], src[35]]);
            Ok(Self {
                digest,
                chunk_index,
            })
        }
    }

    /// Payload for [`Opcode::HashChunk`](super::Opcode::HashChunk):
    /// `[digest: [u8; 32]][chunk_index: u32 LE][total_chunks: u32 LE][data...]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HashChunkResp<'a> {
        pub digest: [u8; 32],
        pub chunk_index: u32,
        pub total_chunks: u32,
        pub data: &'a [u8],
    }

    impl<'a> HashChunkResp<'a> {
        pub const HEADER_LEN: usize = 40;

        pub const fn encoded_len(&self) -> usize {
            Self::HEADER_LEN + self.data.len()
        }

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            let len = self.encoded_len();
            if dst.len() < len {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..32].copy_from_slice(&self.digest);
            dst[32..36].copy_from_slice(&self.chunk_index.to_le_bytes());
            dst[36..40].copy_from_slice(&self.total_chunks.to_le_bytes());
            dst[40..len].copy_from_slice(self.data);
            Ok(len)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() < Self::HEADER_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&src[0..32]);
            let chunk_index = u32::from_le_bytes([src[32], src[33], src[34], src[35]]);
            let total_chunks = u32::from_le_bytes([src[36], src[37], src[38], src[39]]);
            let data = &src[40..];
            Ok(Self {
                digest,
                chunk_index,
                total_chunks,
                data,
            })
        }
    }

    /// Payload for declarative UI action writes (`/ui/act`):
    /// `[action_id: u32 LE][utf8 input bytes...]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UiActionPayload<'a> {
        pub action_id: u32,
        pub input: &'a str,
    }

    impl<'a> UiActionPayload<'a> {
        pub const fn encoded_len(&self) -> usize {
            4 + self.input.len()
        }

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            let len = self.encoded_len();
            if dst.len() < len {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..4].copy_from_slice(&self.action_id.to_le_bytes());
            dst[4..len].copy_from_slice(self.input.as_bytes());
            Ok(len)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() < 4 {
                return Err(WireError::TruncatedPayload);
            }
            let action_id = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let input = core::str::from_utf8(&src[4..]).map_err(|_| WireError::InvalidUtf8)?;
            Ok(Self { action_id, input })
        }
    }

    /// Payload for [`Opcode::Attach`](super::Opcode::Attach):
    /// exact 208-byte canonical serialized `CapToken`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AttachReq<'a> {
        pub token_bytes: &'a [u8; 208],
    }

    impl<'a> AttachReq<'a> {
        pub const ENCODED_LEN: usize = 208;

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            if dst.len() < Self::ENCODED_LEN {
                return Err(WireError::BufferTooSmall);
            }
            dst[..Self::ENCODED_LEN].copy_from_slice(self.token_bytes);
            Ok(Self::ENCODED_LEN)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() != Self::ENCODED_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let token_bytes: &'a [u8; 208] =
                src.try_into().map_err(|_| WireError::TruncatedPayload)?;
            Ok(Self { token_bytes })
        }
    }

    /// Payload for [`Opcode::CapGrant`](super::Opcode::CapGrant):
    /// `[subject: [u8; 32]][rights: u16 LE][expires_at: u64 LE][prefix_len: u16 LE][utf8 prefix...]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CapGrantReq<'a> {
        pub subject: [u8; 32],
        pub rights: u16,
        pub expires_at: u64,
        pub prefix: &'a str,
    }

    impl<'a> CapGrantReq<'a> {
        pub const HEADER_LEN: usize = 44;

        pub const fn encoded_len(&self) -> usize {
            Self::HEADER_LEN + self.prefix.len()
        }

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            let prefix_len =
                u16::try_from(self.prefix.len()).map_err(|_| WireError::BufferTooSmall)?;
            let len = self.encoded_len();
            if dst.len() < len {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..32].copy_from_slice(&self.subject);
            dst[32..34].copy_from_slice(&self.rights.to_le_bytes());
            dst[34..42].copy_from_slice(&self.expires_at.to_le_bytes());
            dst[42..44].copy_from_slice(&prefix_len.to_le_bytes());
            dst[44..len].copy_from_slice(self.prefix.as_bytes());
            Ok(len)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() < Self::HEADER_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let mut subject = [0u8; 32];
            subject.copy_from_slice(&src[0..32]);
            let rights = u16::from_le_bytes([src[32], src[33]]);
            let expires_at = u64::from_le_bytes([
                src[34], src[35], src[36], src[37], src[38], src[39], src[40], src[41],
            ]);
            let prefix_len = u16::from_le_bytes([src[42], src[43]]) as usize;
            let end = Self::HEADER_LEN
                .checked_add(prefix_len)
                .ok_or(WireError::TruncatedPayload)?;
            if src.len() < end {
                return Err(WireError::TruncatedPayload);
            }
            let prefix = core::str::from_utf8(&src[Self::HEADER_LEN..end])
                .map_err(|_| WireError::InvalidUtf8)?;
            Ok(Self {
                subject,
                rights,
                expires_at,
                prefix,
            })
        }
    }

    /// Payload for conditional [`Opcode::Read`](super::Opcode::Read):
    /// `[offset: u32 LE][max_len: u32 LE][if_none_match: [u8; 32]]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CondReadReq {
        pub offset: u32,
        pub max_len: u32,
        pub if_none_match: [u8; 32],
    }

    impl CondReadReq {
        pub const ENCODED_LEN: usize = 40;

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            if dst.len() < Self::ENCODED_LEN {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..4].copy_from_slice(&self.offset.to_le_bytes());
            dst[4..8].copy_from_slice(&self.max_len.to_le_bytes());
            dst[8..40].copy_from_slice(&self.if_none_match);
            Ok(Self::ENCODED_LEN)
        }

        pub fn decode(src: &[u8]) -> Result<Self, WireError> {
            if src.len() < Self::ENCODED_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let offset = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            let max_len = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
            let mut if_none_match = [0u8; 32];
            if_none_match.copy_from_slice(&src[8..40]);
            Ok(Self {
                offset,
                max_len,
                if_none_match,
            })
        }
    }

    /// Payload for [`Opcode::HashPut`](super::Opcode::HashPut):
    /// `[digest: [u8; 32]][chunk_index: u32 LE][total_chunks: u32 LE][data...]`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HashPutReq<'a> {
        pub digest: [u8; 32],
        pub chunk_index: u32,
        pub total_chunks: u32,
        pub data: &'a [u8],
    }

    impl<'a> HashPutReq<'a> {
        pub const HEADER_LEN: usize = 40;

        pub const fn encoded_len(&self) -> usize {
            Self::HEADER_LEN + self.data.len()
        }

        pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
            let len = self.encoded_len();
            if dst.len() < len {
                return Err(WireError::BufferTooSmall);
            }
            dst[0..32].copy_from_slice(&self.digest);
            dst[32..36].copy_from_slice(&self.chunk_index.to_le_bytes());
            dst[36..40].copy_from_slice(&self.total_chunks.to_le_bytes());
            dst[40..len].copy_from_slice(self.data);
            Ok(len)
        }

        pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
            if src.len() < Self::HEADER_LEN {
                return Err(WireError::TruncatedPayload);
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&src[0..32]);
            let chunk_index = u32::from_le_bytes([src[32], src[33], src[34], src[35]]);
            let total_chunks = u32::from_le_bytes([src[36], src[37], src[38], src[39]]);
            let data = &src[40..];
            Ok(Self {
                digest,
                chunk_index,
                total_chunks,
                data,
            })
        }
    }
}

/// Pure `#![no_std]` fast LZ4-style block compressor and decompressor.
///
/// ## Wire Format
/// - Bytes `0..4`: `uncompressed_len: u32 LE`
/// - Sequence of tokens until end of input:
///   - `token: u8`:
///     - high nibble (`token >> 4`): literal length `0..15` (if `15`, followed by extra
///       bytes each adding `0..255` until a byte `< 255` is read).
///     - low nibble (`token & 0x0F`): match length minus 4 (`0..15`, or `0` on the
///       final literals-only sequence at end of block).
///   - `literal_len` raw literal bytes.
///   - If not at end of block:
///     - `offset: u16 LE` (`1..=65535` back-reference into the already-written output).
///     - If `(token & 0x0F) == 15`, extra match length bytes each adding `0..255`
///       until a byte `< 255` is read.
///     - Copy `match_len = 4 + (token & 0x0F) + extra` bytes from `out_pos - offset`
///       byte-by-byte (safely supporting overlapping RLE copies).
pub mod compress {
    use super::{flags, FrameHeader, WireError, FRAME_HEADER_LEN};

    const HASH_LOG: usize = 10;
    const HASH_SIZE: usize = 1 << HASH_LOG;
    const MIN_MATCH: usize = 4;
    const MAX_OFFSET: usize = 65535;
    /// Minimum frame payload byte length before frame compression is attempted.
    pub const MIN_COMPRESS_PAYLOAD_LEN: usize = 128;

    #[inline]
    fn hash4(data: &[u8], pos: usize) -> usize {
        let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_LOG)) as usize
    }

    #[inline]
    fn push_byte(out: &mut [u8], pos: &mut usize, b: u8) -> Result<(), WireError> {
        if *pos >= out.len() {
            return Err(WireError::BufferTooSmall);
        }
        out[*pos] = b;
        *pos += 1;
        Ok(())
    }

    #[inline]
    fn push_ext_len(out: &mut [u8], pos: &mut usize, mut rem: usize) -> Result<(), WireError> {
        while rem >= 255 {
            push_byte(out, pos, 255)?;
            rem -= 255;
        }
        push_byte(out, pos, rem as u8)
    }

    /// Compress `input` into `out` using a fixed-size stack hash table (`[u16; 1024]`)
    /// with zero heap allocations. Returns the exact compressed byte length.
    pub fn compress_block(input: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
        if input.len() > u32::MAX as usize {
            return Err(WireError::BufferTooSmall);
        }
        if out.len() < 4 {
            return Err(WireError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&(input.len() as u32).to_le_bytes());
        let mut out_pos = 4usize;

        if input.is_empty() {
            return Ok(out_pos);
        }

        let mut table = [0u16; HASH_SIZE];
        let mut anchor = 0usize;
        let mut ip = 0usize;

        if input.len() >= MIN_MATCH {
            let match_limit = input.len() - MIN_MATCH;
            while ip <= match_limit {
                let h = hash4(input, ip);
                let stored = table[h] as usize;
                table[h] = (ip & 0xFFFF) as u16;

                let cand = if (ip & 0xFFFF) >= stored {
                    (ip & !0xFFFF) | stored
                } else if ip >= 0x10000 {
                    ((ip - 0x10000) & !0xFFFF) | stored
                } else {
                    usize::MAX
                };

                if cand < ip
                    && (ip - cand) <= MAX_OFFSET
                    && input[cand] == input[ip]
                    && input[cand + 1] == input[ip + 1]
                    && input[cand + 2] == input[ip + 2]
                    && input[cand + 3] == input[ip + 3]
                {
                    let mut match_len = MIN_MATCH;
                    while ip + match_len < input.len()
                        && input[cand + match_len] == input[ip + match_len]
                    {
                        match_len += 1;
                    }

                    let lit_len = ip - anchor;
                    let ml_code = match_len - MIN_MATCH;
                    let token = ((lit_len.min(15) as u8) << 4) | (ml_code.min(15) as u8);
                    push_byte(out, &mut out_pos, token)?;

                    if lit_len >= 15 {
                        push_ext_len(out, &mut out_pos, lit_len - 15)?;
                    }

                    if out_pos
                        .checked_add(lit_len)
                        .map_or(true, |end| end > out.len())
                    {
                        return Err(WireError::BufferTooSmall);
                    }
                    out[out_pos..out_pos + lit_len].copy_from_slice(&input[anchor..ip]);
                    out_pos += lit_len;

                    let offset = (ip - cand) as u16;
                    if out_pos.checked_add(2).map_or(true, |end| end > out.len()) {
                        return Err(WireError::BufferTooSmall);
                    }
                    out[out_pos..out_pos + 2].copy_from_slice(&offset.to_le_bytes());
                    out_pos += 2;

                    if ml_code >= 15 {
                        push_ext_len(out, &mut out_pos, ml_code - 15)?;
                    }

                    ip += match_len;
                    anchor = ip;
                } else {
                    ip += 1;
                }
            }
        }

        // Emit trailing literals (final sequence has no offset/match).
        if anchor < input.len() {
            let lit_len = input.len() - anchor;
            let token = (lit_len.min(15) as u8) << 4;
            push_byte(out, &mut out_pos, token)?;
            if lit_len >= 15 {
                push_ext_len(out, &mut out_pos, lit_len - 15)?;
            }
            if out_pos
                .checked_add(lit_len)
                .map_or(true, |end| end > out.len())
            {
                return Err(WireError::BufferTooSmall);
            }
            out[out_pos..out_pos + lit_len].copy_from_slice(&input[anchor..]);
            out_pos += lit_len;
        }

        Ok(out_pos)
    }

    /// Decompress a block produced by [`compress_block`] into `out`.
    ///
    /// Performs strict bounds and overflow checks on every read/write and never panics
    /// on arbitrary or malicious input.
    pub fn decompress_block(input: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
        if input.len() < 4 {
            return Err(WireError::TruncatedPayload);
        }
        let expected_len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
        if expected_len > out.len() {
            return Err(WireError::BufferTooSmall);
        }
        if expected_len == 0 {
            if input.len() != 4 {
                return Err(WireError::CorruptCompressedData);
            }
            return Ok(0);
        }

        let mut in_pos = 4usize;
        let mut out_pos = 0usize;

        while in_pos < input.len() {
            let token = input[in_pos];
            in_pos += 1;

            let mut lit_len = (token >> 4) as usize;
            if lit_len == 15 {
                loop {
                    if in_pos >= input.len() {
                        return Err(WireError::TruncatedPayload);
                    }
                    let extra = input[in_pos] as usize;
                    in_pos += 1;
                    lit_len = lit_len
                        .checked_add(extra)
                        .ok_or(WireError::CorruptCompressedData)?;
                    if lit_len > expected_len - out_pos {
                        return Err(WireError::CorruptCompressedData);
                    }
                    if extra < 255 {
                        break;
                    }
                }
            }

            if in_pos
                .checked_add(lit_len)
                .map_or(true, |end| end > input.len())
            {
                return Err(WireError::TruncatedPayload);
            }
            if out_pos
                .checked_add(lit_len)
                .map_or(true, |end| end > expected_len)
            {
                return Err(WireError::CorruptCompressedData);
            }
            out[out_pos..out_pos + lit_len].copy_from_slice(&input[in_pos..in_pos + lit_len]);
            in_pos += lit_len;
            out_pos += lit_len;

            if in_pos == input.len() {
                if (token & 0x0F) != 0 {
                    return Err(WireError::CorruptCompressedData);
                }
                break;
            }

            if in_pos.checked_add(2).map_or(true, |end| end > input.len()) {
                return Err(WireError::TruncatedPayload);
            }
            let offset = u16::from_le_bytes([input[in_pos], input[in_pos + 1]]) as usize;
            in_pos += 2;
            if offset == 0 || offset > out_pos {
                return Err(WireError::CorruptCompressedData);
            }

            let ml_nibble = (token & 0x0F) as usize;
            let mut match_len = ml_nibble + MIN_MATCH;
            if ml_nibble == 15 {
                loop {
                    if in_pos >= input.len() {
                        return Err(WireError::TruncatedPayload);
                    }
                    let extra = input[in_pos] as usize;
                    in_pos += 1;
                    match_len = match_len
                        .checked_add(extra)
                        .ok_or(WireError::CorruptCompressedData)?;
                    if match_len > expected_len - out_pos {
                        return Err(WireError::CorruptCompressedData);
                    }
                    if extra < 255 {
                        break;
                    }
                }
            }

            if out_pos
                .checked_add(match_len)
                .map_or(true, |end| end > expected_len)
            {
                return Err(WireError::CorruptCompressedData);
            }

            // Byte-by-byte copy handles overlapping matches (e.g. offset == 1 RLE) safely.
            let mut src_pos = out_pos - offset;
            for _ in 0..match_len {
                out[out_pos] = out[src_pos];
                out_pos += 1;
                src_pos += 1;
            }
        }

        if out_pos != expected_len {
            return Err(WireError::CorruptCompressedData);
        }

        Ok(out_pos)
    }

    /// Opportunistically compress an SXP frame's payload into `dst`.
    ///
    /// If `payload_len > 128` and [`compress_block`] shrinks the payload by at least 12%,
    /// writes a new [`FrameHeader`] with [`flags::COMPRESSED`] set and `payload_len = compressed_len`,
    /// followed by the compressed payload. Otherwise copies the frame unchanged.
    pub fn compress_frame_payload(frame_bytes: &[u8], dst: &mut [u8]) -> Result<usize, WireError> {
        let mut header = FrameHeader::read_from(frame_bytes)?;
        let payload_len = header.payload_len as usize;
        let total = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(WireError::TruncatedPayload)?;
        if frame_bytes.len() < total {
            return Err(WireError::TruncatedPayload);
        }
        if dst.len() < FRAME_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }

        if !header.is_compressed() && payload_len > MIN_COMPRESS_PAYLOAD_LEN {
            if let Ok(compressed_len) = compress_block(
                &frame_bytes[FRAME_HEADER_LEN..total],
                &mut dst[FRAME_HEADER_LEN..],
            ) {
                if (compressed_len as u64) * 100 <= (payload_len as u64) * 88 {
                    header.flags |= flags::COMPRESSED;
                    header.payload_len = compressed_len as u32;
                    header.write_to(&mut dst[..FRAME_HEADER_LEN])?;
                    return Ok(FRAME_HEADER_LEN + compressed_len);
                }
            }
        }

        if dst.len() < total {
            return Err(WireError::BufferTooSmall);
        }
        dst[..total].copy_from_slice(&frame_bytes[..total]);
        Ok(total)
    }

    /// Decompress an SXP frame's payload into `dst`, clearing [`flags::COMPRESSED`]
    /// so [`super::FrameView::parse_and_validate`] can inspect the restored frame identically.
    ///
    /// If [`flags::COMPRESSED`] is not set, copies the frame unchanged.
    pub fn decompress_frame_payload(
        frame_bytes: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, WireError> {
        let mut header = FrameHeader::read_from(frame_bytes)?;
        let payload_len = header.payload_len as usize;
        let total = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(WireError::TruncatedPayload)?;
        if frame_bytes.len() < total {
            return Err(WireError::TruncatedPayload);
        }

        if !header.is_compressed() {
            if dst.len() < total {
                return Err(WireError::BufferTooSmall);
            }
            dst[..total].copy_from_slice(&frame_bytes[..total]);
            return Ok(total);
        }

        if dst.len() < FRAME_HEADER_LEN {
            return Err(WireError::BufferTooSmall);
        }
        let decompressed_len = decompress_block(
            &frame_bytes[FRAME_HEADER_LEN..total],
            &mut dst[FRAME_HEADER_LEN..],
        )?;
        header.flags &= !flags::COMPRESSED;
        header.payload_len = decompressed_len as u32;
        header.write_to(&mut dst[..FRAME_HEADER_LEN])?;
        Ok(FRAME_HEADER_LEN + decompressed_len)
    }
}

pub use compress::{compress_frame_payload, decompress_frame_payload};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compound_frame_roundtrip_zero_alloc() {
        let mut buf = [0u8; 256];
        let mut writer =
            FrameWriter::new(&mut buf, 0xCAFE_BABE, 42, 3, flags::PKU_HANDOFF).unwrap();
        writer
            .push_op(Opcode::Walk, 1, Status::Ok, b"gpu0/temp")
            .unwrap()
            .push_op(Opcode::Read, 2, Status::Ok, &[0u8; 8])
            .unwrap()
            .push_op(Opcode::Clunk, 2, Status::Ok, &[])
            .unwrap();
        let len = writer.finish().unwrap();

        let view = FrameView::parse_and_validate(&buf[..len]).unwrap();
        assert_eq!(view.header.session_id, 0xCAFE_BABE);
        assert_eq!(view.header.seq, 42);
        assert_eq!(view.header.pku_domain, 3);
        assert_eq!(view.header.op_count, 3);
        assert_ne!(view.header.flags & flags::COMPOUND, 0);

        let mut ops = view.ops();
        let op1 = ops.next().unwrap();
        assert_eq!(op1.header.opcode_enum().unwrap(), Opcode::Walk);
        assert_eq!(op1.body, b"gpu0/temp");

        let op2 = ops.next().unwrap();
        assert_eq!(op2.header.opcode_enum().unwrap(), Opcode::Read);
        assert_eq!(op2.body.len(), 8);

        let op3 = ops.next().unwrap();
        assert_eq!(op3.header.opcode_enum().unwrap(), Opcode::Clunk);
        assert!(op3.body.is_empty());
        assert!(ops.next().is_none());
    }

    #[test]
    fn rejects_corrupted_magic_and_truncated_payload() {
        let mut buf = [0u8; 64];
        let mut writer = FrameWriter::new(&mut buf, 1, 1, 0, 0).unwrap();
        writer
            .push_op(Opcode::Read, 1, Status::Ok, b"hello")
            .unwrap();
        let len = writer.finish().unwrap();

        assert_eq!(
            FrameView::parse_and_validate(&buf[..len - 4]).unwrap_err(),
            WireError::TruncatedPayload
        );

        buf[0] ^= 0xFF;
        assert_eq!(
            FrameView::parse_and_validate(&buf[..len]).unwrap_err(),
            WireError::BadMagic
        );
    }

    #[test]
    fn payload_walk_req_roundtrip() {
        let req = payload::WalkReq {
            new_fid: 42,
            path: "gpu0/temp",
        };
        let mut buf = [0u8; 64];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, req.encoded_len());
        assert_eq!(payload::WalkReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..3]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::WalkReq::decode(&buf[..3]).unwrap_err(),
            WireError::TruncatedPayload
        );

        let bad_utf8 = [1, 0, 0, 0, 0xFF, 0xFE];
        assert_eq!(
            payload::WalkReq::decode(&bad_utf8).unwrap_err(),
            WireError::InvalidUtf8
        );
    }

    #[test]
    fn payload_read_req_roundtrip() {
        let req = payload::ReadReq {
            offset: 1024,
            max_len: 4096,
        };
        let mut buf = [0u8; 16];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, payload::ReadReq::ENCODED_LEN);
        assert_eq!(payload::ReadReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..7]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::ReadReq::decode(&buf[..7]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_stream_sub_req_roundtrip() {
        let req = payload::StreamSubReq {
            interval_ms: 250,
            flags: 0x0003,
        };
        let mut buf = [0u8; 16];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, payload::StreamSubReq::ENCODED_LEN);
        assert_eq!(payload::StreamSubReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..4]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::StreamSubReq::decode(&buf[..4]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_hash_fetch_req_roundtrip() {
        let req = payload::HashFetchReq {
            digest: [0xAB; 32],
            chunk_index: 7,
        };
        let mut buf = [0u8; 64];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, payload::HashFetchReq::ENCODED_LEN);
        assert_eq!(payload::HashFetchReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..35]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::HashFetchReq::decode(&buf[..35]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_hash_chunk_resp_roundtrip() {
        let resp = payload::HashChunkResp {
            digest: [0x5C; 32],
            chunk_index: 2,
            total_chunks: 10,
            data: b"immutable blake3 chunk bytes",
        };
        let mut buf = [0u8; 128];
        let n = resp.encode(&mut buf).unwrap();
        assert_eq!(n, resp.encoded_len());
        assert_eq!(payload::HashChunkResp::decode(&buf[..n]).unwrap(), resp);

        assert_eq!(
            resp.encode(&mut buf[..39]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::HashChunkResp::decode(&buf[..39]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_ui_action_roundtrip() {
        let act = payload::UiActionPayload {
            action_id: 99,
            input: "prompt=hello world",
        };
        let mut buf = [0u8; 64];
        let n = act.encode(&mut buf).unwrap();
        assert_eq!(n, act.encoded_len());
        assert_eq!(payload::UiActionPayload::decode(&buf[..n]).unwrap(), act);

        assert_eq!(
            act.encode(&mut buf[..3]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::UiActionPayload::decode(&buf[..3]).unwrap_err(),
            WireError::TruncatedPayload
        );

        let bad_utf8 = [99, 0, 0, 0, 0x80];
        assert_eq!(
            payload::UiActionPayload::decode(&bad_utf8).unwrap_err(),
            WireError::InvalidUtf8
        );
    }

    #[test]
    fn payload_attach_req_roundtrip() {
        let token = [0x5Au8; 208];
        let req = payload::AttachReq {
            token_bytes: &token,
        };
        let mut buf = [0u8; 224];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, payload::AttachReq::ENCODED_LEN);
        assert_eq!(payload::AttachReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..207]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::AttachReq::decode(&buf[..207]).unwrap_err(),
            WireError::TruncatedPayload
        );
        assert_eq!(
            payload::AttachReq::decode(&buf[..209]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_cap_grant_req_roundtrip() {
        let req = payload::CapGrantReq {
            subject: [0x33u8; 32],
            rights: 0x0005,
            expires_at: 1_900_000_000,
            prefix: "/gpu0/temp",
        };
        let mut buf = [0u8; 128];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, req.encoded_len());
        assert_eq!(payload::CapGrantReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..n - 1]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::CapGrantReq::decode(&buf[..payload::CapGrantReq::HEADER_LEN - 1]).unwrap_err(),
            WireError::TruncatedPayload
        );
        assert_eq!(
            payload::CapGrantReq::decode(&buf[..n - 1]).unwrap_err(),
            WireError::TruncatedPayload
        );

        let mut bad_utf8 = buf;
        bad_utf8[payload::CapGrantReq::HEADER_LEN] = 0xFF;
        assert_eq!(
            payload::CapGrantReq::decode(&bad_utf8[..n]).unwrap_err(),
            WireError::InvalidUtf8
        );
    }

    #[test]
    fn node_stat_roundtrip_and_enums() {
        assert_eq!(Opcode::from_u8(0x0C), Some(Opcode::Stat));
        assert_eq!(Opcode::from_u8(0x0D), Some(Opcode::HashPut));
        assert_eq!(Status::from_u16(9), Status::NotModified);
        assert_eq!(Status::from_u16(10), Status::Revoked);
        assert_eq!(MimeType::from_u16(3), MimeType::Sxui);
        assert_eq!(MimeType::Sxui.as_str(), "application/vnd.sxp.ui");
        assert_eq!(MimeType::from_u16(999), MimeType::Unknown);

        let stat = NodeStat {
            size: 1_048_576,
            mtime: 1_750_000_000,
            etag: [0x7Eu8; 32],
            mime: MimeType::Sxui as u16,
            mode: node_mode::READABLE | node_mode::STREAMABLE,
            reserved: [0u8; 12],
        };
        let mut buf = [0u8; 64];
        let n = stat.encode(&mut buf).unwrap();
        assert_eq!(n, NodeStat::ENCODED_LEN);
        assert_eq!(NodeStat::decode(&buf[..n]).unwrap(), stat);

        assert_eq!(
            stat.encode(&mut buf[..63]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            NodeStat::decode(&buf[..63]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_cond_read_req_roundtrip() {
        let req = payload::CondReadReq {
            offset: 512,
            max_len: 8192,
            if_none_match: [0x42u8; 32],
        };
        let mut buf = [0u8; 64];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, payload::CondReadReq::ENCODED_LEN);
        assert_eq!(payload::CondReadReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..39]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::CondReadReq::decode(&buf[..39]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    #[test]
    fn payload_hash_put_req_roundtrip() {
        let req = payload::HashPutReq {
            digest: [0x9Au8; 32],
            chunk_index: 3,
            total_chunks: 12,
            data: b"blake3 chunk payload",
        };
        let mut buf = [0u8; 128];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, req.encoded_len());
        assert_eq!(payload::HashPutReq::decode(&buf[..n]).unwrap(), req);

        assert_eq!(
            req.encode(&mut buf[..39]).unwrap_err(),
            WireError::BufferTooSmall
        );
        assert_eq!(
            payload::HashPutReq::decode(&buf[..39]).unwrap_err(),
            WireError::TruncatedPayload
        );
    }

    struct Xorshift64(u64);

    impl Xorshift64 {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        #[inline]
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        #[inline]
        fn next_usize(&mut self, bound: usize) -> usize {
            if bound == 0 {
                0
            } else {
                (self.next_u64() as usize) % bound
            }
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = self.next_u64() as u8;
            }
        }
    }

    #[test]
    fn compress_block_roundtrips_edge_cases_and_achieves_strong_ratio() {
        let mut comp = std::vec![0u8; 160_000];
        let mut decomp = std::vec![0u8; 160_000];

        // 1. Empty input
        let c = compress::compress_block(&[], &mut comp).unwrap();
        assert_eq!(c, 4);
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(d, 0);

        // 2. Tiny inputs (1..=16 bytes)
        for len in 1..=16 {
            let input: std::vec::Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let c = compress::compress_block(&input, &mut comp).unwrap();
            let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
            assert_eq!(&decomp[..d], input.as_slice());
        }

        // 3. Overlapping RLE copy (offset == 1, length > 500 -> multiple 255 match extension bytes)
        let rle = std::vec![b'A'; 1024];
        let c = compress::compress_block(&rle, &mut comp).unwrap();
        assert!(
            c < 32,
            "1024 repeated bytes should compress to < 32 bytes, got {c}"
        );
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(&decomp[..d], rle.as_slice());

        // 4. Period-3 overlapping copy (offset == 3)
        let period3: std::vec::Vec<u8> = (0..900).map(|i| b"xyz"[i % 3]).collect();
        let c = compress::compress_block(&period3, &mut comp).unwrap();
        assert!(c < 40);
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(&decomp[..d], period3.as_slice());

        // 5. Long incompressible literal run (> 600 bytes -> multiple 255 literal extension bytes)
        let mut rng = Xorshift64::new(0xDEAD_BEEF_CAFE_BABE);
        let mut random_in = std::vec![0u8; 700];
        rng.fill_bytes(&mut random_in);
        let c = compress::compress_block(&random_in, &mut comp).unwrap();
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(&decomp[..d], random_in.as_slice());

        // 6. Structured telemetry/JSON-like payload: verify strong compression ratio
        let mut structured = std::vec::Vec::new();
        for i in 0..64 {
            let line = std::format!(
                "{{\"node\":\"beau-5090\",\"gpu\":0,\"temp_c\":64,\"util\":{},\"status\":\"ok\"}}\n",
                i % 10
            );
            structured.extend_from_slice(line.as_bytes());
        }
        let c = compress::compress_block(&structured, &mut comp).unwrap();
        assert!(
            c * 100 <= structured.len() * 30,
            "expected >= 70% compression on structured telemetry, got {c}/{}",
            structured.len()
        );
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(&decomp[..d], structured.as_slice());

        // 7. Large input (> 65535 bytes) exercising 16-bit hash table wraparound
        let mut large = std::vec::Vec::with_capacity(80_000);
        for i in 0..2_000u32 {
            large.extend_from_slice(b"SXP9-FRAME-TELEMETRY-CHUNK-");
            large.extend_from_slice(&i.to_le_bytes());
            large.extend_from_slice(b"---------");
        }
        let c = compress::compress_block(&large, &mut comp).unwrap();
        assert!(c < large.len() / 2);
        let d = compress::decompress_block(&comp[..c], &mut decomp).unwrap();
        assert_eq!(&decomp[..d], large.as_slice());
    }

    #[test]
    fn compress_and_decompress_frame_payload_roundtrip_and_threshold() {
        // Compressible payload > 128 bytes -> sets flags::COMPRESSED
        let body =
            b"{\"metric\":\"rtx5090_temp\",\"value\":\"64C\",\"host\":\"beau-5090\"}\n".repeat(16);
        let mut raw_frame = std::vec![0u8; 4096];
        let mut w = FrameWriter::new(&mut raw_frame, 0x1234, 77, 5, flags::RESPONSE).unwrap();
        w.push_op(Opcode::Read, 10, Status::Ok, &body).unwrap();
        let raw_len = w.finish().unwrap();

        let mut wire_buf = std::vec![0u8; 4096];
        let wire_len = compress_frame_payload(&raw_frame[..raw_len], &mut wire_buf).unwrap();
        let hdr = FrameHeader::read_from(&wire_buf[..wire_len]).unwrap();
        assert!(hdr.is_compressed());
        assert!(wire_len < raw_len);

        let mut restored = std::vec![0u8; 4096];
        let restored_len = decompress_frame_payload(&wire_buf[..wire_len], &mut restored).unwrap();
        assert_eq!(restored_len, raw_len);
        assert_eq!(&restored[..restored_len], &raw_frame[..raw_len]);

        let view = FrameView::parse_and_validate(&restored[..restored_len]).unwrap();
        assert!(!view.header.is_compressed());
        let op = view.ops().next().unwrap();
        assert_eq!(op.body, body.as_slice());

        // Small frame (payload_len <= 128) -> left uncompressed
        let mut small_frame = [0u8; 128];
        let mut sw = FrameWriter::new(&mut small_frame, 1, 1, 0, 0).unwrap();
        sw.push_op(Opcode::Read, 1, Status::Ok, b"tiny").unwrap();
        let small_len = sw.finish().unwrap();

        let mut out_small = [0u8; 128];
        let out_small_len =
            compress_frame_payload(&small_frame[..small_len], &mut out_small).unwrap();
        assert_eq!(out_small_len, small_len);
        assert!(!FrameHeader::read_from(&out_small[..out_small_len])
            .unwrap()
            .is_compressed());
        assert_eq!(&out_small[..out_small_len], &small_frame[..small_len]);
    }

    #[test]
    fn decompress_block_rejects_malicious_inputs() {
        let mut out = [0u8; 256];

        // Offset == 0
        let bad_zero_offset = [
            10, 0, 0, 0, // expected_len = 10
            0x20, b'a', b'b', // 2 literals, match nibble 0 -> match_len 4
            0, 0, // offset = 0 (INVALID)
        ];
        assert_eq!(
            compress::decompress_block(&bad_zero_offset, &mut out).unwrap_err(),
            WireError::CorruptCompressedData
        );

        // Offset > written
        let bad_oob_offset = [
            10, 0, 0, 0, // expected_len = 10
            0x20, b'a', b'b', // 2 literals written
            5, 0, // offset = 5 > 2 (INVALID)
        ];
        assert_eq!(
            compress::decompress_block(&bad_oob_offset, &mut out).unwrap_err(),
            WireError::CorruptCompressedData
        );

        // Expected len larger than output buffer
        let huge_len = [0xFF, 0xFF, 0xFF, 0x7F];
        assert_eq!(
            compress::decompress_block(&huge_len, &mut out).unwrap_err(),
            WireError::BufferTooSmall
        );

        // Non-zero trailing bytes when expected_len == 0
        let trailing_zero = [0, 0, 0, 0, 0x00];
        assert_eq!(
            compress::decompress_block(&trailing_zero, &mut out).unwrap_err(),
            WireError::CorruptCompressedData
        );
    }

    #[test]
    fn adversarial_fuzz_15000_frames_stats_and_compressed_blocks_zero_panics() {
        let mut rng = Xorshift64::new(0x5850_395F_4655_5A5A);

        // Build a valid baseline compound frame and a valid baseline compressed block
        // so we can exercise both pure random and targeted bit-flipped/truncated mutations.
        let mut valid_frame = [0u8; 512];
        let mut fw = FrameWriter::new(&mut valid_frame, 7, 9, 2, flags::PKU_HANDOFF).unwrap();
        let repeated = b"lugosi-telemetry-frame-data-".repeat(8);
        fw.push_op(Opcode::Walk, 0, Status::Ok, b"gpu0/temp")
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &repeated)
            .unwrap();
        let valid_frame_len = fw.finish().unwrap();

        let mut valid_comp_frame = [0u8; 512];
        let valid_comp_frame_len =
            compress_frame_payload(&valid_frame[..valid_frame_len], &mut valid_comp_frame).unwrap();

        let mut valid_comp_block = [0u8; 512];
        let valid_comp_block_len =
            compress::compress_block(&repeated, &mut valid_comp_block).unwrap();

        let mut scratch_comp = [0u8; 512];
        let mut scratch_decomp = [0u8; 512];
        let mut mut_buf = [0u8; 512];

        for i in 0..16_000usize {
            let mode = i % 4;
            let len = match mode {
                0 => {
                    // Pure random buffer
                    let l = rng.next_usize(256);
                    rng.fill_bytes(&mut mut_buf[..l]);
                    l
                }
                1 => {
                    // Truncated or bit-flipped valid uncompressed frame
                    mut_buf[..valid_frame_len].copy_from_slice(&valid_frame[..valid_frame_len]);
                    let flips = 1 + rng.next_usize(6);
                    for _ in 0..flips {
                        let idx = rng.next_usize(valid_frame_len);
                        mut_buf[idx] ^= 1u8 << rng.next_usize(8);
                    }
                    if rng.next_usize(3) == 0 {
                        rng.next_usize(valid_frame_len)
                    } else {
                        valid_frame_len
                    }
                }
                2 => {
                    // Truncated or bit-flipped valid compressed frame
                    mut_buf[..valid_comp_frame_len]
                        .copy_from_slice(&valid_comp_frame[..valid_comp_frame_len]);
                    let flips = 1 + rng.next_usize(6);
                    for _ in 0..flips {
                        let idx = rng.next_usize(valid_comp_frame_len);
                        mut_buf[idx] ^= 1u8 << rng.next_usize(8);
                    }
                    if rng.next_usize(3) == 0 {
                        rng.next_usize(valid_comp_frame_len)
                    } else {
                        valid_comp_frame_len
                    }
                }
                _ => {
                    // Truncated or bit-flipped valid compressed block
                    mut_buf[..valid_comp_block_len]
                        .copy_from_slice(&valid_comp_block[..valid_comp_block_len]);
                    let flips = 1 + rng.next_usize(6);
                    for _ in 0..flips {
                        let idx = rng.next_usize(valid_comp_block_len);
                        mut_buf[idx] ^= 1u8 << rng.next_usize(8);
                    }
                    if rng.next_usize(3) == 0 {
                        rng.next_usize(valid_comp_block_len)
                    } else {
                        valid_comp_block_len
                    }
                }
            };

            let slice = &mut_buf[..len];

            // Must never panic on any input:
            if let Ok(view) = FrameView::parse_and_validate(slice) {
                for op in view.ops() {
                    let _ = op.header.opcode_enum();
                }
            }
            let _ = NodeStat::decode(slice);
            let _ = compress::decompress_block(slice, &mut scratch_decomp);
            let _ = decompress_frame_payload(slice, &mut scratch_decomp);
            let _ = compress_frame_payload(slice, &mut scratch_comp);

            // Also verify roundtrip property on random inputs with adequate output capacity
            if mode == 0 {
                if let Ok(c_len) = compress::compress_block(slice, &mut scratch_comp) {
                    let d_len =
                        compress::decompress_block(&scratch_comp[..c_len], &mut scratch_decomp)
                            .unwrap();
                    assert_eq!(&scratch_decomp[..d_len], slice);
                }
            }
        }
    }
}
