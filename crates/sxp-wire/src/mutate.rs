//! Payloads for the writable-share operations: [`Opcode::Create`](crate::Opcode::Create),
//! [`Opcode::Unlink`](crate::Opcode::Unlink), [`Opcode::Rename`](crate::Opcode::Rename),
//! [`Opcode::List`](crate::Opcode::List) and the staged upload trio
//! [`Opcode::StageOpen`](crate::Opcode::StageOpen) /
//! [`Opcode::StageChunk`](crate::Opcode::StageChunk) /
//! [`Opcode::CommitPath`](crate::Opcode::CommitPath).
//!
//! Every name on the wire is ONE path segment under a directory fid: never `/`, `.`,
//! `..`, empty, or holding NUL. Servers check names with [`valid_name`] before doing
//! anything, so a client cannot walk out of the directory it was granted.
//!
//! All integers are little-endian, like the rest of SXP.

use crate::WireError;

/// Longest single path segment accepted (bytes).
pub const MAX_NAME_LEN: usize = 255;

/// `true` if `name` is one safe path segment.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name.bytes().any(|b| b == b'/' || b == 0 || b == b'\\')
}

fn u16_at(src: &[u8], at: usize) -> Result<u16, WireError> {
    src.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(WireError::TruncatedPayload)
}
fn u32_at(src: &[u8], at: usize) -> Result<u32, WireError> {
    src.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(WireError::TruncatedPayload)
}
fn u64_at(src: &[u8], at: usize) -> Result<u64, WireError> {
    src.get(at..at + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or(WireError::TruncatedPayload)
}
fn name_at(src: &[u8], at: usize, len: usize) -> Result<&str, WireError> {
    let b = src.get(at..at + len).ok_or(WireError::TruncatedPayload)?;
    core::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)
}
fn room(dst: &[u8], len: usize) -> Result<(), WireError> {
    if dst.len() < len {
        Err(WireError::BufferTooSmall)
    } else {
        Ok(())
    }
}

/// What [`CreateReq`] makes.
pub mod node_kind {
    pub const FILE: u8 = 0;
    pub const DIR: u8 = 1;
}

/// `Create` (op fid = parent directory): `[kind: u8][name...]`.
/// Fails with `Exists` if the name is taken. Needs the `create` right on the new path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateReq<'a> {
    pub kind: u8,
    pub name: &'a str,
}

impl<'a> CreateReq<'a> {
    pub const fn encoded_len(&self) -> usize {
        1 + self.name.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encoded_len();
        room(dst, len)?;
        dst[0] = self.kind;
        dst[1..len].copy_from_slice(self.name.as_bytes());
        Ok(len)
    }
    pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
        let kind = *src.first().ok_or(WireError::TruncatedPayload)?;
        Ok(Self {
            kind,
            name: name_at(src, 1, src.len() - 1)?,
        })
    }
}

/// `Unlink` (op fid = parent directory): `[name...]`. Removes a file or an empty
/// directory. Needs the `delete` right on the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlinkReq<'a> {
    pub name: &'a str,
}

impl<'a> UnlinkReq<'a> {
    pub const fn encoded_len(&self) -> usize {
        self.name.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        room(dst, self.name.len())?;
        dst[..self.name.len()].copy_from_slice(self.name.as_bytes());
        Ok(self.name.len())
    }
    pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
        Ok(Self {
            name: name_at(src, 0, src.len())?,
        })
    }
}

/// [`RenameReq::flags`] bits.
pub mod rename_flags {
    /// Atomically replace an existing target (needs `delete` on it too).
    pub const REPLACE: u32 = 1;
}

/// `Rename` (op fid = source directory):
/// `[to_dir_fid: u32][flags: u32][from_len: u16][from...][to...]`.
/// Needs `delete` on the source path and `create` on the target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenameReq<'a> {
    pub to_dir_fid: u32,
    pub flags: u32,
    pub from: &'a str,
    pub to: &'a str,
}

impl<'a> RenameReq<'a> {
    pub const HEADER_LEN: usize = 10;
    pub const fn encoded_len(&self) -> usize {
        Self::HEADER_LEN + self.from.len() + self.to.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encoded_len();
        room(dst, len)?;
        if self.from.len() > u16::MAX as usize {
            return Err(WireError::BufferTooSmall);
        }
        dst[0..4].copy_from_slice(&self.to_dir_fid.to_le_bytes());
        dst[4..8].copy_from_slice(&self.flags.to_le_bytes());
        dst[8..10].copy_from_slice(&(self.from.len() as u16).to_le_bytes());
        let mid = Self::HEADER_LEN + self.from.len();
        dst[Self::HEADER_LEN..mid].copy_from_slice(self.from.as_bytes());
        dst[mid..len].copy_from_slice(self.to.as_bytes());
        Ok(len)
    }
    pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
        let to_dir_fid = u32_at(src, 0)?;
        let flags = u32_at(src, 4)?;
        let from_len = u16_at(src, 8)? as usize;
        let from = name_at(src, Self::HEADER_LEN, from_len)?;
        let rest = Self::HEADER_LEN + from_len;
        let to = name_at(src, rest, src.len() - rest)?;
        Ok(Self {
            to_dir_fid,
            flags,
            from,
            to,
        })
    }
}

/// `List` (op fid = directory): `[start: u32][max_entries: u32]`. The response body is
/// `[next: u32]` (0 when done) followed by [`DirEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListReq {
    pub start: u32,
    pub max_entries: u32,
}

impl ListReq {
    pub const ENCODED_LEN: usize = 8;
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        room(dst, 8)?;
        dst[0..4].copy_from_slice(&self.start.to_le_bytes());
        dst[4..8].copy_from_slice(&self.max_entries.to_le_bytes());
        Ok(8)
    }
    pub fn decode(src: &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            start: u32_at(src, 0)?,
            max_entries: u32_at(src, 4)?,
        })
    }
}

/// One listing record: `[kind: u8][size: u64][mtime: u64][name_len: u16][name...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirEntry<'a> {
    pub kind: u8,
    pub size: u64,
    pub mtime: u64,
    pub name: &'a str,
}

impl<'a> DirEntry<'a> {
    pub const HEADER_LEN: usize = 19;
    pub const fn encoded_len(&self) -> usize {
        Self::HEADER_LEN + self.name.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encoded_len();
        room(dst, len)?;
        dst[0] = self.kind;
        dst[1..9].copy_from_slice(&self.size.to_le_bytes());
        dst[9..17].copy_from_slice(&self.mtime.to_le_bytes());
        dst[17..19].copy_from_slice(&(self.name.len() as u16).to_le_bytes());
        dst[19..len].copy_from_slice(self.name.as_bytes());
        Ok(len)
    }
    /// Decodes one record and returns it with the bytes it used.
    pub fn decode(src: &'a [u8]) -> Result<(Self, usize), WireError> {
        let kind = *src.first().ok_or(WireError::TruncatedPayload)?;
        let size = u64_at(src, 1)?;
        let mtime = u64_at(src, 9)?;
        let n = u16_at(src, 17)? as usize;
        let name = name_at(src, Self::HEADER_LEN, n)?;
        Ok((
            Self {
                kind,
                size,
                mtime,
                name,
            },
            Self::HEADER_LEN + n,
        ))
    }
}

/// [`StageOpenReq::flags`] bits.
pub mod stage_flags {
    /// Replace the target at commit if it exists (needs `delete` on it too).
    pub const REPLACE: u32 = 1;
}

/// `StageOpen` (op fid = target directory):
/// `[digest: [u8; 32]][size: u64][flags: u32][name...]`.
///
/// Starts (or resumes) an upload of `size` bytes whose BLAKE3 is `digest`, to land at
/// `name`. The response is [`StageOpenResp`]: a stage id for the next ops and how many
/// bytes the server already holds (an interrupted upload continues from there).
/// Needs `write` and `create` on the target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageOpenReq<'a> {
    pub digest: [u8; 32],
    pub size: u64,
    pub flags: u32,
    pub name: &'a str,
}

impl<'a> StageOpenReq<'a> {
    pub const HEADER_LEN: usize = 44;
    pub const fn encoded_len(&self) -> usize {
        Self::HEADER_LEN + self.name.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encoded_len();
        room(dst, len)?;
        dst[0..32].copy_from_slice(&self.digest);
        dst[32..40].copy_from_slice(&self.size.to_le_bytes());
        dst[40..44].copy_from_slice(&self.flags.to_le_bytes());
        dst[44..len].copy_from_slice(self.name.as_bytes());
        Ok(len)
    }
    pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
        if src.len() < Self::HEADER_LEN {
            return Err(WireError::TruncatedPayload);
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&src[..32]);
        Ok(Self {
            digest,
            size: u64_at(src, 32)?,
            flags: u32_at(src, 40)?,
            name: name_at(src, 44, src.len() - 44)?,
        })
    }
}

/// Response to `StageOpen`: `[stage_id: u32][have: u64]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageOpenResp {
    pub stage_id: u32,
    pub have: u64,
}

impl StageOpenResp {
    pub const ENCODED_LEN: usize = 12;
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        room(dst, 12)?;
        dst[0..4].copy_from_slice(&self.stage_id.to_le_bytes());
        dst[4..12].copy_from_slice(&self.have.to_le_bytes());
        Ok(12)
    }
    pub fn decode(src: &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            stage_id: u32_at(src, 0)?,
            have: u64_at(src, 4)?,
        })
    }
}

/// `StageChunk` (op fid = stage id): `[offset: u64][data...]`. `offset` must equal the
/// bytes the server holds (chunks go in order; the BLAKE3 runs as they arrive). The
/// response body is the new byte count `[have: u64]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageChunkReq<'a> {
    pub offset: u64,
    pub data: &'a [u8],
}

impl<'a> StageChunkReq<'a> {
    pub const HEADER_LEN: usize = 8;
    pub const fn encoded_len(&self) -> usize {
        Self::HEADER_LEN + self.data.len()
    }
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encoded_len();
        room(dst, len)?;
        dst[0..8].copy_from_slice(&self.offset.to_le_bytes());
        dst[8..len].copy_from_slice(self.data);
        Ok(len)
    }
    pub fn decode(src: &'a [u8]) -> Result<Self, WireError> {
        Ok(Self {
            offset: u64_at(src, 0)?,
            data: &src[8..],
        })
    }
}

// `CommitPath` (op fid = stage id) has an empty body: the server checks the size and
// BLAKE3, then links the staged file at its target in one atomic step. Readers see the
// old file or the whole new one, never a part.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_single_segments() {
        for ok in ["a", "photo.jpg", "...", "über", ".hidden"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "/", "a\0b", "a\\b"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        let long = "x".repeat(256);
        assert!(!valid_name(&long));
    }

    #[test]
    fn round_trips() {
        let mut buf = [0u8; 512];
        let c = CreateReq {
            kind: node_kind::DIR,
            name: "albums",
        };
        let n = c.encode(&mut buf).unwrap();
        assert_eq!(CreateReq::decode(&buf[..n]).unwrap(), c);

        let r = RenameReq {
            to_dir_fid: 7,
            flags: rename_flags::REPLACE,
            from: "a.tmp",
            to: "a.txt",
        };
        let n = r.encode(&mut buf).unwrap();
        assert_eq!(RenameReq::decode(&buf[..n]).unwrap(), r);

        let s = StageOpenReq {
            digest: [3; 32],
            size: 1 << 40,
            flags: 1,
            name: "big.iso",
        };
        let n = s.encode(&mut buf).unwrap();
        assert_eq!(StageOpenReq::decode(&buf[..n]).unwrap(), s);

        let e = DirEntry {
            kind: node_kind::FILE,
            size: 42,
            mtime: 1_700_000_000,
            name: "x",
        };
        let n = e.encode(&mut buf).unwrap();
        assert_eq!(DirEntry::decode(&buf[..n]).unwrap(), (e, n));

        let k = StageChunkReq {
            offset: 9,
            data: b"abc",
        };
        let n = k.encode(&mut buf).unwrap();
        assert_eq!(StageChunkReq::decode(&buf[..n]).unwrap(), k);
    }

    #[test]
    fn truncated_bodies_are_errors_not_panics() {
        let mut buf = [0u8; 64];
        let r = RenameReq {
            to_dir_fid: 1,
            flags: 0,
            from: "abcdef",
            to: "g",
        };
        let n = r.encode(&mut buf).unwrap();
        for cut in 0..n {
            let _ = RenameReq::decode(&buf[..cut]);
            let _ = StageOpenReq::decode(&buf[..cut]);
            let _ = DirEntry::decode(&buf[..cut]);
            let _ = StageChunkReq::decode(&buf[..cut]);
            let _ = ListReq::decode(&buf[..cut]);
        }
        // from_len pointing past the end.
        buf[8] = 200;
        assert!(RenameReq::decode(&buf[..n]).is_err());
    }
}
