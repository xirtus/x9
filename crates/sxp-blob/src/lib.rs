//! BLAKE3 content-addressed swarm chunk store for SXP (`hash://blake3:<hex>`).
//!
//! Blobs are split into fixed 64 KiB chunks (`CHUNK_SIZE`), indexed by their
//! full-blob 256-bit BLAKE3 root digest, and verified both per-chunk and over
//! the reassembled payload.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::collections::BTreeMap;
#[cfg(feature = "std")]
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "std")]
use std::fs;
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

/// Fixed chunk size for swarm transfers (64 KiB).
pub const CHUNK_SIZE: usize = 64 * 1024;

const HASH_URI_PREFIX: &str = "hash://blake3:";
#[cfg(feature = "std")]
const META_MAGIC: [u8; 4] = *b"SXBM";
#[cfg(feature = "std")]
const META_VERSION: u32 = 1;
#[cfg(feature = "std")]
const META_HEADER_LEN: usize = 4 + 4 + 32 + 8 + 4;

/// Metadata describing a content-addressed blob and its chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMeta {
    pub root_hash: [u8; 32],
    pub total_len: u64,
    pub chunk_count: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
}

/// A single immutable chunk belonging to a content-addressed blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub root_hash: [u8; 32],
    pub index: u32,
    pub total_chunks: u32,
    pub data: Vec<u8>,
}

/// Errors returned by blob store and reassembly operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobError {
    NotFound,
    InvalidChunkIndex,
    HashMismatch,
    Io(String),
}

impl fmt::Display for BlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlobError::NotFound => write!(f, "blob or chunk not found"),
            BlobError::InvalidChunkIndex => write!(f, "invalid chunk index"),
            BlobError::HashMismatch => write!(f, "BLAKE3 hash mismatch"),
            BlobError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for BlobError {}

/// Verifies that `data` hashes to `root_hash` using BLAKE3 (constant-time comparison).
pub fn verify_blob(root_hash: &[u8; 32], data: &[u8]) -> bool {
    blake3::hash(data) == blake3::Hash::from(*root_hash)
}

/// Formats a 32-byte BLAKE3 root digest as `hash://blake3:<64-lowercase-hex>`.
pub fn format_hash_uri(root_hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(HASH_URI_PREFIX.len() + 64);
    out.push_str(HASH_URI_PREFIX);
    encode_hex_into(root_hash, &mut out);
    out
}

/// Parses a `hash://blake3:<64-hex>` URI into its 32-byte BLAKE3 digest.
pub fn parse_hash_uri(uri: &str) -> Option<[u8; 32]> {
    let hex = uri.strip_prefix(HASH_URI_PREFIX)?;
    decode_hex_32(hex)
}

#[cfg(feature = "std")]
fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_hex_into(bytes, &mut out);
    out
}

fn encode_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn compute_meta_and_chunks(data: &[u8]) -> (BlobMeta, Vec<Vec<u8>>) {
    let root_hash = *blake3::hash(data).as_bytes();
    let total_len = data.len() as u64;

    if data.is_empty() {
        let meta = BlobMeta {
            root_hash,
            total_len: 0,
            chunk_count: 0,
            chunk_hashes: Vec::new(),
        };
        return (meta, Vec::new());
    }

    let chunk_count = data.len().div_ceil(CHUNK_SIZE);
    let mut chunk_hashes = Vec::with_capacity(chunk_count);
    let mut chunks = Vec::with_capacity(chunk_count);

    for slice in data.chunks(CHUNK_SIZE) {
        chunk_hashes.push(*blake3::hash(slice).as_bytes());
        chunks.push(slice.to_vec());
    }

    let meta = BlobMeta {
        root_hash,
        total_len,
        chunk_count: chunks.len() as u32,
        chunk_hashes,
    };
    (meta, chunks)
}

/// In-memory content-addressed BLAKE3 blob store.
#[derive(Debug, Default, Clone)]
pub struct MemBlobStore {
    blobs: BTreeMap<[u8; 32], (BlobMeta, Vec<Vec<u8>>)>,
}

impl MemBlobStore {
    /// Creates an empty in-memory blob store.
    pub fn new() -> Self {
        Self {
            blobs: BTreeMap::new(),
        }
    }

    /// Computes the BLAKE3 root digest and per-chunk digests, stores all chunks,
    /// and returns the resulting `BlobMeta`.
    pub fn put(&mut self, data: &[u8]) -> BlobMeta {
        let (meta, chunks) = compute_meta_and_chunks(data);
        self.blobs.insert(meta.root_hash, (meta.clone(), chunks));
        meta
    }

    /// Reassembles all chunks for `root_hash` and verifies the full BLAKE3 digest.
    pub fn get(&self, root_hash: &[u8; 32]) -> Result<Vec<u8>, BlobError> {
        let (meta, chunks) = self.blobs.get(root_hash).ok_or(BlobError::NotFound)?;
        if meta.root_hash != *root_hash || chunks.len() != meta.chunk_count as usize {
            return Err(BlobError::HashMismatch);
        }

        let mut assembled = Vec::with_capacity(meta.total_len as usize);
        for (idx, chunk) in chunks.iter().enumerate() {
            let expected = meta.chunk_hashes.get(idx).ok_or(BlobError::HashMismatch)?;
            if !verify_blob(expected, chunk) {
                return Err(BlobError::HashMismatch);
            }
            assembled.extend_from_slice(chunk);
        }

        if !verify_blob(root_hash, &assembled) {
            return Err(BlobError::HashMismatch);
        }
        Ok(assembled)
    }

    /// Returns stored metadata for `root_hash`, if present.
    pub fn get_meta(&self, root_hash: &[u8; 32]) -> Option<BlobMeta> {
        self.blobs.get(root_hash).map(|(meta, _)| meta.clone())
    }

    /// Fetches and verifies a single chunk by index.
    pub fn get_chunk(&self, root_hash: &[u8; 32], index: u32) -> Result<Chunk, BlobError> {
        let (meta, chunks) = self.blobs.get(root_hash).ok_or(BlobError::NotFound)?;
        if index >= meta.chunk_count {
            return Err(BlobError::InvalidChunkIndex);
        }
        let data = chunks
            .get(index as usize)
            .ok_or(BlobError::InvalidChunkIndex)?;
        let expected = meta
            .chunk_hashes
            .get(index as usize)
            .ok_or(BlobError::HashMismatch)?;
        if !verify_blob(expected, data) {
            return Err(BlobError::HashMismatch);
        }
        Ok(Chunk {
            root_hash: meta.root_hash,
            index,
            total_chunks: meta.chunk_count,
            data: data.clone(),
        })
    }

    /// Lists metadata for all blobs currently in the store.
    pub fn list(&self) -> Vec<BlobMeta> {
        self.blobs.values().map(|(meta, _)| meta.clone()).collect()
    }
}

/// Reassembles out-of-order `Chunk`s received from swarm peers and verifies
/// the complete BLAKE3 digest upon finalization.
#[derive(Debug, Clone)]
pub struct BlobAssembler {
    root_hash: [u8; 32],
    total_chunks: u32,
    expected_chunk_hashes: Option<Vec<[u8; 32]>>,
    chunks: BTreeMap<u32, Vec<u8>>,
}

impl BlobAssembler {
    /// Creates a new assembler expecting `total_chunks` for `root_hash`.
    pub fn new(root_hash: [u8; 32], total_chunks: u32) -> Self {
        Self {
            root_hash,
            total_chunks,
            expected_chunk_hashes: None,
            chunks: BTreeMap::new(),
        }
    }

    /// Creates a new assembler pre-populated with per-chunk hashes from `BlobMeta`
    /// so corrupted chunks are rejected immediately in `push_chunk`.
    pub fn from_meta(meta: &BlobMeta) -> Self {
        Self {
            root_hash: meta.root_hash,
            total_chunks: meta.chunk_count,
            expected_chunk_hashes: Some(meta.chunk_hashes.clone()),
            chunks: BTreeMap::new(),
        }
    }

    /// Inserts a chunk received from a peer (may arrive in any order).
    pub fn push_chunk(&mut self, chunk: Chunk) -> Result<(), BlobError> {
        if chunk.root_hash != self.root_hash {
            return Err(BlobError::HashMismatch);
        }
        if chunk.total_chunks != self.total_chunks || chunk.index >= self.total_chunks {
            return Err(BlobError::InvalidChunkIndex);
        }
        if chunk.data.len() > CHUNK_SIZE {
            return Err(BlobError::InvalidChunkIndex);
        }
        if let Some(ref hashes) = self.expected_chunk_hashes {
            let expected = hashes
                .get(chunk.index as usize)
                .ok_or(BlobError::InvalidChunkIndex)?;
            if !verify_blob(expected, &chunk.data) {
                return Err(BlobError::HashMismatch);
            }
        }
        self.chunks.insert(chunk.index, chunk.data);
        Ok(())
    }

    /// Returns the sorted list of chunk indices not yet received.
    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.total_chunks)
            .filter(|idx| !self.chunks.contains_key(idx))
            .collect()
    }

    /// Returns `true` when all chunks `0..total_chunks` have been received.
    pub fn is_complete(&self) -> bool {
        self.chunks.len() == self.total_chunks as usize
    }

    /// Returns the number of unique chunks received so far.
    pub fn received_count(&self) -> u32 {
        self.chunks.len() as u32
    }

    /// Reassembles all chunks in order and verifies the complete BLAKE3 digest
    /// against `expected_root`.
    pub fn finalize(&self, expected_root: &[u8; 32]) -> Result<Vec<u8>, BlobError> {
        if expected_root != &self.root_hash {
            return Err(BlobError::HashMismatch);
        }
        if !self.is_complete() {
            return Err(BlobError::NotFound);
        }

        let total_size: usize = self.chunks.values().map(Vec::len).sum();
        let mut assembled = Vec::with_capacity(total_size);
        for idx in 0..self.total_chunks {
            let data = self.chunks.get(&idx).ok_or(BlobError::NotFound)?;
            assembled.extend_from_slice(data);
        }

        if !verify_blob(expected_root, &assembled) {
            return Err(BlobError::HashMismatch);
        }
        Ok(assembled)
    }
}

/// Persistent disk-backed BLAKE3 blob store.
///
/// Layout under `<root_dir>/`:
/// ```text
/// <root_dir>/
/// └── <64-hex-root-hash>/
///     ├── meta.bin
///     ├── chunk_00000000.bin
///     └── ...
/// ```
#[cfg(feature = "std")]
#[derive(Debug, Clone)]
pub struct DiskBlobStore {
    root_dir: PathBuf,
}

#[cfg(feature = "std")]
impl DiskBlobStore {
    /// Opens (or creates) a disk blob store rooted at `root_dir` (e.g. `.lugosi/blobs`).
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, BlobError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir).map_err(|e| BlobError::Io(e.to_string()))?;
        Ok(Self { root_dir })
    }

    /// Returns the root directory backing this store.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Computes BLAKE3 root and chunk digests, persists chunks and metadata to disk,
    /// and returns `BlobMeta`.
    pub fn put(&mut self, data: &[u8]) -> Result<BlobMeta, BlobError> {
        let (meta, chunks) = compute_meta_and_chunks(data);
        let dir = self.blob_dir(&meta.root_hash);
        fs::create_dir_all(&dir).map_err(|e| BlobError::Io(e.to_string()))?;

        for (idx, chunk) in chunks.iter().enumerate() {
            let path = Self::chunk_path(&dir, idx as u32);
            fs::write(&path, chunk).map_err(|e| BlobError::Io(e.to_string()))?;
        }

        let meta_bytes = encode_meta(&meta);
        fs::write(Self::meta_path(&dir), meta_bytes).map_err(|e| BlobError::Io(e.to_string()))?;

        Ok(meta)
    }

    /// Reassembles all persisted chunks for `root_hash` and verifies per-chunk
    /// and full-blob BLAKE3 digests.
    pub fn get(&self, root_hash: &[u8; 32]) -> Result<Vec<u8>, BlobError> {
        let dir = self.blob_dir(root_hash);
        let meta = self.read_meta(&dir, Some(root_hash))?;

        let mut assembled = Vec::with_capacity(meta.total_len as usize);
        for idx in 0..meta.chunk_count {
            let chunk_path = Self::chunk_path(&dir, idx);
            let chunk_data = fs::read(&chunk_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    BlobError::NotFound
                } else {
                    BlobError::Io(e.to_string())
                }
            })?;
            let expected = meta
                .chunk_hashes
                .get(idx as usize)
                .ok_or(BlobError::HashMismatch)?;
            if !verify_blob(expected, &chunk_data) {
                return Err(BlobError::HashMismatch);
            }
            assembled.extend_from_slice(&chunk_data);
        }

        if !verify_blob(root_hash, &assembled) {
            return Err(BlobError::HashMismatch);
        }
        Ok(assembled)
    }

    /// Reads stored metadata for `root_hash`, if present and valid.
    pub fn get_meta(&self, root_hash: &[u8; 32]) -> Option<BlobMeta> {
        let dir = self.blob_dir(root_hash);
        self.read_meta(&dir, Some(root_hash)).ok()
    }

    /// Reads and verifies a single persisted chunk by index.
    pub fn get_chunk(&self, root_hash: &[u8; 32], index: u32) -> Result<Chunk, BlobError> {
        let dir = self.blob_dir(root_hash);
        let meta = self.read_meta(&dir, Some(root_hash))?;
        if index >= meta.chunk_count {
            return Err(BlobError::InvalidChunkIndex);
        }

        let chunk_path = Self::chunk_path(&dir, index);
        let data = fs::read(&chunk_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BlobError::NotFound
            } else {
                BlobError::Io(e.to_string())
            }
        })?;
        let expected = meta
            .chunk_hashes
            .get(index as usize)
            .ok_or(BlobError::HashMismatch)?;
        if !verify_blob(expected, &data) {
            return Err(BlobError::HashMismatch);
        }

        Ok(Chunk {
            root_hash: meta.root_hash,
            index,
            total_chunks: meta.chunk_count,
            data,
        })
    }

    /// Lists metadata for all valid blobs persisted under `root_dir`.
    pub fn list(&self) -> Vec<BlobMeta> {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return Vec::new();
        };
        let mut metas = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(dir_hash) = decode_hex_32(name) else {
                continue;
            };
            if let Ok(meta) = self.read_meta(&path, Some(&dir_hash)) {
                metas.push(meta);
            }
        }
        metas.sort_by_key(|m| m.root_hash);
        metas
    }

    fn blob_dir(&self, root_hash: &[u8; 32]) -> PathBuf {
        self.root_dir.join(encode_hex(root_hash))
    }

    fn meta_path(blob_dir: &Path) -> PathBuf {
        blob_dir.join("meta.bin")
    }

    fn chunk_path(blob_dir: &Path, index: u32) -> PathBuf {
        blob_dir.join(format!("chunk_{index:08}.bin"))
    }

    fn read_meta(
        &self,
        blob_dir: &Path,
        expected_root: Option<&[u8; 32]>,
    ) -> Result<BlobMeta, BlobError> {
        let bytes = fs::read(Self::meta_path(blob_dir)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BlobError::NotFound
            } else {
                BlobError::Io(e.to_string())
            }
        })?;
        let meta = decode_meta(&bytes)?;
        if let Some(root) = expected_root {
            if meta.root_hash != *root {
                return Err(BlobError::HashMismatch);
            }
        }
        Ok(meta)
    }
}

#[cfg(feature = "std")]
fn encode_meta(meta: &BlobMeta) -> Vec<u8> {
    let mut buf = Vec::with_capacity(META_HEADER_LEN + meta.chunk_hashes.len() * 32);
    buf.extend_from_slice(&META_MAGIC);
    buf.extend_from_slice(&META_VERSION.to_le_bytes());
    buf.extend_from_slice(&meta.root_hash);
    buf.extend_from_slice(&meta.total_len.to_le_bytes());
    buf.extend_from_slice(&meta.chunk_count.to_le_bytes());
    for hash in &meta.chunk_hashes {
        buf.extend_from_slice(hash);
    }
    buf
}

#[cfg(feature = "std")]
fn decode_meta(bytes: &[u8]) -> Result<BlobMeta, BlobError> {
    if bytes.len() < META_HEADER_LEN {
        return Err(BlobError::HashMismatch);
    }
    if bytes[0..4] != META_MAGIC {
        return Err(BlobError::HashMismatch);
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if version != META_VERSION {
        return Err(BlobError::HashMismatch);
    }
    let mut root_hash = [0u8; 32];
    root_hash.copy_from_slice(&bytes[8..40]);
    let total_len = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(bytes[48..52].try_into().unwrap());

    let expected_len = META_HEADER_LEN
        .checked_add((chunk_count as usize).saturating_mul(32))
        .ok_or(BlobError::HashMismatch)?;
    if bytes.len() != expected_len {
        return Err(BlobError::HashMismatch);
    }

    let mut chunk_hashes = Vec::with_capacity(chunk_count as usize);
    let mut offset = META_HEADER_LEN;
    for _ in 0..chunk_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes[offset..offset + 32]);
        chunk_hashes.push(h);
        offset += 32;
    }

    Ok(BlobMeta {
        root_hash,
        total_len,
        chunk_count,
        chunk_hashes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 17) & 0xff) as u8).collect()
    }

    #[test]
    fn hash_uri_roundtrip_and_validation() {
        let digest = *blake3::hash(b"lugosi-sxp-blob").as_bytes();
        let uri = format_hash_uri(&digest);
        assert!(uri.starts_with("hash://blake3:"));
        assert_eq!(uri.len(), "hash://blake3:".len() + 64);
        assert_eq!(parse_hash_uri(&uri), Some(digest));

        // Uppercase hex is also accepted.
        let upper = format!("hash://blake3:{}", uri["hash://blake3:".len()..].to_uppercase());
        assert_eq!(parse_hash_uri(&upper), Some(digest));

        // Invalid URIs are rejected.
        assert_eq!(parse_hash_uri("live://beau-5090/gpu0"), None);
        assert_eq!(parse_hash_uri("hash://blake3:abcd"), None);
        assert_eq!(
            parse_hash_uri(&format!("hash://blake3:{}z", "0".repeat(63))),
            None
        );
    }

    #[test]
    fn verify_blob_accepts_valid_and_rejects_tampered() {
        let data = b"hello sexos swarm";
        let root = *blake3::hash(data).as_bytes();
        assert!(verify_blob(&root, data));

        let mut tampered = data.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_blob(&root, &tampered));
    }

    #[test]
    fn mem_store_multi_chunk_put_get_and_list() {
        let mut store = MemBlobStore::new();
        // 200 KiB -> 4 chunks (64K, 64K, 64K, 8K)
        let payload = sample_payload(200 * 1024);
        let meta = store.put(&payload);

        assert_eq!(meta.total_len, (200 * 1024) as u64);
        assert_eq!(meta.chunk_count, 4);
        assert_eq!(meta.chunk_hashes.len(), 4);
        assert!(verify_blob(&meta.root_hash, &payload));

        assert_eq!(store.get_meta(&meta.root_hash), Some(meta.clone()));
        assert_eq!(store.get(&meta.root_hash).unwrap(), payload);

        let c0 = store.get_chunk(&meta.root_hash, 0).unwrap();
        assert_eq!(c0.index, 0);
        assert_eq!(c0.total_chunks, 4);
        assert_eq!(c0.data.len(), CHUNK_SIZE);

        let c3 = store.get_chunk(&meta.root_hash, 3).unwrap();
        assert_eq!(c3.index, 3);
        assert_eq!(c3.data.len(), 8 * 1024);

        assert_eq!(
            store.get_chunk(&meta.root_hash, 4),
            Err(BlobError::InvalidChunkIndex)
        );
        assert_eq!(store.get(&[0u8; 32]), Err(BlobError::NotFound));
        assert_eq!(store.list(), vec![meta]);
    }

    #[test]
    fn mem_store_empty_blob() {
        let mut store = MemBlobStore::new();
        let meta = store.put(b"");
        assert_eq!(meta.total_len, 0);
        assert_eq!(meta.chunk_count, 0);
        assert!(meta.chunk_hashes.is_empty());
        assert_eq!(store.get(&meta.root_hash).unwrap(), Vec::<u8>::new());
        assert_eq!(
            store.get_chunk(&meta.root_hash, 0),
            Err(BlobError::InvalidChunkIndex)
        );

        let assembler = BlobAssembler::new(meta.root_hash, 0);
        assert!(assembler.missing_chunks().is_empty());
        assert_eq!(assembler.finalize(&meta.root_hash).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn assembler_out_of_order_reassembly() {
        let mut store = MemBlobStore::new();
        // 3 chunks: 64K + 64K + 1234 bytes
        let payload = sample_payload(2 * CHUNK_SIZE + 1234);
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 3);

        let mut assembler = BlobAssembler::new(meta.root_hash, meta.chunk_count);
        assert_eq!(assembler.missing_chunks(), vec![0, 1, 2]);
        assert!(!assembler.is_complete());
        assert_eq!(assembler.finalize(&meta.root_hash), Err(BlobError::NotFound));

        // Deliver chunks out of order: 2, 0, duplicate 2, 1
        assembler
            .push_chunk(store.get_chunk(&meta.root_hash, 2).unwrap())
            .unwrap();
        assert_eq!(assembler.missing_chunks(), vec![0, 1]);
        assert_eq!(assembler.received_count(), 1);

        assembler
            .push_chunk(store.get_chunk(&meta.root_hash, 0).unwrap())
            .unwrap();
        assert_eq!(assembler.missing_chunks(), vec![1]);

        // Duplicate chunk is idempotent
        assembler
            .push_chunk(store.get_chunk(&meta.root_hash, 2).unwrap())
            .unwrap();
        assert_eq!(assembler.received_count(), 2);

        assembler
            .push_chunk(store.get_chunk(&meta.root_hash, 1).unwrap())
            .unwrap();
        assert!(assembler.missing_chunks().is_empty());
        assert!(assembler.is_complete());

        let assembled = assembler.finalize(&meta.root_hash).unwrap();
        assert_eq!(assembled, payload);
    }

    #[test]
    fn assembler_rejects_tampering_and_wrong_root() {
        let mut store = MemBlobStore::new();
        let payload = sample_payload(CHUNK_SIZE + 512);
        let meta = store.put(&payload);

        let c0 = store.get_chunk(&meta.root_hash, 0).unwrap();
        let mut tampered_c1 = store.get_chunk(&meta.root_hash, 1).unwrap();
        tampered_c1.data[10] ^= 0xff;

        // Without per-chunk hashes, tampering is caught at finalize()
        let mut assembler = BlobAssembler::new(meta.root_hash, meta.chunk_count);
        assembler.push_chunk(c0.clone()).unwrap();
        assembler.push_chunk(tampered_c1.clone()).unwrap();
        assert_eq!(
            assembler.finalize(&meta.root_hash),
            Err(BlobError::HashMismatch)
        );

        // With BlobMeta, tampering is caught immediately at push_chunk()
        let mut strict = BlobAssembler::from_meta(&meta);
        strict.push_chunk(c0).unwrap();
        assert_eq!(strict.push_chunk(tampered_c1), Err(BlobError::HashMismatch));

        // Mismatched root hash on finalize is rejected
        let valid_c1 = store.get_chunk(&meta.root_hash, 1).unwrap();
        strict.push_chunk(valid_c1).unwrap();
        let wrong_root = [0xAA; 32];
        assert_eq!(strict.finalize(&wrong_root), Err(BlobError::HashMismatch));
    }

    #[cfg(feature = "std")]
    #[test]
    fn disk_store_persistence_and_corruption_detection() {
        let unique = format!(
            "sxp_blob_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);

        let payload_a = sample_payload(150 * 1024); // 3 chunks
        let payload_b = b"short manifest".to_vec();

        let (meta_a, meta_b) = {
            let mut store = DiskBlobStore::open(&dir).unwrap();
            let ma = store.put(&payload_a).unwrap();
            let mb = store.put(&payload_b).unwrap();
            assert_eq!(store.get(&ma.root_hash).unwrap(), payload_a);
            assert_eq!(store.get(&mb.root_hash).unwrap(), payload_b);
            (ma, mb)
        };

        // Reopen from disk and verify persistence
        let reopened = DiskBlobStore::open(&dir).unwrap();
        assert_eq!(reopened.get_meta(&meta_a.root_hash), Some(meta_a.clone()));
        assert_eq!(reopened.get(&meta_a.root_hash).unwrap(), payload_a);
        assert_eq!(reopened.get(&meta_b.root_hash).unwrap(), payload_b);

        let chunk1 = reopened.get_chunk(&meta_a.root_hash, 1).unwrap();
        assert_eq!(chunk1.data, payload_a[CHUNK_SIZE..2 * CHUNK_SIZE]);

        let listed = reopened.list();
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&meta_a));
        assert!(listed.contains(&meta_b));

        // Tamper with chunk 1 on disk and verify both get_chunk() and get() reject it
        let tampered_path = dir
            .join(encode_hex(&meta_a.root_hash))
            .join("chunk_00000001.bin");
        let mut corrupted = fs::read(&tampered_path).unwrap();
        corrupted[0] ^= 0x55;
        fs::write(&tampered_path, corrupted).unwrap();

        assert_eq!(
            reopened.get_chunk(&meta_a.root_hash, 1),
            Err(BlobError::HashMismatch)
        );
        assert_eq!(
            reopened.get(&meta_a.root_hash),
            Err(BlobError::HashMismatch)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
