//! Content-addressed P2P Drive built on SXP (`sxp-blob`, `sxp-cap`, `sxp-ns`).
//!
//! Provides:
//! - [`DriveManifest`]: canonical, compact binary folder manifest (`"SXDR"`) whose
//!   BLAKE3 digest ([`DriveManifest::root_hash`]) uniquely identifies an entire synced
//!   directory tree as a single `hash://blake3:...` URI.
//! - [`DriveManifest::diff`]: instant delta sync computing `added`, `modified`, and
//!   `removed` entries between two manifests.
//! - [`DriveMount`]: a Plan 9 / SXP [`Namespace`] backed by a content-addressed
//!   [`MemBlobStore`] and [`DriveManifest`], exposing files transparently alongside
//!   `/_manifest` (binary manifest) and `/_root` (`hash://blake3:...`).
//! - [`mint_share_cap`]: attenuates and Ed25519-signs a shareable `cap://` token
//!   scoped to a single folder prefix or file.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use sxp_blob::{format_hash_uri, BlobError, MemBlobStore};
use sxp_cap::{CapError, CapToken, NodeId, Rights};
use sxp_ns::{BlobProvider, Namespace, NsError};

/// Binary magic bytes for an encoded [`DriveManifest`].
pub const MANIFEST_MAGIC: [u8; 4] = *b"SXDR";

/// Current binary format version for [`DriveManifest`].
pub const MANIFEST_VERSION: u16 = 1;

/// Virtual namespace path returning the canonical binary [`DriveManifest`].
pub const VIRTUAL_MANIFEST_PATH: &str = "/_manifest";

/// Virtual namespace path returning the `hash://blake3:<hex>` root URI of the drive.
pub const VIRTUAL_ROOT_PATH: &str = "/_root";

/// Errors returned by [`DriveManifest`] codec and drive operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveError {
    InvalidMagic,
    UnsupportedVersion(u16),
    Truncated,
    InvalidUtf8,
    TrailingBytes,
    FieldTooLong,
    Blob(BlobError),
}

impl fmt::Display for DriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid SXDR manifest magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SXDR manifest version: {v}"),
            Self::Truncated => write!(f, "truncated SXDR manifest"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in SXDR manifest"),
            Self::TrailingBytes => write!(f, "unexpected trailing bytes in SXDR manifest"),
            Self::FieldTooLong => write!(f, "manifest string field exceeds u16::MAX bytes"),
            Self::Blob(e) => write!(f, "blob store error: {e}"),
        }
    }
}

impl std::error::Error for DriveError {}

impl From<BlobError> for DriveError {
    fn from(e: BlobError) -> Self {
        Self::Blob(e)
    }
}

/// Metadata for a single file stored in a [`DriveManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveEntry {
    pub path: String,
    pub blob_hash: [u8; 32],
    pub size: u64,
    pub mime: String,
    pub modified_at: u64,
}

/// Delta between two [`DriveManifest`] snapshots for instant P2P sync.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriveDiff {
    /// Entries present in the target manifest that did not exist in the base manifest.
    pub added: Vec<DriveEntry>,
    /// Entries present in both manifests whose content hash or metadata changed.
    pub modified: Vec<DriveEntry>,
    /// Normalized paths present in the base manifest that were removed in the target.
    pub removed: Vec<String>,
}

impl DriveDiff {
    /// Returns `true` if there are no added, modified, or removed entries.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }
}

/// Canonical, content-addressed directory tree manifest.
///
/// Entries are keyed by normalized absolute paths (e.g. `/docs/readme.md`) in a
/// [`BTreeMap`], ensuring deterministic binary serialization and identical BLAKE3
/// root hashes across all peers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriveManifest {
    pub entries: BTreeMap<String, DriveEntry>,
}

impl DriveManifest {
    /// Creates an empty drive manifest.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or replaces an entry, normalizing its path to a leading `/`.
    pub fn insert(&mut self, mut entry: DriveEntry) {
        let norm = normalize_path(&entry.path);
        entry.path = norm.clone();
        self.entries.insert(norm, entry);
    }

    /// Removes an entry by path, returning the removed [`DriveEntry`] if present.
    pub fn remove(&mut self, path: &str) -> Option<DriveEntry> {
        self.entries.remove(&normalize_path(path))
    }

    /// Looks up an entry by path.
    pub fn get(&self, path: &str) -> Option<&DriveEntry> {
        self.entries.get(&normalize_path(path))
    }

    /// Encodes the manifest into its compact canonical binary format (`"SXDR"`).
    ///
    /// Wire layout (all integers little-endian):
    /// ```text
    /// [magic: "SXDR" (4)] [version: u16 (2)] [entry_count: u32 (4)]
    /// repeated entry_count times (in sorted path order):
    ///   [path_len: u16] [path_utf8: path_len]
    ///   [blob_hash: 32]
    ///   [size: u64]
    ///   [mime_len: u16] [mime_utf8: mime_len]
    ///   [modified_at: u64]
    /// ```
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(10 + self.entries.len() * 80);
        buf.extend_from_slice(&MANIFEST_MAGIC);
        buf.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());

        for (key, entry) in &self.entries {
            let path_bytes = key.as_bytes();
            let path_len = u16::try_from(path_bytes.len()).unwrap_or(u16::MAX);
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes[..path_len as usize]);

            buf.extend_from_slice(&entry.blob_hash);
            buf.extend_from_slice(&entry.size.to_le_bytes());

            let mime_bytes = entry.mime.as_bytes();
            let mime_len = u16::try_from(mime_bytes.len()).unwrap_or(u16::MAX);
            buf.extend_from_slice(&mime_len.to_le_bytes());
            buf.extend_from_slice(&mime_bytes[..mime_len as usize]);

            buf.extend_from_slice(&entry.modified_at.to_le_bytes());
        }

        buf
    }

    /// Decodes a canonical binary `"SXDR"` manifest.
    pub fn decode(bytes: &[u8]) -> Result<Self, DriveError> {
        if bytes.len() < 10 {
            return Err(DriveError::Truncated);
        }
        if bytes[0..4] != MANIFEST_MAGIC {
            return Err(DriveError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != MANIFEST_VERSION {
            return Err(DriveError::UnsupportedVersion(version));
        }
        let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;

        let mut cursor = 10usize;
        let mut entries = BTreeMap::new();

        for _ in 0..count {
            let path_len = read_u16(bytes, &mut cursor)? as usize;
            let path_slice = read_slice(bytes, &mut cursor, path_len)?;
            let path = core::str::from_utf8(path_slice)
                .map_err(|_| DriveError::InvalidUtf8)?
                .to_string();

            let hash_slice = read_slice(bytes, &mut cursor, 32)?;
            let mut blob_hash = [0u8; 32];
            blob_hash.copy_from_slice(hash_slice);

            let size = read_u64(bytes, &mut cursor)?;

            let mime_len = read_u16(bytes, &mut cursor)? as usize;
            let mime_slice = read_slice(bytes, &mut cursor, mime_len)?;
            let mime = core::str::from_utf8(mime_slice)
                .map_err(|_| DriveError::InvalidUtf8)?
                .to_string();

            let modified_at = read_u64(bytes, &mut cursor)?;

            let norm = normalize_path(&path);
            entries.insert(
                norm.clone(),
                DriveEntry {
                    path: norm,
                    blob_hash,
                    size,
                    mime,
                    modified_at,
                },
            );
        }

        if cursor != bytes.len() {
            return Err(DriveError::TrailingBytes);
        }

        Ok(Self { entries })
    }

    /// Computes the canonical 256-bit BLAKE3 root digest of this manifest.
    ///
    /// A single `hash://blake3:<hex>` URI uniquely represents the entire synced folder tree.
    pub fn root_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }

    /// Returns the `hash://blake3:<hex>` URI for [`DriveManifest::root_hash`].
    pub fn root_uri(&self) -> String {
        format_hash_uri(&self.root_hash())
    }

    /// Computes the delta required to transition from `self` to `other`.
    pub fn diff(&self, other: &DriveManifest) -> DriveDiff {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        for (path, other_entry) in &other.entries {
            match self.entries.get(path) {
                None => added.push(other_entry.clone()),
                Some(self_entry) if self_entry != other_entry => {
                    modified.push(other_entry.clone());
                }
                Some(_) => {}
            }
        }

        for path in self.entries.keys() {
            if !other.entries.contains_key(path) {
                removed.push(path.clone());
            }
        }

        DriveDiff {
            added,
            modified,
            removed,
        }
    }
}

/// Content-addressed P2P Drive mount implementing [`sxp_ns::Namespace`] and
/// [`sxp_ns::BlobProvider`].
///
/// Files written to a `DriveMount` are automatically deduplicated into 64 KiB
/// BLAKE3-verified chunks in [`MemBlobStore`] and indexed in [`DriveManifest`].
/// Reading `/_manifest` returns the canonical `"SXDR"` binary manifest, and
/// reading `/_root` returns the drive's `hash://blake3:<hex>` root URI.
#[derive(Debug, Default, Clone)]
pub struct DriveMount {
    store: MemBlobStore,
    manifest: DriveManifest,
}

impl DriveMount {
    /// Creates an empty [`DriveMount`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DriveMount`] from an existing blob store and manifest.
    pub fn from_parts(store: MemBlobStore, manifest: DriveManifest) -> Self {
        Self { store, manifest }
    }

    /// Returns a reference to the underlying content-addressed [`MemBlobStore`].
    pub fn store(&self) -> &MemBlobStore {
        &self.store
    }

    /// Returns a mutable reference to the underlying [`MemBlobStore`].
    pub fn store_mut(&mut self) -> &mut MemBlobStore {
        &mut self.store
    }

    /// Returns a reference to the current [`DriveManifest`].
    pub fn manifest(&self) -> &DriveManifest {
        &self.manifest
    }

    /// Returns the canonical BLAKE3 root digest of the current manifest.
    pub fn root_hash(&self) -> [u8; 32] {
        self.manifest.root_hash()
    }

    /// Returns the `hash://blake3:<hex>` URI of the current manifest.
    pub fn root_uri(&self) -> String {
        self.manifest.root_uri()
    }

    /// Stores `data` into the BLAKE3 blob store (automatically deduplicating identical
    /// content) and records a [`DriveEntry`] with explicit `mime` and `modified_at`.
    pub fn put_file(
        &mut self,
        path: &str,
        data: &[u8],
        mime: &str,
        modified_at: u64,
    ) -> DriveEntry {
        let norm = normalize_path(path);
        let meta = self.store.put(data);
        let entry = DriveEntry {
            path: norm.clone(),
            blob_hash: meta.root_hash,
            size: meta.total_len,
            mime: mime.to_string(),
            modified_at,
        };
        self.manifest.entries.insert(norm, entry.clone());
        entry
    }

    /// Removes a file entry from the manifest (leaving immutable blobs intact for
    /// deduplicated references or snapshots).
    pub fn remove_file(&mut self, path: &str) -> Option<DriveEntry> {
        self.manifest.remove(path)
    }
}

impl Namespace for DriveMount {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let norm = normalize_path(path);
        let bytes = if norm == VIRTUAL_MANIFEST_PATH {
            self.manifest.encode()
        } else if norm == VIRTUAL_ROOT_PATH {
            self.manifest.root_uri().into_bytes()
        } else {
            let entry = self.manifest.entries.get(&norm).ok_or(NsError::NotFound)?;
            self.store
                .get(&entry.blob_hash)
                .map_err(|_| NsError::NotFound)?
        };

        if offset >= bytes.len() {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(max_len).min(bytes.len());
        Ok(bytes[offset..end].to_vec())
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let norm = normalize_path(path);
        if norm == VIRTUAL_MANIFEST_PATH || norm == VIRTUAL_ROOT_PATH {
            return Err(NsError::ReadOnly);
        }
        let mime = self
            .manifest
            .entries
            .get(&norm)
            .map(|e| e.mime.clone())
            .unwrap_or_else(|| infer_mime(&norm).to_string());
        let modified_at = unix_now_secs();
        self.put_file(&norm, data, &mime, modified_at);
        Ok(data.len())
    }

    fn exists(&self, path: &str) -> bool {
        let norm = normalize_path(path);
        norm == VIRTUAL_MANIFEST_PATH
            || norm == VIRTUAL_ROOT_PATH
            || self.manifest.entries.contains_key(&norm)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let norm = normalize_path(prefix);
        let mut out: Vec<String> = self
            .manifest
            .entries
            .keys()
            .filter(|k| path_matches_prefix(k, &norm))
            .cloned()
            .collect();

        if path_matches_prefix(VIRTUAL_MANIFEST_PATH, &norm) {
            out.push(VIRTUAL_MANIFEST_PATH.to_string());
        }
        if path_matches_prefix(VIRTUAL_ROOT_PATH, &norm) {
            out.push(VIRTUAL_ROOT_PATH.to_string());
        }
        out.sort();
        out
    }
}

impl BlobProvider for DriveMount {
    fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
        let chunk = self.store.get_chunk(digest, chunk_index).ok()?;
        Some((chunk.total_chunks, chunk.data))
    }
}

/// Attenuates `owner_cap` to `folder_prefix` with `rights` and `expires_at`, then
/// Ed25519-signs the resulting shareable [`CapToken`] using `signing_key`.
///
/// The owner capability must have [`Rights::DELEGATE`] and its `issuer` must match
/// `signing_key.verifying_key()`. The returned token can be shared as a `cap://` link
/// to grant strictly scoped access to a single folder or file.
pub fn mint_share_cap(
    owner_cap: &CapToken,
    signing_key: &SigningKey,
    folder_prefix: &str,
    rights: Rights,
    expires_at: u64,
) -> Result<CapToken, CapError> {
    let expected_issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
    if owner_cap.issuer != expected_issuer {
        return Err(CapError::InvalidSignature);
    }
    let mut share_cap = owner_cap.attenuate(NodeId::ANY, rights, expires_at, folder_prefix)?;
    share_cap.sign(signing_key);
    Ok(share_cap)
}

/// Formats a signed [`CapToken`] as a shareable `cap://<authority>/<hex-token>` URI.
pub fn format_cap_uri(authority: &str, cap: &CapToken) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let raw = cap.to_bytes();
    let mut out = String::with_capacity(6 + authority.len() + 1 + raw.len() * 2);
    out.push_str("cap://");
    out.push_str(authority);
    out.push('/');
    for &b in &raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, DriveError> {
    let slice = read_slice(bytes, cursor, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, DriveError> {
    let slice = read_slice(bytes, cursor, 8)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_slice<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], DriveError> {
    let end = cursor.checked_add(len).ok_or(DriveError::Truncated)?;
    if end > bytes.len() {
        return Err(DriveError::Truncated);
    }
    let slice = &bytes[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn normalize_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        let mut s = String::with_capacity(trimmed.len() + 1);
        s.push('/');
        s.push_str(trimmed);
        s
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn infer_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else {
        "application/octet-stream"
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_blob::parse_hash_uri;
    use sxp_cap::SxpUri;
    use sxp_ns::{BindMode, MountTable};

    #[test]
    fn drive_mount_read_write_dedup_and_virtual_files() {
        let mut drive = DriveMount::new();

        // Write two files with identical content (>64 KiB to exercise multi-chunking).
        let payload: Vec<u8> = (0..140_000).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
        let written_a = drive.write("/docs/spec.txt", &payload).unwrap();
        let written_b = drive.write("/backup/spec-copy.txt", &payload).unwrap();
        assert_eq!(written_a, payload.len());
        assert_eq!(written_b, payload.len());

        // Content-addressed deduplication: only 1 blob stored in MemBlobStore!
        assert_eq!(drive.store().list().len(), 1);
        let entry_a = drive.manifest().get("/docs/spec.txt").unwrap();
        let entry_b = drive.manifest().get("/backup/spec-copy.txt").unwrap();
        assert_eq!(entry_a.blob_hash, entry_b.blob_hash);
        assert_eq!(entry_a.mime, "text/plain");
        assert_eq!(entry_a.size, payload.len() as u64);

        // Transparent chunked reads via Namespace trait (including offset/slice reads).
        let full = drive.read("/docs/spec.txt", 0, payload.len()).unwrap();
        assert_eq!(full, payload);
        let slice = drive.read("/backup/spec-copy.txt", 1024, 512).unwrap();
        assert_eq!(slice, &payload[1024..1536]);

        // Virtual /_manifest and /_root files are readable and read-only.
        assert!(drive.exists(VIRTUAL_MANIFEST_PATH));
        assert!(drive.exists(VIRTUAL_ROOT_PATH));
        assert_eq!(drive.write(VIRTUAL_MANIFEST_PATH, b"nope"), Err(NsError::ReadOnly));
        assert_eq!(drive.write(VIRTUAL_ROOT_PATH, b"nope"), Err(NsError::ReadOnly));

        let manifest_bytes = drive.read(VIRTUAL_MANIFEST_PATH, 0, 65_536).unwrap();
        let decoded = DriveManifest::decode(&manifest_bytes).unwrap();
        assert_eq!(decoded, *drive.manifest());

        let root_bytes = drive.read(VIRTUAL_ROOT_PATH, 0, 256).unwrap();
        let root_str = std::str::from_utf8(&root_bytes).unwrap();
        assert!(root_str.starts_with("hash://blake3:"));
        assert_eq!(parse_hash_uri(root_str), Some(drive.root_hash()));

        // Mount under /drive in a Plan 9 MountTable and browse transparently.
        let mut mounts = MountTable::new();
        mounts.mount("/drive", BindMode::Replace, drive);
        assert!(mounts.exists("/drive/docs/spec.txt"));
        assert!(mounts.exists("/drive/_root"));
        let listed = mounts.list("/drive/docs");
        assert_eq!(listed, vec!["/drive/docs/spec.txt".to_string()]);
    }

    #[test]
    fn manifest_binary_roundtrip_and_delta_diff() {
        let mut base = DriveManifest::new();
        base.insert(DriveEntry {
            path: "/notes/todo.md".into(),
            blob_hash: *blake3::hash(b"v1").as_bytes(),
            size: 2,
            mime: "text/plain".into(),
            modified_at: 1_700_000_001,
        });
        base.insert(DriveEntry {
            path: "/photos/cat.png".into(),
            blob_hash: *blake3::hash(b"cat-png").as_bytes(),
            size: 7,
            mime: "image/png".into(),
            modified_at: 1_700_000_002,
        });
        base.insert(DriveEntry {
            path: "/old/draft.txt".into(),
            blob_hash: *blake3::hash(b"obsolete").as_bytes(),
            size: 8,
            mime: "text/plain".into(),
            modified_at: 1_700_000_003,
        });

        // Binary roundtrip ("SXDR") preserves exact contents and root hash.
        let encoded = base.encode();
        assert_eq!(&encoded[0..4], b"SXDR");
        let decoded = DriveManifest::decode(&encoded).unwrap();
        assert_eq!(decoded, base);
        assert_eq!(decoded.root_hash(), base.root_hash());

        // Reject invalid magic & truncated buffers.
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert_eq!(DriveManifest::decode(&bad_magic), Err(DriveError::InvalidMagic));
        assert_eq!(
            DriveManifest::decode(&encoded[..encoded.len() - 3]),
            Err(DriveError::Truncated)
        );

        // Build updated manifest: modify /notes/todo.md, remove /old/draft.txt, add /work/plan.json.
        let mut target = base.clone();
        let updated_todo = DriveEntry {
            path: "/notes/todo.md".into(),
            blob_hash: *blake3::hash(b"v2-updated").as_bytes(),
            size: 10,
            mime: "text/plain".into(),
            modified_at: 1_700_000_050,
        };
        let added_plan = DriveEntry {
            path: "/work/plan.json".into(),
            blob_hash: *blake3::hash(b"{}").as_bytes(),
            size: 2,
            mime: "application/json".into(),
            modified_at: 1_700_000_060,
        };
        target.insert(updated_todo.clone());
        target.remove("/old/draft.txt");
        target.insert(added_plan.clone());

        assert_ne!(base.root_hash(), target.root_hash());
        let diff = base.diff(&target);
        assert!(!diff.is_empty());
        assert_eq!(diff.added, vec![added_plan]);
        assert_eq!(diff.modified, vec![updated_todo]);
        assert_eq!(diff.removed, vec!["/old/draft.txt".to_string()]);
        assert!(target.diff(&target).is_empty());
    }

    #[test]
    fn mint_share_cap_restricts_access_to_shared_subfolder() {
        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());

        let owner_cap = CapToken::mint(
            issuer,
            issuer,
            Rights::ALL,
            0,
            2_000_000_000,
            "/drive",
        )
        .unwrap();

        // Mint a read-only shareable cap:// token restricted to /drive/shared/photos.
        let share_cap = mint_share_cap(
            &owner_cap,
            &signing_key,
            "/drive/shared/photos",
            Rights::READ,
            1_900_000_000,
        )
        .unwrap();

        // Ed25519 signature must verify cleanly.
        assert!(share_cap.verify_signature().is_ok());

        // Shareable cap:// URI parses cleanly with SxpUri.
        let uri = format_cap_uri("alice.lugosi", &share_cap);
        assert!(matches!(
            SxpUri::parse(&uri).unwrap(),
            SxpUri::Cap {
                authority: "alice.lugosi",
                ..
            }
        ));

        // Authorized for reading files inside /drive/shared/photos.
        assert!(share_cap
            .authorize("/drive/shared/photos/sunset.png", Rights::READ, 0, 1_800_000_000)
            .is_ok());

        // Denied for writing inside the shared folder.
        assert_eq!(
            share_cap.authorize("/drive/shared/photos/sunset.png", Rights::WRITE, 0, 1_800_000_000),
            Err(CapError::PermissionDenied)
        );

        // Denied for escaping to sibling or private folders.
        assert_eq!(
            share_cap.authorize("/drive/private/taxes.pdf", Rights::READ, 0, 1_800_000_000),
            Err(CapError::PathEscape)
        );
        assert_eq!(
            share_cap.authorize(
                "/drive/shared/photos/../private/taxes.pdf",
                Rights::READ,
                0,
                1_800_000_000
            ),
            Err(CapError::PathEscape)
        );

        // Denied after expiration.
        assert_eq!(
            share_cap.authorize("/drive/shared/photos/sunset.png", Rights::READ, 0, 1_900_000_001),
            Err(CapError::Expired)
        );

        // Reject minting with a wrong signing key.
        let wrong_key = SigningKey::from_bytes(&[0x99u8; 32]);
        assert_eq!(
            mint_share_cap(
                &owner_cap,
                &wrong_key,
                "/drive/shared/photos",
                Rights::READ,
                1_900_000_000
            ),
            Err(CapError::InvalidSignature)
        );
    }
}
