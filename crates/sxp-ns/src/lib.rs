#![no_std]

//! Plan 9–inspired per-process synthetic-file namespaces (`bind`, `mount`, `union`)
//! and a pipelined SXP compound frame dispatcher.
//!
//! Local SexOS PDX servers and remote mesh nodes implement the exact same
//! [`Namespace`] trait so applications cannot tell local from remote resources.

extern crate alloc;

mod mutate;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use sxp_cap::{Blake3Hash, CapError, CapToken, NodeId, Rights};
use sxp_wire::payload::{
    AttachReq, CapGrantReq, CondReadReq, HashChunkResp, HashFetchReq, HashPutReq, StreamSubReq,
};
use sxp_wire::{
    flags, node_mode, FrameView, FrameWriter, MimeType, NodeStat, Opcode, Status, WireError,
};

/// Plan 9 bind/mount union ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    Replace,
    Before,
    After,
}

/// Errors returned by synthetic filesystem operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsError {
    NotFound,
    PermissionDenied,
    Cap(CapError),
    InvalidFid,
    InvalidBody,
    ReadOnly,
    /// The name is already taken.
    Exists,
    /// The directory still holds entries.
    NotEmpty,
    /// This namespace does not offer the operation (e.g. a read-only export).
    Unsupported,
}

impl From<CapError> for NsError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

impl NsError {
    pub const fn to_wire_status(self) -> Status {
        match self {
            Self::NotFound => Status::NotFound,
            Self::PermissionDenied | Self::ReadOnly => Status::PermissionDenied,
            Self::Cap(CapError::Expired) => Status::CapExpired,
            Self::Cap(CapError::PkuMismatch) => Status::PkuViolation,
            Self::Cap(_) => Status::PermissionDenied,
            Self::InvalidFid => Status::InvalidFid,
            Self::InvalidBody => Status::InvalidFrame,
            Self::Exists => Status::Exists,
            Self::NotEmpty => Status::NotEmpty,
            Self::Unsupported => Status::Unsupported,
        }
    }
}

/// Core synthetic-file namespace trait shared by SexOS PDX servers and remote mounts.
pub trait Namespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError>;
    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError>;
    fn exists(&self, path: &str) -> bool;
    fn list(&self, prefix: &str) -> Vec<String>;

    /// Return 64-byte synthetic node metadata (size, mtime, BLAKE3 ETag, MIME, mode).
    fn stat(&self, path: &str) -> Result<NodeStat, NsError> {
        const STAT_READ_LIMIT: usize = 4 * 1024 * 1024;
        let data = self.read(path, 0, STAT_READ_LIMIT)?;
        let etag = Blake3Hash::hash_bytes(&data).0;
        let mime = infer_mime(&data);
        Ok(NodeStat {
            size: data.len() as u64,
            mtime: 0,
            etag,
            mime: mime as u16,
            mode: node_mode::READABLE | node_mode::WRITABLE,
            reserved: [0u8; 12],
        })
    }

    // ---- Writable shares (all optional: the defaults refuse) ----

    /// Make an empty file (`dir == false`) or a directory at `path`. `Exists` if taken.
    fn create(&mut self, _path: &str, _dir: bool) -> Result<(), NsError> {
        Err(NsError::Unsupported)
    }
    /// Remove a file or an empty directory (`NotEmpty` otherwise).
    fn unlink(&mut self, _path: &str) -> Result<(), NsError> {
        Err(NsError::Unsupported)
    }
    /// Move `from` to `to` in one atomic step; `Exists` if `to` is taken and not `replace`.
    fn rename(&mut self, _from: &str, _to: &str, _replace: bool) -> Result<(), NsError> {
        Err(NsError::Unsupported)
    }
    /// The direct children of directory `path`. The default derives them from
    /// [`Namespace::list`] (directories show up as soon as they hold a file).
    fn list_dir(&self, path: &str) -> Result<Vec<DirListing>, NsError> {
        let dir = normalize_path(path);
        let mut out: BTreeMap<String, DirListing> = BTreeMap::new();
        for full in self.list(&dir) {
            let rest = if dir == "/" {
                full.trim_start_matches('/')
            } else {
                match full.strip_prefix(dir.as_str()) {
                    Some(r) => r.trim_start_matches('/'),
                    None => continue,
                }
            };
            if rest.is_empty() {
                continue;
            }
            match rest.split_once('/') {
                Some((child, _)) => {
                    out.entry(child.to_string()).or_insert(DirListing {
                        name: child.to_string(),
                        kind: sxp_wire::payload::node_kind::DIR,
                        size: 0,
                        mtime: 0,
                    });
                }
                None => {
                    let st = self.stat(&full).ok();
                    out.insert(
                        rest.to_string(),
                        DirListing {
                            name: rest.to_string(),
                            kind: sxp_wire::payload::node_kind::FILE,
                            size: st.map_or(0, |s| s.size),
                            mtime: st.map_or(0, |s| s.mtime),
                        },
                    );
                }
            }
        }
        if out.is_empty() && !self.exists(&dir) && dir != "/" {
            return Err(NsError::NotFound);
        }
        Ok(out.into_values().collect())
    }
    /// Bytes already held for staged upload `key` (0 if none).
    fn stage_len(&self, _key: &str) -> Result<u64, NsError> {
        Err(NsError::Unsupported)
    }
    /// Append to staged upload `key`; returns the new length. Staged data must survive
    /// a crash so uploads resume (a hidden `.x9-stage-*` file beside the target, say).
    fn stage_append(&mut self, _key: &str, _data: &[u8]) -> Result<u64, NsError> {
        Err(NsError::Unsupported)
    }
    /// Read back staged bytes (to re-hash when an upload resumes).
    fn stage_read(&self, _key: &str, _offset: u64, _max_len: usize) -> Result<Vec<u8>, NsError> {
        Err(NsError::Unsupported)
    }
    /// Atomically link staged `key` at `path` (replacing only if `replace`).
    fn stage_commit(&mut self, _key: &str, _path: &str, _replace: bool) -> Result<(), NsError> {
        Err(NsError::Unsupported)
    }
    /// Throw a staged upload away.
    fn stage_abort(&mut self, _key: &str) -> Result<(), NsError> {
        Err(NsError::Unsupported)
    }
}

/// One entry of [`Namespace::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    pub name: String,
    pub kind: u8,
    pub size: u64,
    pub mtime: u64,
}

/// Infer a canonical [`MimeType`] from magic bytes or UTF-8 validity.
fn infer_mime(data: &[u8]) -> MimeType {
    if data.starts_with(b"SXUI") {
        MimeType::Sxui
    } else if data.starts_with(b"\0asm") {
        MimeType::Wasm
    } else if data.starts_with(b"\x89PNG") {
        MimeType::Png
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        MimeType::Webp
    } else if core::str::from_utf8(data).is_ok() {
        MimeType::Utf8
    } else {
        MimeType::OctetStream
    }
}

/// Provider for content-addressed BLAKE3 chunks served via [`Opcode::HashFetch`].
pub trait BlobProvider {
    /// Fetch chunk `chunk_index` for `digest`.
    /// Returns `Some((total_chunks, chunk_bytes))` if found.
    fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)>;
}

/// Receiver for content-addressed BLAKE3 chunks uploaded via [`Opcode::HashPut`].
pub trait BlobWriter: Send + Sync {
    /// Store chunk `chunk_index` of `total_chunks` for `digest`.
    /// Returns `Ok(true)` when the final chunk completes and verifies the blob.
    fn put_chunk(
        &self,
        digest: &[u8; 32],
        chunk_index: u32,
        total_chunks: u32,
        data: &[u8],
    ) -> Result<bool, NsError>;
}

/// Optional shared revocation checker consulted on every capability-checked operation.
pub trait RevocationChecker: Send + Sync {
    fn is_revoked(&self, token: &CapToken) -> bool;
}

/// Optional signer for attenuated capability tokens minted via [`Opcode::CapGrant`].
pub trait CapSigner {
    /// Sign `token` in-place (e.g. using an Ed25519 signing key).
    fn sign(&self, token: &mut CapToken);
}

/// Active `live://` push subscription tracked by a [`Session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSubscription {
    pub fid: u32,
    pub path: String,
    pub interval_ms: u32,
    pub flags: u32,
}

/// In-memory synthetic-file tree (ideal for exporting `/ui/index`, `/telemetry/*`,
/// `/gpu0/*`, and `/actions/*` from a SexOS service or Lugosi node).
#[derive(Default)]
pub struct MemNamespace {
    files: BTreeMap<String, Vec<u8>>,
    /// Directories made with `create` (others exist implicitly while they hold files).
    dirs: BTreeSet<String>,
    stages: BTreeMap<String, Vec<u8>>,
}

impl MemNamespace {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: &str, data: impl Into<Vec<u8>>) {
        self.files.insert(normalize_path(path), data.into());
    }
}

impl Namespace for MemNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let key = normalize_path(path);
        let bytes = self.files.get(&key).ok_or(NsError::NotFound)?;
        if offset >= bytes.len() {
            return Ok(Vec::new());
        }
        let end = (offset + max_len).min(bytes.len());
        Ok(bytes[offset..end].to_vec())
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let key = normalize_path(path);
        self.files.insert(key, data.to_vec());
        Ok(data.len())
    }

    fn exists(&self, path: &str) -> bool {
        let key = normalize_path(path);
        self.files.contains_key(&key) || self.dirs.contains(&key)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let norm = normalize_path(prefix);
        self.files
            .keys()
            .filter(|k| path_matches_prefix(k, &norm))
            .cloned()
            .collect()
    }

    fn create(&mut self, path: &str, dir: bool) -> Result<(), NsError> {
        let key = normalize_path(path);
        if self.files.contains_key(&key) || self.is_dir(&key) {
            return Err(NsError::Exists);
        }
        if dir {
            self.dirs.insert(key);
        } else {
            self.files.insert(key, Vec::new());
        }
        Ok(())
    }

    fn unlink(&mut self, path: &str) -> Result<(), NsError> {
        let key = normalize_path(path);
        if self.files.remove(&key).is_some() {
            return Ok(());
        }
        if !self.is_dir(&key) {
            return Err(NsError::NotFound);
        }
        let inside = |k: &String| k != &key && path_matches_prefix(k, &key);
        if self.files.keys().any(inside) || self.dirs.iter().any(inside) {
            return Err(NsError::NotEmpty);
        }
        self.dirs.remove(&key);
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), NsError> {
        let (from, to) = (normalize_path(from), normalize_path(to));
        if from == to {
            return Ok(());
        }
        if let Some(data) = self.files.get(&from).cloned() {
            if self.is_dir(&to) || (!replace && self.files.contains_key(&to)) {
                return Err(NsError::Exists);
            }
            self.files.remove(&from);
            self.files.insert(to, data);
            return Ok(());
        }
        if !self.is_dir(&from) {
            return Err(NsError::NotFound);
        }
        if self.files.contains_key(&to) || self.is_dir(&to) || path_matches_prefix(&to, &from) {
            return Err(NsError::Exists);
        }
        let moved = |k: &str| alloc::format!("{}{}", to, &k[from.len()..]);
        let files: Vec<String> = self
            .files
            .keys()
            .filter(|k| path_matches_prefix(k, &from))
            .cloned()
            .collect();
        for k in files {
            let v = self.files.remove(&k).unwrap();
            self.files.insert(moved(&k), v);
        }
        let dirs: Vec<String> = self
            .dirs
            .iter()
            .filter(|k| path_matches_prefix(k, &from))
            .cloned()
            .collect();
        for k in dirs {
            self.dirs.remove(&k);
            self.dirs.insert(moved(&k));
        }
        Ok(())
    }

    fn list_dir(&self, path: &str) -> Result<Vec<DirListing>, NsError> {
        let dir = normalize_path(path);
        if dir != "/" && !self.is_dir(&dir) {
            return Err(if self.files.contains_key(&dir) {
                NsError::InvalidFid
            } else {
                NsError::NotFound
            });
        }
        let mut out: BTreeMap<String, DirListing> = BTreeMap::new();
        let child = |k: &str| -> Option<(String, bool)> {
            let rest = if dir == "/" {
                k.strip_prefix('/')?
            } else {
                k.strip_prefix(dir.as_str())?.strip_prefix('/')?
            };
            match rest.split_once('/') {
                Some((c, _)) => Some((c.into(), true)),
                None if !rest.is_empty() => Some((rest.into(), false)),
                None => None,
            }
        };
        for (k, v) in &self.files {
            if let Some((name, is_dir)) = child(k) {
                let kind = if is_dir {
                    sxp_wire::payload::node_kind::DIR
                } else {
                    sxp_wire::payload::node_kind::FILE
                };
                out.entry(name.clone()).or_insert(DirListing {
                    name,
                    kind,
                    size: if is_dir { 0 } else { v.len() as u64 },
                    mtime: 0,
                });
            }
        }
        for k in &self.dirs {
            if let Some((name, _)) = child(k) {
                out.entry(name.clone()).or_insert(DirListing {
                    name,
                    kind: sxp_wire::payload::node_kind::DIR,
                    size: 0,
                    mtime: 0,
                });
            }
        }
        Ok(out.into_values().collect())
    }

    fn stage_len(&self, key: &str) -> Result<u64, NsError> {
        Ok(self.stages.get(key).map_or(0, |v| v.len() as u64))
    }
    fn stage_append(&mut self, key: &str, data: &[u8]) -> Result<u64, NsError> {
        let v = self.stages.entry(key.into()).or_default();
        v.extend_from_slice(data);
        Ok(v.len() as u64)
    }
    fn stage_read(&self, key: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, NsError> {
        let v = self.stages.get(key).ok_or(NsError::NotFound)?;
        let start = (offset as usize).min(v.len());
        Ok(v[start..(start + max_len).min(v.len())].to_vec())
    }
    fn stage_commit(&mut self, key: &str, path: &str, replace: bool) -> Result<(), NsError> {
        let target = normalize_path(path);
        if self.is_dir(&target) || (!replace && self.files.contains_key(&target)) {
            return Err(NsError::Exists);
        }
        let data = self.stages.remove(key).ok_or(NsError::NotFound)?;
        self.files.insert(target, data);
        Ok(())
    }
    fn stage_abort(&mut self, key: &str) -> Result<(), NsError> {
        self.stages.remove(key);
        Ok(())
    }
}

impl MemNamespace {
    /// Made with `create`, or holding at least one file.
    fn is_dir(&self, key: &str) -> bool {
        key == "/"
            || self.dirs.contains(key)
            || self
                .files
                .keys()
                .any(|k| k != key && path_matches_prefix(k, key))
    }
}

/// Per-process Plan 9 mount entry mapping a mount point prefix to a backend namespace.
struct MountEntry<N> {
    mount_point: String,
    target: N,
}

/// Per-process private namespace table supporting Plan 9 `Replace`, `Before`, and `After` mounts.
pub struct MountTable<N: Namespace> {
    mounts: Vec<MountEntry<N>>,
}

impl<N: Namespace> MountTable<N> {
    pub fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    pub fn mount(&mut self, mount_point: &str, mode: BindMode, target: N) {
        let mp = normalize_path(mount_point);
        match mode {
            BindMode::Replace => {
                self.mounts.retain(|m| m.mount_point != mp);
                self.mounts.push(MountEntry {
                    mount_point: mp,
                    target,
                });
            }
            BindMode::Before => {
                self.mounts.insert(
                    0,
                    MountEntry {
                        mount_point: mp,
                        target,
                    },
                );
            }
            BindMode::After => {
                self.mounts.push(MountEntry {
                    mount_point: mp,
                    target,
                });
            }
        }
    }

    fn resolve<'a>(&'a self, full_path: &str) -> Option<(&'a N, String)> {
        let norm = normalize_path(full_path);
        for entry in &self.mounts {
            if let Some(rel) = strip_mount_prefix(&norm, &entry.mount_point) {
                if entry.target.exists(&rel) {
                    return Some((&entry.target, rel));
                }
            }
        }
        None
    }

    fn resolve_mut<'a>(&'a mut self, full_path: &str) -> Option<(&'a mut N, String)> {
        let norm = normalize_path(full_path);
        for entry in &mut self.mounts {
            if let Some(rel) = strip_mount_prefix(&norm, &entry.mount_point) {
                return Some((&mut entry.target, rel));
            }
        }
        None
    }
}

impl<N: Namespace> Default for MountTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<N: Namespace> Namespace for MountTable<N> {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let (ns, rel) = self.resolve(path).ok_or(NsError::NotFound)?;
        ns.read(&rel, offset, max_len)
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let (ns, rel) = self.resolve_mut(path).ok_or(NsError::NotFound)?;
        ns.write(&rel, data)
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve(path).is_some()
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let norm = normalize_path(prefix);
        let mut results = BTreeSet::new();
        for entry in &self.mounts {
            if let Some(rel) = strip_mount_prefix(&norm, &entry.mount_point) {
                for item in entry.target.list(&rel) {
                    results.insert(join_mount_path(&entry.mount_point, &item));
                }
            } else if path_matches_prefix(&entry.mount_point, &norm) {
                for item in entry.target.list("/") {
                    results.insert(join_mount_path(&entry.mount_point, &item));
                }
            }
        }
        results.into_iter().collect()
    }

    fn stat(&self, path: &str) -> Result<NodeStat, NsError> {
        let (ns, rel) = self.resolve(path).ok_or(NsError::NotFound)?;
        ns.stat(&rel)
    }
}

/// Cumulative telemetry counters tracked automatically by [`Session::dispatch`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub frames_in: u64,
    pub ops_ok: u64,
    pub ops_err: u64,
    pub cache_hits: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub revocations_blocked: u64,
}

#[inline]
fn push_op_counted(
    writer: &mut FrameWriter<'_>,
    stats: &mut SessionStats,
    opcode: Opcode,
    fid: u32,
    status: Status,
    body: &[u8],
) -> Result<(), WireError> {
    writer.push_op(opcode, fid, status, body)?;
    match status {
        Status::Ok => stats.ops_ok += 1,
        Status::NotModified => {
            stats.ops_ok += 1;
            stats.cache_hits += 1;
        }
        Status::Revoked => {
            stats.ops_err += 1;
            stats.revocations_blocked += 1;
        }
        _ => stats.ops_err += 1,
    }
    Ok(())
}

/// Pipelined SXP session enforcing a [`CapToken`] over a [`Namespace`].
pub struct Session<N: Namespace> {
    pub cap: CapToken,
    pub namespace: N,
    fids: BTreeMap<u32, String>,
    subscriptions: BTreeMap<u32, StreamSubscription>,
    blob_provider: Option<Box<dyn BlobProvider + Send + Sync>>,
    blob_writer: Option<Box<dyn BlobWriter>>,
    cap_signer: Option<Box<dyn CapSigner + Send + Sync>>,
    revocation_checker: Option<Box<dyn RevocationChecker>>,
    revoked_signatures: BTreeSet<[u8; 64]>,
    stats: SessionStats,
    stages: BTreeMap<u32, mutate::Stage>,
    next_stage: u32,
}

impl<N: Namespace> Session<N> {
    pub fn new(cap: CapToken, namespace: N) -> Self {
        let mut fids = BTreeMap::new();
        fids.insert(0, "/".to_string());
        Self {
            cap,
            namespace,
            fids,
            subscriptions: BTreeMap::new(),
            blob_provider: None,
            blob_writer: None,
            cap_signer: None,
            revocation_checker: None,
            revoked_signatures: BTreeSet::new(),
            stats: SessionStats::default(),
            stages: BTreeMap::new(),
            next_stage: 1,
        }
    }

    /// Return a snapshot of cumulative dispatch statistics for this session.
    pub fn stats(&self) -> SessionStats {
        self.stats
    }

    /// Attach a [`BlobProvider`] so this session can serve [`Opcode::HashFetch`] requests.
    pub fn with_blob_provider(mut self, provider: Box<dyn BlobProvider + Send + Sync>) -> Self {
        self.blob_provider = Some(provider);
        self
    }

    /// Replace or attach a [`BlobProvider`] on an existing session.
    pub fn set_blob_provider(&mut self, provider: Box<dyn BlobProvider + Send + Sync>) {
        self.blob_provider = Some(provider);
    }

    /// Attach a [`BlobWriter`] so this session can accept [`Opcode::HashPut`] uploads.
    pub fn with_blob_writer(mut self, writer: Box<dyn BlobWriter>) -> Self {
        self.blob_writer = Some(writer);
        self
    }

    /// Replace or attach a [`BlobWriter`] on an existing session.
    pub fn set_blob_writer(&mut self, writer: Box<dyn BlobWriter>) {
        self.blob_writer = Some(writer);
    }

    /// Attach a [`CapSigner`] so [`Opcode::CapGrant`] signs minted child tokens.
    pub fn with_cap_signer(mut self, signer: Box<dyn CapSigner + Send + Sync>) -> Self {
        self.cap_signer = Some(signer);
        self
    }

    /// Replace or attach a [`CapSigner`] on an existing session.
    pub fn set_cap_signer(&mut self, signer: Box<dyn CapSigner + Send + Sync>) {
        self.cap_signer = Some(signer);
    }

    /// Attach a shared [`RevocationChecker`] consulted on capability-checked operations.
    pub fn with_revocation_checker(mut self, checker: Box<dyn RevocationChecker>) -> Self {
        self.revocation_checker = Some(checker);
        self
    }

    /// Replace or attach a shared [`RevocationChecker`] on an existing session.
    pub fn set_revocation_checker(&mut self, checker: Box<dyn RevocationChecker>) {
        self.revocation_checker = Some(checker);
    }

    /// Revoke a capability token by its 64-byte Ed25519 signature in this session.
    pub fn revoke_signature(&mut self, sig: [u8; 64]) {
        self.revoked_signatures.insert(sig);
    }

    fn is_token_revoked(&self, token: &CapToken) -> bool {
        if self.revoked_signatures.contains(&token.signature) {
            return true;
        }
        if let Some(ref checker) = self.revocation_checker {
            if checker.is_revoked(token) {
                return true;
            }
        }
        false
    }

    /// Return all currently active [`Opcode::StreamSub`] subscriptions keyed by `fid`.
    pub fn subscriptions(&self) -> &BTreeMap<u32, StreamSubscription> {
        &self.subscriptions
    }

    /// Execute an entire pipelined compound SXP request frame in one pass and write
    /// the compound response into `resp_buf`.
    pub fn dispatch(
        &mut self,
        req_buf: &[u8],
        resp_buf: &mut [u8],
        now_secs: u64,
    ) -> Result<usize, WireError> {
        let view = FrameView::parse_and_validate(req_buf)?;
        self.stats.frames_in += 1;
        let mut writer = FrameWriter::new(
            resp_buf,
            view.header.session_id,
            view.header.seq,
            view.header.pku_domain,
            flags::RESPONSE,
        )?;

        for op in view.ops() {
            let opcode = op.header.opcode_enum()?;
            let fid = op.header.fid;
            match opcode {
                Opcode::Attach => {
                    let req = match AttachReq::decode(op.body) {
                        Ok(r) => r,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Attach,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    let token = match CapToken::from_bytes(req.token_bytes) {
                        Ok(t) => t,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Attach,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if token.verify_signature().is_err() {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Attach,
                            fid,
                            Status::PermissionDenied,
                            &[],
                        )?;
                        continue;
                    }
                    if self.is_token_revoked(&token) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Attach,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if token.expires_at != 0 && now_secs > token.expires_at {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Attach,
                            fid,
                            Status::CapExpired,
                            &[],
                        )?;
                        continue;
                    }
                    self.cap = token;
                    self.fids.clear();
                    self.fids.insert(0, "/".to_string());
                    self.subscriptions.clear();
                    let pku_bytes = self.cap.pku_domain.to_le_bytes();
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        Opcode::Attach,
                        fid,
                        Status::Ok,
                        &pku_bytes,
                    )?;
                }
                Opcode::Walk => {
                    // Body format: [new_fid: u32 LE][utf8 path...]
                    if op.body.len() < 4 {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Walk,
                            fid,
                            Status::InvalidFrame,
                            &[],
                        )?;
                        continue;
                    }
                    let new_fid =
                        u32::from_le_bytes([op.body[0], op.body[1], op.body[2], op.body[3]]);
                    let rel = match core::str::from_utf8(&op.body[4..]) {
                        Ok(s) => s,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Walk,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    let base = match self.fids.get(&fid) {
                        Some(p) => p.as_str(),
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Walk,
                                fid,
                                Status::InvalidFid,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Walk,
                            new_fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    let target = join_path(base, rel);
                    if let Err(e) =
                        self.cap
                            .authorize(&target, Rights::READ, view.header.pku_domain, now_secs)
                    {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Walk,
                            new_fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    if !self.namespace.exists(&target) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Walk,
                            new_fid,
                            Status::NotFound,
                            &[],
                        )?;
                        continue;
                    }
                    self.fids.insert(new_fid, target);
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        Opcode::Walk,
                        new_fid,
                        Status::Ok,
                        &[],
                    )?;
                }
                Opcode::Read => {
                    // Body format:
                    // - 8 bytes:  ReadReq { offset: u32 LE, max_len: u32 LE }
                    // - 40 bytes: CondReadReq { offset: u32 LE, max_len: u32 LE, if_none_match: [u8; 32] }
                    let (offset, max_len, if_none_match) = if op.body.len()
                        == CondReadReq::ENCODED_LEN
                    {
                        match CondReadReq::decode(op.body) {
                            Ok(r) => (r.offset as usize, r.max_len as usize, Some(r.if_none_match)),
                            Err(_) => {
                                push_op_counted(
                                    &mut writer,
                                    &mut self.stats,
                                    Opcode::Read,
                                    fid,
                                    Status::InvalidFrame,
                                    &[],
                                )?;
                                continue;
                            }
                        }
                    } else if op.body.len() >= 8 {
                        let offset =
                            u32::from_le_bytes([op.body[0], op.body[1], op.body[2], op.body[3]])
                                as usize;
                        let max_len =
                            u32::from_le_bytes([op.body[4], op.body[5], op.body[6], op.body[7]])
                                as usize;
                        (offset, max_len, None)
                    } else {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Read,
                            fid,
                            Status::InvalidFrame,
                            &[],
                        )?;
                        continue;
                    };
                    let path = match self.fids.get(&fid) {
                        Some(p) => p.clone(),
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Read,
                                fid,
                                Status::InvalidFid,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Read,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if let Err(e) =
                        self.cap
                            .authorize(&path, Rights::READ, view.header.pku_domain, now_secs)
                    {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Read,
                            fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    if let Some(expected_etag) = if_none_match {
                        match self.namespace.stat(&path) {
                            Ok(st) if st.etag == expected_etag => {
                                push_op_counted(
                                    &mut writer,
                                    &mut self.stats,
                                    Opcode::Read,
                                    fid,
                                    Status::NotModified,
                                    &[],
                                )?;
                                continue;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                push_op_counted(
                                    &mut writer,
                                    &mut self.stats,
                                    Opcode::Read,
                                    fid,
                                    e.to_wire_status(),
                                    &[],
                                )?;
                                continue;
                            }
                        }
                    }
                    match self.namespace.read(&path, offset, max_len) {
                        Ok(data) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Read,
                                fid,
                                Status::Ok,
                                &data,
                            )?;
                            self.stats.bytes_read += data.len() as u64;
                        }
                        Err(e) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Read,
                                fid,
                                e.to_wire_status(),
                                &[],
                            )?;
                        }
                    }
                }
                Opcode::Write => {
                    let path = match self.fids.get(&fid) {
                        Some(p) => p.clone(),
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Write,
                                fid,
                                Status::InvalidFid,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Write,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if let Err(e) =
                        self.cap
                            .authorize(&path, Rights::WRITE, view.header.pku_domain, now_secs)
                    {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Write,
                            fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    match self.namespace.write(&path, op.body) {
                        Ok(n) => {
                            let written = (n as u32).to_le_bytes();
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Write,
                                fid,
                                Status::Ok,
                                &written,
                            )?;
                            self.stats.bytes_written += n as u64;
                        }
                        Err(e) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Write,
                                fid,
                                e.to_wire_status(),
                                &[],
                            )?;
                        }
                    }
                }
                Opcode::Stat => {
                    let path = match self.fids.get(&fid) {
                        Some(p) => p.clone(),
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Stat,
                                fid,
                                Status::InvalidFid,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Stat,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if let Err(e) =
                        self.cap
                            .authorize(&path, Rights::READ, view.header.pku_domain, now_secs)
                    {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::Stat,
                            fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    match self.namespace.stat(&path) {
                        Ok(st) => {
                            let mut encoded = [0u8; NodeStat::ENCODED_LEN];
                            st.encode(&mut encoded)?;
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Stat,
                                fid,
                                Status::Ok,
                                &encoded,
                            )?;
                        }
                        Err(e) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::Stat,
                                fid,
                                e.to_wire_status(),
                                &[],
                            )?;
                        }
                    }
                }
                Opcode::StreamSub => {
                    let (interval_ms, sub_flags) = if op.body.is_empty() {
                        (1000, 0)
                    } else {
                        match StreamSubReq::decode(op.body) {
                            Ok(req) => (req.interval_ms, req.flags),
                            Err(_) => {
                                push_op_counted(
                                    &mut writer,
                                    &mut self.stats,
                                    Opcode::StreamSub,
                                    fid,
                                    Status::InvalidFrame,
                                    &[],
                                )?;
                                continue;
                            }
                        }
                    };
                    let path = match self.fids.get(&fid) {
                        Some(p) => p.clone(),
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::StreamSub,
                                fid,
                                Status::InvalidFid,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::StreamSub,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if let Err(e) =
                        self.cap
                            .authorize(&path, Rights::STREAM, view.header.pku_domain, now_secs)
                    {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::StreamSub,
                            fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    self.subscriptions.insert(
                        fid,
                        StreamSubscription {
                            fid,
                            path: path.clone(),
                            interval_ms,
                            flags: sub_flags,
                        },
                    );
                    let initial = self.namespace.read(&path, 0, 4096).unwrap_or_default();
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        Opcode::StreamSub,
                        fid,
                        Status::Ok,
                        &initial,
                    )?;
                    self.stats.bytes_read += initial.len() as u64;
                }
                Opcode::CapGrant => {
                    let req = match CapGrantReq::decode(op.body) {
                        Ok(r) => r,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::CapGrant,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::CapGrant,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if self.cap.expires_at != 0 && now_secs > self.cap.expires_at {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::CapGrant,
                            fid,
                            Status::CapExpired,
                            &[],
                        )?;
                        continue;
                    }
                    if self.cap.pku_domain != 0 && self.cap.pku_domain != view.header.pku_domain {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::CapGrant,
                            fid,
                            Status::PkuViolation,
                            &[],
                        )?;
                        continue;
                    }
                    let mut child = match self.cap.attenuate(
                        NodeId(req.subject),
                        Rights(req.rights),
                        req.expires_at,
                        req.prefix,
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::CapGrant,
                                fid,
                                NsError::Cap(e).to_wire_status(),
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if let Some(ref signer) = self.cap_signer {
                        signer.sign(&mut child);
                    }
                    let token_bytes = child.to_bytes();
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        Opcode::CapGrant,
                        fid,
                        Status::Ok,
                        &token_bytes,
                    )?;
                }
                Opcode::HashFetch => {
                    let req = match HashFetchReq::decode(op.body) {
                        Ok(r) => r,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashChunk,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashChunk,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if self.cap.expires_at != 0 && now_secs > self.cap.expires_at {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashChunk,
                            fid,
                            Status::CapExpired,
                            &[],
                        )?;
                        continue;
                    }
                    if self.cap.pku_domain != 0 && self.cap.pku_domain != view.header.pku_domain {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashChunk,
                            fid,
                            Status::PkuViolation,
                            &[],
                        )?;
                        continue;
                    }
                    if !self.cap.rights.contains(Rights::READ) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashChunk,
                            fid,
                            Status::PermissionDenied,
                            &[],
                        )?;
                        continue;
                    }
                    let Some(ref provider) = self.blob_provider else {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashChunk,
                            fid,
                            Status::Unsupported,
                            &[],
                        )?;
                        continue;
                    };
                    match provider.get_chunk(&req.digest, req.chunk_index) {
                        Some((total_chunks, data)) => {
                            let resp = HashChunkResp {
                                digest: req.digest,
                                chunk_index: req.chunk_index,
                                total_chunks,
                                data: &data,
                            };
                            let mut encoded = vec![0u8; resp.encoded_len()];
                            resp.encode(&mut encoded)?;
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashChunk,
                                fid,
                                Status::Ok,
                                &encoded,
                            )?;
                            self.stats.bytes_read += data.len() as u64;
                        }
                        None => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashChunk,
                                fid,
                                Status::NotFound,
                                &[],
                            )?;
                        }
                    }
                }
                Opcode::HashPut => {
                    let req = match HashPutReq::decode(op.body) {
                        Ok(r) => r,
                        Err(_) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashPut,
                                fid,
                                Status::InvalidFrame,
                                &[],
                            )?;
                            continue;
                        }
                    };
                    if self.is_token_revoked(&self.cap) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashPut,
                            fid,
                            Status::Revoked,
                            &[],
                        )?;
                        continue;
                    }
                    if let Err(e) = self.cap.authorize(
                        "/blobs",
                        Rights::WRITE,
                        view.header.pku_domain,
                        now_secs,
                    ) {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashPut,
                            fid,
                            NsError::Cap(e).to_wire_status(),
                            &[],
                        )?;
                        continue;
                    }
                    let Some(ref blob_writer) = self.blob_writer else {
                        push_op_counted(
                            &mut writer,
                            &mut self.stats,
                            Opcode::HashPut,
                            fid,
                            Status::Unsupported,
                            &[],
                        )?;
                        continue;
                    };
                    match blob_writer.put_chunk(
                        &req.digest,
                        req.chunk_index,
                        req.total_chunks,
                        req.data,
                    ) {
                        Ok(completed) => {
                            let flag = [u8::from(completed)];
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashPut,
                                fid,
                                Status::Ok,
                                &flag,
                            )?;
                            self.stats.bytes_written += req.data.len() as u64;
                        }
                        Err(e) => {
                            push_op_counted(
                                &mut writer,
                                &mut self.stats,
                                Opcode::HashPut,
                                fid,
                                e.to_wire_status(),
                                &[],
                            )?;
                        }
                    }
                }
                Opcode::Clunk => {
                    self.fids.remove(&fid);
                    self.subscriptions.remove(&fid);
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        Opcode::Clunk,
                        fid,
                        Status::Ok,
                        &[],
                    )?;
                }
                Opcode::Create
                | Opcode::Unlink
                | Opcode::Rename
                | Opcode::List
                | Opcode::StageOpen
                | Opcode::StageChunk
                | Opcode::CommitPath => {
                    let (status, body) =
                        self.mutate(opcode, fid, op.body, view.header.pku_domain, now_secs);
                    push_op_counted(&mut writer, &mut self.stats, opcode, fid, status, &body)?;
                }
                _ => {
                    push_op_counted(
                        &mut writer,
                        &mut self.stats,
                        opcode,
                        fid,
                        Status::Unsupported,
                        &[],
                    )?;
                }
            }
        }

        writer.finish()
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

fn join_mount_path(mount_point: &str, item: &str) -> String {
    let clean_item = item.trim_start_matches('/');
    if mount_point == "/" {
        normalize_path(clean_item)
    } else if clean_item.is_empty() {
        normalize_path(mount_point)
    } else {
        let clean_mp = mount_point.trim_end_matches('/');
        let mut s = String::with_capacity(clean_mp.len() + 1 + clean_item.len());
        s.push_str(clean_mp);
        s.push('/');
        s.push_str(clean_item);
        normalize_path(&s)
    }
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

fn join_path(base: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        return normalize_path(rel);
    }
    let clean_base = base.trim_end_matches('/');
    let clean_rel = rel.trim_start_matches('/');
    if clean_base.is_empty() {
        normalize_path(clean_rel)
    } else {
        let mut s = String::with_capacity(clean_base.len() + 1 + clean_rel.len());
        s.push_str(clean_base);
        s.push('/');
        s.push_str(clean_rel);
        normalize_path(&s)
    }
}

fn strip_mount_prefix(path: &str, mount_point: &str) -> Option<String> {
    if mount_point == "/" {
        return Some(path.to_string());
    }
    if path == mount_point {
        return Some("/".to_string());
    }
    if path.starts_with(mount_point) && path.as_bytes().get(mount_point.len()) == Some(&b'/') {
        return Some(path[mount_point.len()..].to_string());
    }
    None
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sxp_ui::{style, UiBuilder, UiKind, UiTreeView, NO_NODE};

    #[test]
    fn pipelined_walk_read_clunk_serves_binary_ui_and_enforces_pku() {
        // 1. Build a synthetic namespace for Beau-5090 exporting /ui/index and /gpu0/temp
        let mut ui = UiBuilder::new();
        let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Beau-5090", "", 0);
        ui.add(
            root,
            UiKind::Metric,
            style::MONO,
            "RTX 5090 Temp",
            "live://beau-5090/gpu0/temp",
            0,
        );
        let ui_bytes = ui.encode();

        let mut beau = MemNamespace::new();
        beau.insert("/ui/index", ui_bytes);
        beau.insert("/gpu0/temp", b"64C".to_vec());
        beau.insert("/wallet/keys", b"TOP_SECRET".to_vec());

        let mut mounts = MountTable::new();
        mounts.mount("/net/beau-5090", BindMode::Replace, beau);

        // 2. Mint a capability restricted to /net/beau-5090/ui in PKU domain 7
        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId([2u8; 32]),
            Rights::READ,
            7,
            2_000,
            "/net/beau-5090/ui",
        )
        .unwrap();
        let mut session = Session::new(cap, mounts);

        // 3. Send a single pipelined compound frame: Walk -> Read -> Clunk + attempted escape to /wallet/keys
        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 99, 1, 7, flags::PKU_HANDOFF).unwrap();

        let mut walk_ui = Vec::new();
        walk_ui.extend_from_slice(&10u32.to_le_bytes());
        walk_ui.extend_from_slice(b"net/beau-5090/ui/index");

        let mut read_ui = [0u8; 8];
        read_ui[0..4].copy_from_slice(&0u32.to_le_bytes());
        read_ui[4..8].copy_from_slice(&256u32.to_le_bytes());

        let mut walk_wallet = Vec::new();
        walk_wallet.extend_from_slice(&11u32.to_le_bytes());
        walk_wallet.extend_from_slice(b"net/beau-5090/wallet/keys");

        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_ui)
            .unwrap()
            .push_op(Opcode::Read, 10, Status::Ok, &read_ui)
            .unwrap()
            .push_op(Opcode::Clunk, 10, Status::Ok, &[])
            .unwrap()
            .push_op(Opcode::Walk, 0, Status::Ok, &walk_wallet)
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 1_500)
            .unwrap();

        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 4);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[2].header.status), Status::Ok);
        // Wallet access is rejected at the capability boundary!
        assert_eq!(
            Status::from_u16(ops[3].header.status),
            Status::PermissionDenied
        );

        // Decode the zero-copy binary UI tree returned by Read!
        let ui_view = UiTreeView::parse(ops[1].body).unwrap();
        assert_eq!(ui_view.node_count(), 2);
        let metric = ui_view.node(1).unwrap();
        assert_eq!(ui_view.label(&metric), "RTX 5090 Temp");
        assert_eq!(ui_view.binding(&metric), "live://beau-5090/gpu0/temp");
    }

    #[test]
    fn namespace_list_works_on_mem_and_mount_table() {
        let mut local = MemNamespace::new();
        local.insert("/telemetry/cpu", b"12%".to_vec());
        local.insert("/telemetry/mem", b"40%".to_vec());
        local.insert("/ui/index", b"ui".to_vec());

        assert_eq!(
            local.list("/telemetry"),
            vec!["/telemetry/cpu".to_string(), "/telemetry/mem".to_string()]
        );
        assert_eq!(
            local.list("/"),
            vec![
                "/telemetry/cpu".to_string(),
                "/telemetry/mem".to_string(),
                "/ui/index".to_string(),
            ]
        );

        let mut remote = MemNamespace::new();
        remote.insert("/gpu0/temp", b"61C".to_vec());
        remote.insert("/gpu0/queue", b"0".to_vec());

        let mut mounts = MountTable::new();
        mounts.mount("/", BindMode::Replace, local);
        mounts.mount("/net/beau-5090", BindMode::After, remote);

        assert_eq!(
            mounts.list("/net/beau-5090"),
            vec![
                "/net/beau-5090/gpu0/queue".to_string(),
                "/net/beau-5090/gpu0/temp".to_string(),
            ]
        );
        assert_eq!(
            mounts.list("/"),
            vec![
                "/net/beau-5090/gpu0/queue".to_string(),
                "/net/beau-5090/gpu0/temp".to_string(),
                "/telemetry/cpu".to_string(),
                "/telemetry/mem".to_string(),
                "/ui/index".to_string(),
            ]
        );
    }

    struct StaticBlobProvider {
        digest: [u8; 32],
        chunks: Vec<Vec<u8>>,
    }

    impl BlobProvider for StaticBlobProvider {
        fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
            if digest != &self.digest {
                return None;
            }
            let data = self.chunks.get(chunk_index as usize)?.clone();
            Some((self.chunks.len() as u32, data))
        }
    }

    #[test]
    fn dispatch_hash_fetch_serves_chunks_and_handles_missing() {
        let digest = [0xAB; 32];
        let provider = StaticBlobProvider {
            digest,
            chunks: vec![b"chunk-zero".to_vec(), b"chunk-one".to_vec()],
        };
        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::READ, 0, 0, "/").unwrap();
        let mut session =
            Session::new(cap, MemNamespace::new()).with_blob_provider(Box::new(provider));

        let mut req_buf = [0u8; 256];
        let mut w = FrameWriter::new(&mut req_buf, 1, 10, 0, 0).unwrap();

        let mut fetch_ok = [0u8; HashFetchReq::ENCODED_LEN];
        HashFetchReq {
            digest,
            chunk_index: 1,
        }
        .encode(&mut fetch_ok)
        .unwrap();

        let mut fetch_missing = [0u8; HashFetchReq::ENCODED_LEN];
        HashFetchReq {
            digest,
            chunk_index: 9,
        }
        .encode(&mut fetch_missing)
        .unwrap();

        w.push_op(Opcode::HashFetch, 0, Status::Ok, &fetch_ok)
            .unwrap()
            .push_op(Opcode::HashFetch, 0, Status::Ok, &fetch_missing)
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();

        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 2);

        assert_eq!(ops[0].header.opcode_enum().unwrap(), Opcode::HashChunk);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        let chunk = HashChunkResp::decode(ops[0].body).unwrap();
        assert_eq!(chunk.digest, digest);
        assert_eq!(chunk.chunk_index, 1);
        assert_eq!(chunk.total_chunks, 2);
        assert_eq!(chunk.data, b"chunk-one");

        assert_eq!(ops[1].header.opcode_enum().unwrap(), Opcode::HashChunk);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::NotFound);
    }

    #[test]
    fn dispatch_stream_sub_tracks_and_clunks_subscriptions() {
        let mut ns = MemNamespace::new();
        ns.insert("/telemetry/cpu", b"42.5%".to_vec());

        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId::ANY,
            Rights::READ.union(Rights::STREAM),
            0,
            0,
            "/",
        )
        .unwrap();
        let mut session = Session::new(cap, ns);

        let mut req_buf = [0u8; 256];
        let mut w = FrameWriter::new(&mut req_buf, 7, 1, 0, 0).unwrap();

        let mut walk_body = Vec::new();
        walk_body.extend_from_slice(&5u32.to_le_bytes());
        walk_body.extend_from_slice(b"telemetry/cpu");

        let mut sub_body = [0u8; StreamSubReq::ENCODED_LEN];
        StreamSubReq {
            interval_ms: 500,
            flags: 1,
        }
        .encode(&mut sub_body)
        .unwrap();

        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body)
            .unwrap()
            .push_op(Opcode::StreamSub, 5, Status::Ok, &sub_body)
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 256];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();

        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 2);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"42.5%");

        assert_eq!(session.subscriptions().len(), 1);
        let sub = session.subscriptions().get(&5).unwrap();
        assert_eq!(sub.path, "/telemetry/cpu");
        assert_eq!(sub.interval_ms, 500);
        assert_eq!(sub.flags, 1);

        // Clunking fid 5 removes the subscription.
        let mut clunk_buf = [0u8; 128];
        let mut cw = FrameWriter::new(&mut clunk_buf, 7, 2, 0, 0).unwrap();
        cw.push_op(Opcode::Clunk, 5, Status::Ok, &[]).unwrap();
        let clunk_len = cw.finish().unwrap();

        let mut clunk_resp = [0u8; 128];
        session
            .dispatch(&clunk_buf[..clunk_len], &mut clunk_resp, 0)
            .unwrap();
        assert!(session.subscriptions().is_empty());
    }

    struct TestCapSigner(SigningKey);

    impl CapSigner for TestCapSigner {
        fn sign(&self, token: &mut CapToken) {
            token.sign(&self.0);
        }
    }

    #[test]
    fn dispatch_attach_verifies_ed25519_switches_scope_and_rejects_tampered() {
        let mut ns = MemNamespace::new();
        ns.insert("/gpu0/temp", b"63C".to_vec());
        ns.insert("/wallet/keys", b"SECRET".to_vec());

        let signing_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
        let subject = NodeId([0x22u8; 32]);

        let initial_cap = CapToken::mint(issuer, subject, Rights::ALL, 1, 0, "/").unwrap();
        let mut session = Session::new(initial_cap, ns);

        // Pre-populate fid 9 before Attach to verify Attach resets fids to only 0 -> "/".
        let mut walk_req = [0u8; 128];
        let mut ww = FrameWriter::new(&mut walk_req, 1, 1, 1, 0).unwrap();
        let mut walk_body = Vec::new();
        walk_body.extend_from_slice(&9u32.to_le_bytes());
        walk_body.extend_from_slice(b"wallet/keys");
        ww.push_op(Opcode::Walk, 0, Status::Ok, &walk_body).unwrap();
        let walk_len = ww.finish().unwrap();
        let mut walk_resp = [0u8; 128];
        session
            .dispatch(&walk_req[..walk_len], &mut walk_resp, 1_000)
            .unwrap();

        // Mint and sign a narrowed capability for /gpu0 in PKU domain 4.
        let mut valid_token =
            CapToken::mint(issuer, subject, Rights::READ, 4, 2_000, "/gpu0").unwrap();
        valid_token.sign(&signing_key);
        let valid_bytes = valid_token.to_bytes();

        // Tamper with a signed token -> must be rejected with PermissionDenied.
        let mut tampered_bytes = valid_bytes;
        tampered_bytes[64] ^= 0x02; // flip WRITE bit
        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 1, 2, 1, 0).unwrap();
        let mut attach_tampered = [0u8; AttachReq::ENCODED_LEN];
        AttachReq {
            token_bytes: &tampered_bytes,
        }
        .encode(&mut attach_tampered)
        .unwrap();
        w.push_op(Opcode::Attach, 0, Status::Ok, &attach_tampered)
            .unwrap();
        let req_len = w.finish().unwrap();
        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 1_500)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::PermissionDenied);
        assert_eq!(session.cap.pku_domain, 1);

        // Expired valid token -> must be rejected with CapExpired.
        let mut w = FrameWriter::new(&mut req_buf, 1, 3, 1, 0).unwrap();
        let mut attach_valid = [0u8; AttachReq::ENCODED_LEN];
        AttachReq {
            token_bytes: &valid_bytes,
        }
        .encode(&mut attach_valid)
        .unwrap();
        w.push_op(Opcode::Attach, 0, Status::Ok, &attach_valid)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 2_001)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::CapExpired);

        // Valid non-expired token -> Ok with 4-byte LE pku_domain == 4.
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 1_500)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(op.header.opcode_enum().unwrap(), Opcode::Attach);
        assert_eq!(Status::from_u16(op.header.status), Status::Ok);
        assert_eq!(op.body, &4u32.to_le_bytes());
        assert_eq!(session.cap, valid_token);

        // Verify fid 9 was cleared, /gpu0/temp succeeds in PKU domain 4, and /wallet/keys is denied.
        let mut w = FrameWriter::new(&mut req_buf, 1, 4, 4, 0).unwrap();
        let mut read_old = [0u8; 8];
        read_old[4..8].copy_from_slice(&64u32.to_le_bytes());
        let mut walk_gpu = Vec::new();
        walk_gpu.extend_from_slice(&2u32.to_le_bytes());
        walk_gpu.extend_from_slice(b"gpu0/temp");
        let mut walk_wallet = Vec::new();
        walk_wallet.extend_from_slice(&3u32.to_le_bytes());
        walk_wallet.extend_from_slice(b"wallet/keys");
        w.push_op(Opcode::Read, 9, Status::Ok, &read_old)
            .unwrap()
            .push_op(Opcode::Walk, 0, Status::Ok, &walk_gpu)
            .unwrap()
            .push_op(Opcode::Walk, 0, Status::Ok, &walk_wallet)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 1_500)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(Status::from_u16(ops[0].header.status), Status::InvalidFid);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(
            Status::from_u16(ops[2].header.status),
            Status::PermissionDenied
        );
    }

    #[test]
    fn dispatch_cap_grant_mints_signed_attenuated_token_and_rejects_escalation() {
        let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
        let parent_subject = NodeId([0x55u8; 32]);
        let child_subject = [0x66u8; 32];

        let root_cap = CapToken::mint(
            issuer,
            parent_subject,
            Rights::READ.union(Rights::DELEGATE),
            5,
            2_000,
            "/gpu0",
        )
        .unwrap();

        let mut session = Session::new(root_cap, MemNamespace::new())
            .with_cap_signer(Box::new(TestCapSigner(signing_key)));

        // 1. Valid attenuation: READ only, /gpu0/temp, expires 1_500.
        let grant_ok = CapGrantReq {
            subject: child_subject,
            rights: Rights::READ.0,
            expires_at: 1_500,
            prefix: "/gpu0/temp",
        };
        let mut grant_ok_buf = [0u8; 128];
        let grant_ok_len = grant_ok.encode(&mut grant_ok_buf).unwrap();

        // 2. Rights escalation: requesting WRITE when parent only has READ | DELEGATE.
        let grant_esc = CapGrantReq {
            subject: child_subject,
            rights: Rights::WRITE.0,
            expires_at: 1_500,
            prefix: "/gpu0/temp",
        };
        let mut grant_esc_buf = [0u8; 128];
        let grant_esc_len = grant_esc.encode(&mut grant_esc_buf).unwrap();

        // 3. Path escape: requesting /wallet/keys outside /gpu0.
        let grant_escape = CapGrantReq {
            subject: child_subject,
            rights: Rights::READ.0,
            expires_at: 1_500,
            prefix: "/wallet/keys",
        };
        let mut grant_escape_buf = [0u8; 128];
        let grant_escape_len = grant_escape.encode(&mut grant_escape_buf).unwrap();

        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 2, 1, 5, 0).unwrap();
        w.push_op(
            Opcode::CapGrant,
            0,
            Status::Ok,
            &grant_ok_buf[..grant_ok_len],
        )
        .unwrap()
        .push_op(
            Opcode::CapGrant,
            0,
            Status::Ok,
            &grant_esc_buf[..grant_esc_len],
        )
        .unwrap()
        .push_op(
            Opcode::CapGrant,
            0,
            Status::Ok,
            &grant_escape_buf[..grant_escape_len],
        )
        .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 1_000)
            .unwrap();

        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 3);

        assert_eq!(ops[0].header.opcode_enum().unwrap(), Opcode::CapGrant);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        let child = CapToken::from_bytes(ops[0].body).unwrap();
        assert!(child.verify_signature().is_ok());
        assert_eq!(child.issuer, issuer);
        assert_eq!(child.subject, NodeId(child_subject));
        assert_eq!(child.rights, Rights::READ);
        assert_eq!(child.pku_domain, 5);
        assert_eq!(child.expires_at, 1_500);
        assert_eq!(child.prefix_str(), "/gpu0/temp");

        assert_eq!(
            Status::from_u16(ops[1].header.status),
            Status::PermissionDenied
        );
        assert_eq!(
            Status::from_u16(ops[2].header.status),
            Status::PermissionDenied
        );
    }

    #[test]
    fn dispatch_stat_returns_size_mime_and_blake3_etag() {
        let mut ui = UiBuilder::new();
        ui.add(NO_NODE, UiKind::Text, 0, "Hello", "", 0);
        let ui_bytes = ui.encode();
        let text_bytes = b"gpu temp: 62C".to_vec();
        let wasm_bytes = b"\0asm\x01\x00\x00\x00".to_vec();
        let png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        let bin_bytes = vec![0xFF, 0xFE, 0x00, 0x01];

        let mut ns = MemNamespace::new();
        ns.insert("/ui/index", ui_bytes.clone());
        ns.insert("/gpu0/temp", text_bytes.clone());
        ns.insert("/app/mod.wasm", wasm_bytes.clone());
        ns.insert("/img/logo.png", png_bytes.clone());
        ns.insert("/raw/bin", bin_bytes.clone());

        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::READ, 0, 0, "/").unwrap();
        let mut session = Session::new(cap, ns);

        let paths = [
            (1u32, "ui/index", &ui_bytes, MimeType::Sxui),
            (2u32, "gpu0/temp", &text_bytes, MimeType::Utf8),
            (3u32, "app/mod.wasm", &wasm_bytes, MimeType::Wasm),
            (4u32, "img/logo.png", &png_bytes, MimeType::Png),
            (5u32, "raw/bin", &bin_bytes, MimeType::OctetStream),
        ];

        let mut req_buf = [0u8; 1024];
        let mut w = FrameWriter::new(&mut req_buf, 10, 1, 0, 0).unwrap();
        for (fid, path, _, _) in &paths {
            let mut walk_body = Vec::new();
            walk_body.extend_from_slice(&fid.to_le_bytes());
            walk_body.extend_from_slice(path.as_bytes());
            w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body).unwrap();
            w.push_op(Opcode::Stat, *fid, Status::Ok, &[]).unwrap();
        }
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 2048];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), paths.len() * 2);

        for (i, (_, _, expected_bytes, expected_mime)) in paths.iter().enumerate() {
            let walk_op = &ops[i * 2];
            let stat_op = &ops[i * 2 + 1];
            assert_eq!(Status::from_u16(walk_op.header.status), Status::Ok);
            assert_eq!(stat_op.header.opcode_enum().unwrap(), Opcode::Stat);
            assert_eq!(Status::from_u16(stat_op.header.status), Status::Ok);
            assert_eq!(stat_op.body.len(), NodeStat::ENCODED_LEN);

            let st = NodeStat::decode(stat_op.body).unwrap();
            assert_eq!(st.size, expected_bytes.len() as u64);
            assert_eq!(MimeType::from_u16(st.mime), *expected_mime);
            assert_eq!(st.etag, Blake3Hash::hash_bytes(expected_bytes).0);
            assert_eq!(st.mode, node_mode::READABLE | node_mode::WRITABLE);
        }
    }

    #[test]
    fn dispatch_cond_read_returns_not_modified_and_full_data_on_change() {
        let mut ns = MemNamespace::new();
        ns.insert("/telemetry/status", b"v1:ok".to_vec());

        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId::ANY,
            Rights::READ.union(Rights::WRITE),
            0,
            0,
            "/",
        )
        .unwrap();
        let mut session = Session::new(cap, ns);

        // Walk + Stat to discover initial ETag.
        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 11, 1, 0, 0).unwrap();
        let mut walk_body = Vec::new();
        walk_body.extend_from_slice(&3u32.to_le_bytes());
        walk_body.extend_from_slice(b"telemetry/status");
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body)
            .unwrap()
            .push_op(Opcode::Stat, 3, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        let st = NodeStat::decode(ops[1].body).unwrap();

        // Conditional read with matching ETag -> Status::NotModified and 0 bytes.
        let cond = CondReadReq {
            offset: 0,
            max_len: 1024,
            if_none_match: st.etag,
        };
        let mut cond_buf = [0u8; CondReadReq::ENCODED_LEN];
        cond.encode(&mut cond_buf).unwrap();

        let mut w = FrameWriter::new(&mut req_buf, 11, 2, 0, 0).unwrap();
        w.push_op(Opcode::Read, 3, Status::Ok, &cond_buf).unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::NotModified);
        assert!(op.body.is_empty());

        // Mutate the file, then repeat conditional read with the stale ETag -> Status::Ok + full new data.
        let mut w = FrameWriter::new(&mut req_buf, 11, 3, 0, 0).unwrap();
        w.push_op(Opcode::Write, 3, Status::Ok, b"v2:updated")
            .unwrap()
            .push_op(Opcode::Read, 3, Status::Ok, &cond_buf)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"v2:updated");
    }

    struct MemBlobWriter {
        chunks: alloc::sync::Arc<std::sync::Mutex<BTreeMap<u32, Vec<u8>>>>,
        finalized: alloc::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    }

    impl BlobWriter for MemBlobWriter {
        fn put_chunk(
            &self,
            digest: &[u8; 32],
            chunk_index: u32,
            total_chunks: u32,
            data: &[u8],
        ) -> Result<bool, NsError> {
            let mut map = self.chunks.lock().unwrap();
            map.insert(chunk_index, data.to_vec());
            if map.len() as u32 == total_chunks {
                let mut assembled = Vec::new();
                for idx in 0..total_chunks {
                    let part = map.get(&idx).ok_or(NsError::InvalidBody)?;
                    assembled.extend_from_slice(part);
                }
                if Blake3Hash::hash_bytes(&assembled).0 != *digest {
                    return Err(NsError::InvalidBody);
                }
                *self.finalized.lock().unwrap() = Some(assembled);
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    #[test]
    fn dispatch_hash_put_streams_chunks_via_blob_writer() {
        let chunks = alloc::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let finalized = alloc::sync::Arc::new(std::sync::Mutex::new(None));
        let writer_impl = MemBlobWriter {
            chunks: chunks.clone(),
            finalized: finalized.clone(),
        };

        let full_payload = b"first-chunk|second-chunk";
        let digest = Blake3Hash::hash_bytes(full_payload).0;

        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId::ANY,
            Rights::READ.union(Rights::WRITE),
            0,
            0,
            "/blobs",
        )
        .unwrap();
        let mut session =
            Session::new(cap, MemNamespace::new()).with_blob_writer(Box::new(writer_impl));

        let put0 = HashPutReq {
            digest,
            chunk_index: 0,
            total_chunks: 2,
            data: b"first-chunk|",
        };
        let put1 = HashPutReq {
            digest,
            chunk_index: 1,
            total_chunks: 2,
            data: b"second-chunk",
        };
        let mut put0_buf = vec![0u8; put0.encoded_len()];
        put0.encode(&mut put0_buf).unwrap();
        let mut put1_buf = vec![0u8; put1.encoded_len()];
        put1.encode(&mut put1_buf).unwrap();

        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 12, 1, 0, 0).unwrap();
        w.push_op(Opcode::HashPut, 0, Status::Ok, &put0_buf)
            .unwrap()
            .push_op(Opcode::HashPut, 0, Status::Ok, &put1_buf)
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 2);

        assert_eq!(ops[0].header.opcode_enum().unwrap(), Opcode::HashPut);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(ops[0].body, &[0u8]);

        assert_eq!(ops[1].header.opcode_enum().unwrap(), Opcode::HashPut);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, &[1u8]);

        assert_eq!(
            finalized.lock().unwrap().as_deref(),
            Some(full_payload.as_slice())
        );

        // Read-only capability must be denied HashPut.
        let ro_cap =
            CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::READ, 0, 0, "/").unwrap();
        let mut ro_session = Session::new(ro_cap, MemNamespace::new());
        let resp_len = ro_session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::PermissionDenied);
    }

    struct SharedRevocationList {
        revoked: alloc::sync::Arc<std::sync::Mutex<BTreeSet<[u8; 64]>>>,
    }

    impl RevocationChecker for SharedRevocationList {
        fn is_revoked(&self, token: &CapToken) -> bool {
            self.revoked.lock().unwrap().contains(&token.signature)
        }
    }

    #[test]
    fn dispatch_revocation_blocks_walk_read_and_attach() {
        let mut ns = MemNamespace::new();
        ns.insert("/gpu0/temp", b"58C".to_vec());

        let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
        let subject = NodeId([0x88u8; 32]);

        let mut token = CapToken::mint(issuer, subject, Rights::READ, 0, 0, "/").unwrap();
        token.sign(&signing_key);
        let token_bytes = token.to_bytes();

        let mut session = Session::new(token, ns);

        // 1. Before revocation: Walk + Read succeed.
        let mut req_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 20, 1, 0, 0).unwrap();
        let mut walk_body = Vec::new();
        walk_body.extend_from_slice(&2u32.to_le_bytes());
        walk_body.extend_from_slice(b"gpu0/temp");
        let mut read_body = [0u8; 8];
        read_body[4..8].copy_from_slice(&64u32.to_le_bytes());
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body)
            .unwrap()
            .push_op(Opcode::Read, 2, Status::Ok, &read_body)
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"58C");

        // 2. Revoke signature via Session::revoke_signature -> Walk, Read, Stat, Attach all return Status::Revoked.
        session.revoke_signature(token.signature);

        let mut attach_body = [0u8; AttachReq::ENCODED_LEN];
        AttachReq {
            token_bytes: &token_bytes,
        }
        .encode(&mut attach_body)
        .unwrap();

        let mut w = FrameWriter::new(&mut req_buf, 20, 2, 0, 0).unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body)
            .unwrap()
            .push_op(Opcode::Read, 2, Status::Ok, &read_body)
            .unwrap()
            .push_op(Opcode::Stat, 2, Status::Ok, &[])
            .unwrap()
            .push_op(Opcode::Attach, 0, Status::Ok, &attach_body)
            .unwrap();
        let req_len = w.finish().unwrap();

        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 4);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Revoked);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Revoked);
        assert_eq!(Status::from_u16(ops[2].header.status), Status::Revoked);
        assert_eq!(Status::from_u16(ops[3].header.status), Status::Revoked);

        // 3. Also verify external RevocationChecker blocks Attach on a fresh session.
        let shared = alloc::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
        shared.lock().unwrap().insert(token.signature);
        let checker = SharedRevocationList { revoked: shared };
        let other_cap = CapToken::mint(issuer, subject, Rights::READ, 0, 0, "/").unwrap();
        let mut session2 =
            Session::new(other_cap, MemNamespace::new()).with_revocation_checker(Box::new(checker));

        let mut w = FrameWriter::new(&mut req_buf, 21, 1, 0, 0).unwrap();
        w.push_op(Opcode::Attach, 0, Status::Ok, &attach_body)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session2
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = resp.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::Revoked);
    }

    #[test]
    fn session_stats_tracks_frames_ops_cache_hits_bytes_and_revocations() {
        let mut ns = MemNamespace::new();
        ns.insert("/data/note", b"hello-world".to_vec());

        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
        let mut cap = CapToken::mint(issuer, NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        cap.sign(&signing_key);

        let mut session = Session::new(cap, ns);
        assert_eq!(session.stats(), SessionStats::default());

        let mut req_buf = [0u8; 512];
        let mut resp_buf = [0u8; 512];

        // Frame 1: Walk(/data/note) -> Read -> Stat -> Write("updated!") -> Walk(missing)
        let mut walk_ok = Vec::new();
        walk_ok.extend_from_slice(&1u32.to_le_bytes());
        walk_ok.extend_from_slice(b"data/note");

        let mut read_req = [0u8; 8];
        read_req[0..4].copy_from_slice(&0u32.to_le_bytes());
        read_req[4..8].copy_from_slice(&64u32.to_le_bytes());

        let mut walk_missing = Vec::new();
        walk_missing.extend_from_slice(&2u32.to_le_bytes());
        walk_missing.extend_from_slice(b"data/does-not-exist");

        let mut w = FrameWriter::new(&mut req_buf, 1, 1, 0, 0).unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_ok)
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_req)
            .unwrap()
            .push_op(Opcode::Stat, 1, Status::Ok, &[])
            .unwrap()
            .push_op(Opcode::Write, 1, Status::Ok, b"updated!")
            .unwrap()
            .push_op(Opcode::Walk, 0, Status::Ok, &walk_missing)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 5);
        assert_eq!(Status::from_u16(ops[4].header.status), Status::NotFound);

        let st_after_write = session.namespace.stat("/data/note").unwrap();

        // Frame 2: Conditional Read with matching ETag -> Status::NotModified (cache hit!)
        let mut cond_req = [0u8; CondReadReq::ENCODED_LEN];
        CondReadReq {
            offset: 0,
            max_len: 64,
            if_none_match: st_after_write.etag,
        }
        .encode(&mut cond_req)
        .unwrap();

        let mut w = FrameWriter::new(&mut req_buf, 1, 2, 0, 0).unwrap();
        w.push_op(Opcode::Read, 1, Status::Ok, &cond_req).unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();
        let resp = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        assert_eq!(
            Status::from_u16(resp.ops().next().unwrap().header.status),
            Status::NotModified
        );

        // Frame 3: Revoke cap signature and send Read + Stat -> 2 revocations blocked
        session.revoke_signature(cap.signature);
        let mut w = FrameWriter::new(&mut req_buf, 1, 3, 0, 0).unwrap();
        w.push_op(Opcode::Read, 1, Status::Ok, &read_req)
            .unwrap()
            .push_op(Opcode::Stat, 1, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();
        let _ = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, 0)
            .unwrap();

        let stats = session.stats();
        assert_eq!(stats.frames_in, 3);
        assert_eq!(stats.ops_ok, 5); // Walk, Read, Stat, Write, CondRead(NotModified)
        assert_eq!(stats.ops_err, 3); // Walk(NotFound), Read(Revoked), Stat(Revoked)
        assert_eq!(stats.cache_hits, 1);
        assert_eq!(stats.bytes_read, b"hello-world".len() as u64);
        assert_eq!(stats.bytes_written, b"updated!".len() as u64);
        assert_eq!(stats.revocations_blocked, 2);
    }
}
