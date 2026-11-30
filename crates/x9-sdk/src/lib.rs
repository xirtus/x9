//! Ergonomic Rust SDK for building and serving encrypted X9 / SXP applications.
//!
//! Build a complete encrypted X9 node — with declarative binary `SXUI` interfaces,
//! dynamic readable routes, writable actions, BLAKE3 `hash://` blobs, and Ed25519
//! capability signing — in ~15 lines of Rust:
//!
//! ```no_run
//! use x9_sdk::*;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let (app, banner_uri) = X9App::new("hello-x9")
//!         .blob(b"Hello from BLAKE3 content-addressed storage!");
//!
//!     app.ui("/ui/index", |ui| {
//!         let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Hello X9", "", 0);
//!         ui.add(root, UiKind::Text, 0, "Banner", &banner_uri, 0);
//!     })
//!     .route_read("/api/status", || b"online".to_vec())
//!     .route_action("/actions/greet", |input| {
//!         format!("Hello, {}!", String::from_utf8_lossy(input)).into_bytes()
//!     })
//!     .serve("127.0.0.1:9000")
//!     .await
//! }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rand::RngCore;
use sxp_blob::{format_hash_uri, MemBlobStore};
use sxp_ns::{BlobProvider, CapSigner, Namespace, NsError, Session};
use sxp_wire::{
    compress_frame_payload, decompress_frame_payload, flags, WireError, FRAME_HEADER_LEN,
};

// Re-export core X9 / SXP types so application authors only need `use x9_sdk::*;`.
pub use sxp_blob::{parse_hash_uri, verify_blob};
pub use sxp_cap::{Blake3Hash, CapError, CapToken, NodeId, Rights, SxpUri};
pub use sxp_crdt::LwwMap;
pub use sxp_transport::{encode_hex, parse_pubkey_hex, Keypair, SxpUdpClient, SxpUdpServer};
pub use sxp_ui::{style, UiBuilder, UiKind, UiTreeView, NO_NODE};
pub use sxp_wire::{FrameView, FrameWriter, Opcode, Status};

const MAX_DISPATCH_BUF: usize = 320 * 1024;

type ReadHandler = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;
type ActionHandler = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Synthetic Plan 9 namespace backing an [`X9App`].
struct AppNamespace {
    static_files: BTreeMap<String, Vec<u8>>,
    read_routes: BTreeMap<String, ReadHandler>,
    action_routes: BTreeMap<String, ActionHandler>,
}

impl AppNamespace {
    fn new() -> Self {
        Self {
            static_files: BTreeMap::new(),
            read_routes: BTreeMap::new(),
            action_routes: BTreeMap::new(),
        }
    }

    fn slice_bytes(bytes: &[u8], offset: usize, max_len: usize) -> Vec<u8> {
        if offset >= bytes.len() {
            return Vec::new();
        }
        let end = offset.saturating_add(max_len).min(bytes.len());
        bytes[offset..end].to_vec()
    }
}

impl Namespace for AppNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let key = normalize_path(path);
        if let Some(handler) = self.read_routes.get(&key) {
            let data = handler();
            return Ok(Self::slice_bytes(&data, offset, max_len));
        }
        if let Some(bytes) = self.static_files.get(&key) {
            return Ok(Self::slice_bytes(bytes, offset, max_len));
        }
        if self.action_routes.contains_key(&key) {
            let out_key = format!("{key}/out");
            let bytes = self
                .static_files
                .get(&out_key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            return Ok(Self::slice_bytes(bytes, offset, max_len));
        }
        Err(NsError::NotFound)
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let key = normalize_path(path);
        if let Some(handler) = self.action_routes.get(&key).cloned() {
            let output = handler(data);
            let out_key = format!("{key}/out");
            self.static_files.insert(out_key, output);
            return Ok(data.len());
        }
        if self.read_routes.contains_key(&key) {
            return Err(NsError::ReadOnly);
        }
        self.static_files.insert(key, data.to_vec());
        Ok(data.len())
    }

    fn exists(&self, path: &str) -> bool {
        let key = normalize_path(path);
        self.read_routes.contains_key(&key)
            || self.action_routes.contains_key(&key)
            || self.static_files.contains_key(&key)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let norm = normalize_path(prefix);
        let mut keys = BTreeSet::new();
        for k in self.static_files.keys() {
            if path_matches_prefix(k, &norm) {
                keys.insert(k.clone());
            }
        }
        for k in self.read_routes.keys() {
            if path_matches_prefix(k, &norm) {
                keys.insert(k.clone());
            }
        }
        for k in self.action_routes.keys() {
            if path_matches_prefix(k, &norm) {
                keys.insert(k.clone());
            }
        }
        keys.into_iter().collect()
    }
}

struct SharedBlobProvider {
    store: Arc<Mutex<MemBlobStore>>,
}

impl BlobProvider for SharedBlobProvider {
    fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
        let store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let chunk = store.get_chunk(digest, chunk_index).ok()?;
        Some((chunk.total_chunks, chunk.data))
    }
}

struct Ed25519CapSigner {
    signing_key: SigningKey,
}

impl CapSigner for Ed25519CapSigner {
    fn sign(&self, token: &mut CapToken) {
        token.sign(&self.signing_key);
    }
}

/// Ergonomic builder for an encrypted X9 / SXP application node.
pub struct X9App {
    name: String,
    namespace: AppNamespace,
    blobs: MemBlobStore,
    signing_key: Option<SigningKey>,
    noise_keypair: Option<Keypair>,
}

impl X9App {
    /// Create a new X9 application with the given human-readable `name`.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let mut namespace = AppNamespace::new();
        namespace
            .static_files
            .insert("/meta/name".to_string(), name.as_bytes().to_vec());
        Self {
            name,
            namespace,
            blobs: MemBlobStore::new(),
            signing_key: None,
            noise_keypair: None,
        }
    }

    /// Supply an explicit Ed25519 [`SigningKey`] for this node's [`NodeId`] and capability signing.
    pub fn with_signing_key(mut self, signing_key: SigningKey) -> Self {
        self.signing_key = Some(signing_key);
        self
    }

    /// Supply an explicit X25519 Noise [`Keypair`] for encrypted UDP transport.
    pub fn with_noise_keypair(mut self, keypair: Keypair) -> Self {
        self.noise_keypair = Some(keypair);
        self
    }

    /// Build and encode a declarative binary `SXUI` tree and mount it at `path` (e.g. `"/ui/index"`).
    pub fn ui(mut self, path: &str, build_fn: impl FnOnce(&mut UiBuilder)) -> Self {
        let mut builder = UiBuilder::new();
        build_fn(&mut builder);
        let encoded = builder.encode();
        self.namespace
            .static_files
            .insert(normalize_path(path), encoded);
        self
    }

    /// Mount a dynamic read-only synthetic file at `path`.
    pub fn route_read(
        mut self,
        path: &str,
        handler: impl Fn() -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        self.namespace
            .read_routes
            .insert(normalize_path(path), Arc::new(handler));
        self
    }

    /// Mount an interactive writable action at `path`.
    ///
    /// Writing bytes to `path` invokes `handler(input)` and automatically stores
    /// the returned bytes at `<path>/out` (readable via `Walk` + `Read`).
    pub fn route_action(
        mut self,
        path: &str,
        handler: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        let key = normalize_path(path);
        let out_key = format!("{key}/out");
        self.namespace.action_routes.insert(key, Arc::new(handler));
        self.namespace
            .static_files
            .entry(out_key)
            .or_default();
        self
    }

    /// Mount static bytes at `path`.
    pub fn static_file(mut self, path: &str, bytes: impl Into<Vec<u8>>) -> Self {
        self.namespace
            .static_files
            .insert(normalize_path(path), bytes.into());
        self
    }

    /// Mount a live multiplayer CRDT [`LwwMap`] at `path` (e.g. `"/state/shared"`).
    ///
    /// - `Read(path)` returns the compact binary [`LwwMap::encode_binary`] wire snapshot.
    /// - `Write(path, bytes)` merges binary [`LwwMap`] deltas automatically, or falls back
    ///   to UTF-8 `"key=value"` line writes for effortless CLI/browser ergonomics.
    /// - `Read("<path>/summary")` returns sorted human-readable `key=value` lines.
    /// - `Read("<path>/digest")` returns `"blake3:<64-hex>"` for O(1) sync equality checks.
    pub fn crdt_map(mut self, path: &str) -> Self {
        let base = normalize_path(path);
        let summary_path = normalize_path(&format!("{base}/summary"));
        let digest_path = normalize_path(&format!("{base}/digest"));

        let map = Arc::new(Mutex::new(LwwMap::new()));
        let clock = Arc::new(AtomicU64::new(0));
        let actor_id = {
            let id = rand::thread_rng().next_u64();
            if id == 0 { 1 } else { id }
        };

        let map_read = Arc::clone(&map);
        self.namespace.read_routes.insert(
            base.clone(),
            Arc::new(move || {
                let guard = map_read.lock().unwrap_or_else(|e| e.into_inner());
                guard.encode_binary()
            }),
        );

        let map_summary = Arc::clone(&map);
        self.namespace.read_routes.insert(
            summary_path,
            Arc::new(move || {
                let guard = map_summary.lock().unwrap_or_else(|e| e.into_inner());
                guard.format_summary().into_bytes()
            }),
        );

        let map_digest = Arc::clone(&map);
        self.namespace.read_routes.insert(
            digest_path,
            Arc::new(move || {
                let guard = map_digest.lock().unwrap_or_else(|e| e.into_inner());
                format!("blake3:{}", encode_hex(&guard.state_digest())).into_bytes()
            }),
        );

        let map_write = Arc::clone(&map);
        self.namespace.action_routes.insert(
            base,
            Arc::new(move |input| {
                let updated = if let Some(delta) = LwwMap::decode_binary(input) {
                    let remote_max = delta.max_timestamp();
                    let _ = clock.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |prev| {
                        Some(prev.max(remote_max))
                    });
                    let mut guard = map_write.lock().unwrap_or_else(|e| e.into_inner());
                    guard.merge(&delta)
                } else if let Ok(text) = std::str::from_utf8(input) {
                    let mut guard = map_write.lock().unwrap_or_else(|e| e.into_inner());
                    let mut count = 0usize;
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() {
                            continue;
                        }
                        if let Some((k, v)) = line.split_once('=') {
                            let key = k.trim();
                            if key.is_empty() {
                                continue;
                            }
                            let wall = now_unix_nanos();
                            let ts = clock
                                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |prev| {
                                    Some(wall.max(prev.saturating_add(1)))
                                })
                                .map(|prev| wall.max(prev.saturating_add(1)))
                                .unwrap_or(wall);
                            if guard.set(key, v.as_bytes(), ts, actor_id) {
                                count += 1;
                            }
                        }
                    }
                    count
                } else {
                    0
                };
                format!("merged={updated}").into_bytes()
            }),
        );

        self
    }

    /// Store immutable `bytes` in the node's BLAKE3 [`MemBlobStore`] and return
    /// `(self, "hash://blake3:<64-hex>")` ready to embed in `SXUI` bindings.
    pub fn blob(mut self, bytes: &[u8]) -> (Self, String) {
        let meta = self.blobs.put(bytes);
        let uri = format_hash_uri(&meta.root_hash);
        (self, uri)
    }

    /// Finalize this application into an in-memory, testable, and servable [`X9NodeHandle`].
    pub fn build_server(self) -> X9NodeHandle {
        let signing_key = self.signing_key.unwrap_or_else(|| {
            let mut seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut seed);
            SigningKey::from_bytes(&seed)
        });
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        let noise_keypair = self
            .noise_keypair
            .unwrap_or_else(|| Keypair::generate().expect("failed to generate Noise X25519 keypair"));

        let mut root_cap = CapToken::mint(node_id, NodeId::ANY, Rights::ALL, 0, 0, "/")
            .expect("valid root capability");
        root_cap.sign(&signing_key);

        let blobs = Arc::new(Mutex::new(self.blobs));
        let session = Session::new(root_cap, self.namespace)
            .with_blob_provider(Box::new(SharedBlobProvider {
                store: Arc::clone(&blobs),
            }))
            .with_cap_signer(Box::new(Ed25519CapSigner {
                signing_key: signing_key.clone(),
            }));

        X9NodeHandle {
            name: self.name,
            node_id,
            signing_key,
            noise_keypair,
            session: Arc::new(Mutex::new(session)),
        }
    }

    /// Build and immediately serve this application over encrypted UDP + `Noise_IK` on `bind_addr`.
    pub async fn serve(self, bind_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.build_server().serve(bind_addr).await
    }
}

/// Built, testable handle for an X9 application node.
///
/// Supports direct in-memory SXP frame dispatch via [`X9NodeHandle::dispatch_frame`]
/// as well as serving over encrypted UDP + `Noise_IK` via [`X9NodeHandle::serve`]
/// or [`X9NodeHandle::spawn_udp`].
#[derive(Clone)]
pub struct X9NodeHandle {
    name: String,
    node_id: NodeId,
    signing_key: SigningKey,
    noise_keypair: Keypair,
    session: Arc<Mutex<Session<AppNamespace>>>,
}

impl X9NodeHandle {
    /// Return this application's human-readable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return this node's self-certifying Ed25519 [`NodeId`].
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Return this node's 32-byte Noise X25519 static public key.
    pub fn noise_pubkey(&self) -> [u8; 32] {
        self.noise_keypair.public
    }

    /// Dispatch a raw SXP request frame directly in-memory and return the response frame bytes.
    ///
    /// Automatically decompresses incoming frames with [`flags::COMPRESSED`] set.
    pub fn dispatch_frame(&self, req_frame: &[u8]) -> Result<Vec<u8>, WireError> {
        let mut resp_buf = vec![0u8; MAX_DISPATCH_BUF];
        let len = self.dispatch_inner(req_frame, &mut resp_buf, false)?;
        resp_buf.truncate(len);
        Ok(resp_buf)
    }

    /// Dispatch a raw SXP request frame into `resp_buf`, decompressing incoming
    /// [`flags::COMPRESSED`] payloads and opportunistically compressing outgoing responses.
    fn dispatch_inner(
        &self,
        req_frame: &[u8],
        resp_buf: &mut [u8],
        compress_response: bool,
    ) -> Result<usize, WireError> {
        let mut decomp_buf: Vec<u8>;
        let effective_req = if req_frame.len() >= FRAME_HEADER_LEN
            && (req_frame[5] & flags::COMPRESSED) != 0
        {
            decomp_buf = vec![0u8; MAX_DISPATCH_BUF];
            let n = decompress_frame_payload(req_frame, &mut decomp_buf)?;
            &decomp_buf[..n]
        } else {
            req_frame
        };

        let now = now_unix_secs();
        if !compress_response {
            let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
            return session.dispatch(effective_req, resp_buf, now);
        }

        let mut raw_resp = vec![0u8; resp_buf.len().max(MAX_DISPATCH_BUF)];
        let raw_len = {
            let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
            session.dispatch(effective_req, &mut raw_resp, now)?
        };
        compress_frame_payload(&raw_resp[..raw_len], resp_buf)
    }

    /// Bind an encrypted `Noise_IK` [`SxpUdpServer`] on `bind_addr` and serve incoming
    /// SXP frames with transparent `FLAG_COMPRESSED` support, BLAKE3 `MemBlobStore`,
    /// and Ed25519 `CapSigner`.
    pub async fn serve(self, bind_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        let server = SxpUdpServer::bind(bind_addr, self.noise_keypair.clone())
            .await?
            .with_signing_key(self.signing_key.clone());
        let handle = self;
        server
            .serve(move |req, resp_buf| handle.dispatch_inner(req, resp_buf, true))
            .await?;
        Ok(())
    }

    /// Bind an encrypted `Noise_IK` [`SxpUdpServer`] on `bind_addr` (e.g. `"127.0.0.1:0"`)
    /// and spawn its serve loop in the background, returning its bound [`SocketAddr`] and task handle.
    pub async fn spawn_udp(
        self,
        bind_addr: &str,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
        let server = SxpUdpServer::bind(bind_addr, self.noise_keypair.clone())
            .await?
            .with_signing_key(self.signing_key.clone());
        let local_addr = server.local_addr()?;
        let handle = self;
        let task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp_buf| handle.dispatch_inner(req, resp_buf, true))
                .await;
        });
        Ok((local_addr, task))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_wire::payload::{HashChunkResp, HashFetchReq, ReadReq, WalkReq};

    fn maybe_decompress(frame: &[u8]) -> Vec<u8> {
        if frame.len() >= FRAME_HEADER_LEN && (frame[5] & flags::COMPRESSED) != 0 {
            let mut out = vec![0u8; MAX_DISPATCH_BUF];
            let n = decompress_frame_payload(frame, &mut out).expect("decompress response");
            out.truncate(n);
            out
        } else {
            frame.to_vec()
        }
    }

    fn build_walk_read_frame(seq: u64, fid: u32, path: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).unwrap();
        let mut walk_body = [0u8; 128];
        let wn = WalkReq { new_fid: fid, path }.encode(&mut walk_body).unwrap();
        let mut read_body = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 65536,
        }
        .encode(&mut read_body)
        .unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..wn])
            .unwrap()
            .push_op(Opcode::Read, fid, Status::Ok, &read_body)
            .unwrap();
        let len = w.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn build_walk_write_frame(seq: u64, fid: u32, path: &str, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 512 + payload.len()];
        let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).unwrap();
        let mut walk_body = [0u8; 128];
        let wn = WalkReq { new_fid: fid, path }.encode(&mut walk_body).unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..wn])
            .unwrap()
            .push_op(Opcode::Write, fid, Status::Ok, payload)
            .unwrap();
        let len = w.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn build_hash_fetch_frame(seq: u64, digest: [u8; 32], chunk_index: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).unwrap();
        let mut body = [0u8; HashFetchReq::ENCODED_LEN];
        HashFetchReq {
            digest,
            chunk_index,
        }
        .encode(&mut body)
        .unwrap();
        w.push_op(Opcode::HashFetch, 0, Status::Ok, &body).unwrap();
        let len = w.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn in_memory_dispatch_ui_read_action_static_and_blob() {
        let counter = Arc::new(AtomicU64::new(0));
        let counter_ref = Arc::clone(&counter);

        let (app, blob_uri) = X9App::new("unit-test-app").blob(b"immutable blake3 payload");
        let handle = app
            .ui("/ui/index", |ui| {
                let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Unit App", "", 0);
                ui.add(root, UiKind::Metric, style::MONO, "Hits", "/api/hits", 0);
            })
            .static_file("/readme.txt", b"hello static")
            .route_read("/api/hits", move || {
                let n = counter_ref.fetch_add(1, Ordering::SeqCst) + 1;
                format!("hits={n}").into_bytes()
            })
            .route_action("/actions/greet", |input| {
                format!("Hello, {}!", String::from_utf8_lossy(input)).into_bytes()
            })
            .build_server();

        assert_eq!(handle.name(), "unit-test-app");
        assert_ne!(handle.node_id(), NodeId::ANY);
        assert_ne!(handle.noise_pubkey(), [0u8; 32]);

        // 1. Read binary SXUI at /ui/index
        let resp = handle
            .dispatch_frame(&build_walk_read_frame(1, 10, "/ui/index"))
            .unwrap();
        let view = FrameView::parse_and_validate(&resp).unwrap();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        let ui_tree = UiTreeView::parse(ops[1].body).unwrap();
        assert_eq!(ui_tree.node_count(), 2);
        assert_eq!(ui_tree.label(&ui_tree.node(0).unwrap()), "Unit App");

        // 2. Dynamic route_read increments on every call
        let resp1 = handle
            .dispatch_frame(&build_walk_read_frame(2, 11, "/api/hits"))
            .unwrap();
        let ops1: Vec<_> = FrameView::parse_and_validate(&resp1).unwrap().ops().collect();
        assert_eq!(ops1[1].body, b"hits=1");

        let resp2 = handle
            .dispatch_frame(&build_walk_read_frame(3, 12, "/api/hits"))
            .unwrap();
        let ops2: Vec<_> = FrameView::parse_and_validate(&resp2).unwrap().ops().collect();
        assert_eq!(ops2[1].body, b"hits=2");

        // 3. Static file read
        let resp_static = handle
            .dispatch_frame(&build_walk_read_frame(4, 13, "/readme.txt"))
            .unwrap();
        let ops_static: Vec<_> = FrameView::parse_and_validate(&resp_static)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(ops_static[1].body, b"hello static");

        // 4. Write action -> output stored at /actions/greet/out
        let write_resp = handle
            .dispatch_frame(&build_walk_write_frame(5, 14, "/actions/greet", b"X9"))
            .unwrap();
        let write_ops: Vec<_> = FrameView::parse_and_validate(&write_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(Status::from_u16(write_ops[1].header.status), Status::Ok);

        let out_resp = handle
            .dispatch_frame(&build_walk_read_frame(6, 15, "/actions/greet/out"))
            .unwrap();
        let out_ops: Vec<_> = FrameView::parse_and_validate(&out_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(out_ops[1].body, b"Hello, X9!");

        // 5. HashFetch for blob()
        let digest = parse_hash_uri(&blob_uri).expect("valid hash://blake3 uri");
        let blob_resp = handle
            .dispatch_frame(&build_hash_fetch_frame(7, digest, 0))
            .unwrap();
        let blob_ops: Vec<_> = FrameView::parse_and_validate(&blob_resp)
            .unwrap()
            .ops()
            .collect();
        let chunk = HashChunkResp::decode(blob_ops[0].body).unwrap();
        assert_eq!(chunk.data, b"immutable blake3 payload");
        assert_eq!(chunk.total_chunks, 1);
    }

    #[tokio::test]
    async fn full_encrypted_udp_roundtrip_for_10_line_x9_app() {
        let blob_bytes = b"Encrypted X9 BLAKE3 blob content served via SxpUdpServer!";
        let (app, blob_uri) = X9App::new("hello-x9").blob(blob_bytes);
        let handle = app
            .ui("/ui/index", |ui| {
                let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Hello X9", "", 0);
                ui.add(root, UiKind::Text, style::BORDER, "Asset", &blob_uri, 0);
                ui.add(root, UiKind::Button, style::ACCENT, "Greet", "/actions/greet", 1);
            })
            .route_read("/api/status", || b"status=ok".to_vec())
            .route_action("/actions/greet", |input| {
                format!("Greetings, {}!", String::from_utf8_lossy(input)).into_bytes()
            })
            .build_server();

        let pubkey = handle.noise_pubkey();
        let (addr, server_task) = handle.spawn_udp("127.0.0.1:0").await.unwrap();

        let client = SxpUdpClient::connect(addr, pubkey).await.unwrap();

        // 1. Fetch binary SXUI at /ui/index over Noise_IK encrypted UDP
        let ui_raw = client
            .send_frame(&build_walk_read_frame(1, 100, "/ui/index"))
            .await
            .unwrap();
        let ui_resp = maybe_decompress(&ui_raw);
        let ui_ops: Vec<_> = FrameView::parse_and_validate(&ui_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(Status::from_u16(ui_ops[1].header.status), Status::Ok);
        let tree = UiTreeView::parse(ui_ops[1].body).unwrap();
        assert_eq!(tree.node_count(), 3);
        assert_eq!(tree.label(&tree.node(0).unwrap()), "Hello X9");
        assert_eq!(tree.binding(&tree.node(1).unwrap()), blob_uri);

        // 2. Dynamic route_read at /api/status
        let status_raw = client
            .send_frame(&build_walk_read_frame(2, 101, "/api/status"))
            .await
            .unwrap();
        let status_resp = maybe_decompress(&status_raw);
        let status_ops: Vec<_> = FrameView::parse_and_validate(&status_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(status_ops[1].body, b"status=ok");

        // 3. Interactive route_action: write /actions/greet -> read /actions/greet/out
        let write_raw = client
            .send_frame(&build_walk_write_frame(
                3,
                102,
                "/actions/greet",
                b"Lugosi",
            ))
            .await
            .unwrap();
        let write_resp = maybe_decompress(&write_raw);
        let write_ops: Vec<_> = FrameView::parse_and_validate(&write_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(Status::from_u16(write_ops[1].header.status), Status::Ok);

        let out_raw = client
            .send_frame(&build_walk_read_frame(4, 103, "/actions/greet/out"))
            .await
            .unwrap();
        let out_resp = maybe_decompress(&out_raw);
        let out_ops: Vec<_> = FrameView::parse_and_validate(&out_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(out_ops[1].body, b"Greetings, Lugosi!");

        // 4. HashFetch for the BLAKE3 blob over encrypted UDP
        let digest = parse_hash_uri(&blob_uri).unwrap();
        let hash_raw = client
            .send_frame(&build_hash_fetch_frame(5, digest, 0))
            .await
            .unwrap();
        let hash_resp = maybe_decompress(&hash_raw);
        let hash_ops: Vec<_> = FrameView::parse_and_validate(&hash_resp)
            .unwrap()
            .ops()
            .collect();
        assert_eq!(Status::from_u16(hash_ops[0].header.status), Status::Ok);
        let chunk = HashChunkResp::decode(hash_ops[0].body).unwrap();
        assert_eq!(chunk.data, blob_bytes);
        assert!(verify_blob(&digest, chunk.data));

        server_task.abort();
    }

    #[tokio::test]
    async fn crdt_map_kv_and_binary_delta_sync_converges_blake3_digest() {
        let node_a = X9App::new("board-alpha")
            .crdt_map("/state/shared")
            .build_server();
        let node_b = X9App::new("board-beta")
            .crdt_map("/state/shared")
            .build_server();

        let pub_a = node_a.noise_pubkey();
        let pub_b = node_b.noise_pubkey();
        let (addr_a, task_a) = node_a.spawn_udp("127.0.0.1:0").await.unwrap();
        let (addr_b, task_b) = node_b.spawn_udp("127.0.0.1:0").await.unwrap();

        let client_a = SxpUdpClient::connect(addr_a, pub_a).await.unwrap();
        let client_b = SxpUdpClient::connect(addr_b, pub_b).await.unwrap();

        // 1. Ergonomic UTF-8 "key=value" writes to both nodes
        let resp = maybe_decompress(
            &client_a
                .send_frame(&build_walk_write_frame(
                    1,
                    10,
                    "/state/shared",
                    b"status=online\nalpha=ready",
                ))
                .await
                .unwrap(),
        );
        let ops: Vec<_> = FrameView::parse_and_validate(&resp).unwrap().ops().collect();
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);

        let resp = maybe_decompress(
            &client_b
                .send_frame(&build_walk_write_frame(
                    1,
                    10,
                    "/state/shared",
                    b"beta=ready",
                ))
                .await
                .unwrap(),
        );
        let ops: Vec<_> = FrameView::parse_and_validate(&resp).unwrap().ops().collect();
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);

        // 2. Concurrent conflicting binary delta writes with identical timestamp (deterministic actor_id tie-break)
        let mut delta_a = LwwMap::new();
        delta_a.set("topic", b"Alpha Proposal", 500, 10);
        client_a
            .send_frame(&build_walk_write_frame(
                2,
                11,
                "/state/shared",
                &delta_a.encode_binary(),
            ))
            .await
            .unwrap();

        let mut delta_b = LwwMap::new();
        delta_b.set("topic", b"Beta Proposal", 500, 20); // actor_id 20 > 10 wins
        client_b
            .send_frame(&build_walk_write_frame(
                2,
                11,
                "/state/shared",
                &delta_b.encode_binary(),
            ))
            .await
            .unwrap();

        // Digests must differ before sync
        let digest_a_pre = {
            let r = maybe_decompress(
                &client_a
                    .send_frame(&build_walk_read_frame(3, 12, "/state/shared/digest"))
                    .await
                    .unwrap(),
            );
            FrameView::parse_and_validate(&r)
                .unwrap()
                .ops()
                .nth(1)
                .unwrap()
                .body
                .to_vec()
        };
        let digest_b_pre = {
            let r = maybe_decompress(
                &client_b
                    .send_frame(&build_walk_read_frame(3, 12, "/state/shared/digest"))
                    .await
                    .unwrap(),
            );
            FrameView::parse_and_validate(&r)
                .unwrap()
                .ops()
                .nth(1)
                .unwrap()
                .body
                .to_vec()
        };
        assert!(std::str::from_utf8(&digest_a_pre)
            .unwrap()
            .starts_with("blake3:"));
        assert_ne!(digest_a_pre, digest_b_pre);

        // 3. Exchange compact binary LwwMap snapshots over encrypted UDP+Noise_IK
        let snap_a = {
            let r = maybe_decompress(
                &client_a
                    .send_frame(&build_walk_read_frame(4, 13, "/state/shared"))
                    .await
                    .unwrap(),
            );
            FrameView::parse_and_validate(&r)
                .unwrap()
                .ops()
                .nth(1)
                .unwrap()
                .body
                .to_vec()
        };
        let snap_b = {
            let r = maybe_decompress(
                &client_b
                    .send_frame(&build_walk_read_frame(4, 13, "/state/shared"))
                    .await
                    .unwrap(),
            );
            FrameView::parse_and_validate(&r)
                .unwrap()
                .ops()
                .nth(1)
                .unwrap()
                .body
                .to_vec()
        };
        assert!(LwwMap::decode_binary(&snap_a).is_some());
        assert!(LwwMap::decode_binary(&snap_b).is_some());

        client_a
            .send_frame(&build_walk_write_frame(5, 14, "/state/shared", &snap_b))
            .await
            .unwrap();
        client_b
            .send_frame(&build_walk_write_frame(5, 14, "/state/shared", &snap_a))
            .await
            .unwrap();

        // 4. Both nodes must converge to the exact same BLAKE3 digest & summary
        let digest_a = {
            let r = maybe_decompress(
                &client_a
                    .send_frame(&build_walk_read_frame(6, 15, "/state/shared/digest"))
                    .await
                    .unwrap(),
            );
            String::from_utf8(
                FrameView::parse_and_validate(&r)
                    .unwrap()
                    .ops()
                    .nth(1)
                    .unwrap()
                    .body
                    .to_vec(),
            )
            .unwrap()
        };
        let digest_b = {
            let r = maybe_decompress(
                &client_b
                    .send_frame(&build_walk_read_frame(6, 15, "/state/shared/digest"))
                    .await
                    .unwrap(),
            );
            String::from_utf8(
                FrameView::parse_and_validate(&r)
                    .unwrap()
                    .ops()
                    .nth(1)
                    .unwrap()
                    .body
                    .to_vec(),
            )
            .unwrap()
        };
        assert_eq!(digest_a, digest_b);

        let summary_a = {
            let r = maybe_decompress(
                &client_a
                    .send_frame(&build_walk_read_frame(7, 16, "/state/shared/summary"))
                    .await
                    .unwrap(),
            );
            String::from_utf8(
                FrameView::parse_and_validate(&r)
                    .unwrap()
                    .ops()
                    .nth(1)
                    .unwrap()
                    .body
                    .to_vec(),
            )
            .unwrap()
        };
        let summary_b = {
            let r = maybe_decompress(
                &client_b
                    .send_frame(&build_walk_read_frame(7, 16, "/state/shared/summary"))
                    .await
                    .unwrap(),
            );
            String::from_utf8(
                FrameView::parse_and_validate(&r)
                    .unwrap()
                    .ops()
                    .nth(1)
                    .unwrap()
                    .body
                    .to_vec(),
            )
            .unwrap()
        };
        assert_eq!(summary_a, summary_b);
        assert_eq!(
            summary_a,
            "alpha=ready\nbeta=ready\nstatus=online\ntopic=Beta Proposal"
        );

        task_a.abort();
        task_b.abort();
    }
}
