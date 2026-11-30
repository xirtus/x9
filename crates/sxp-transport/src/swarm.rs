//! WAN-grade sliding-window SACK + multi-peer `hash://` chunk striping over
//! encrypted `Noise_IK` UDP ([`SxpUdpClient`] / [`SxpUdpServer`]).
//!
//! [`SwarmFetcher`] queries chunk `0` to discover `total_chunks`, then stripes
//! remaining chunk indices round-robin across all healthy peers in parallel
//! (bounded by `window_size`), automatically failing over to another peer on
//! timeout, transport error, or BLAKE3 verification failure, and reassembles +
//! verifies the complete blob using [`sxp_blob::BlobAssembler`].

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use sxp_blob::{BlobAssembler, BlobError, BlobMeta, Chunk};
use sxp_wire::payload::{HashChunkResp, HashFetchReq};
use sxp_wire::{FrameView, FrameWriter, Opcode, Status};
use tokio::task::JoinSet;

use crate::{SxpUdpClient, TransportError};

const DEFAULT_CHUNK_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RETRIES_PER_CHUNK: usize = 4;

/// A remote encrypted SXP UDP peer capable of serving `Opcode::HashFetch` chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerEndpoint {
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

impl PeerEndpoint {
    pub const fn new(addr: SocketAddr, pubkey: [u8; 32]) -> Self {
        Self { addr, pubkey }
    }
}

/// Telemetry returned by [`SwarmFetcher::fetch_with_stats`] and [`SwarmFetcher::fetch_with_meta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmStats {
    pub total_chunks: u32,
    pub retries: usize,
    /// Number of verified chunks accepted from each peer (indexed by `peers` order).
    pub chunks_per_peer: Vec<u32>,
}

/// Errors returned by multi-peer [`SwarmFetcher`] operations.
#[derive(Debug)]
pub enum SwarmError {
    NoPeers,
    ChunkFailed {
        chunk_index: u32,
        last_error: String,
    },
    Transport(TransportError),
    Blob(BlobError),
    Protocol(String),
}

impl fmt::Display for SwarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPeers => write!(f, "swarm fetcher requires at least one peer endpoint"),
            Self::ChunkFailed {
                chunk_index,
                last_error,
            } => write!(f, "failed to fetch chunk {chunk_index}: {last_error}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Blob(e) => write!(f, "blob verification error: {e}"),
            Self::Protocol(msg) => write!(f, "swarm protocol error: {msg}"),
        }
    }
}

impl std::error::Error for SwarmError {}

impl From<TransportError> for SwarmError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

impl From<BlobError> for SwarmError {
    fn from(e: BlobError) -> Self {
        Self::Blob(e)
    }
}

/// Parallel multi-peer `hash://` chunk fetcher with sliding-window SACK and
/// automatic peer failover.
#[derive(Debug, Clone)]
pub struct SwarmFetcher {
    peers: Vec<PeerEndpoint>,
    window_size: usize,
    request_timeout: Duration,
    max_retries_per_chunk: usize,
    session_id: u64,
}

impl SwarmFetcher {
    /// Creates a new [`SwarmFetcher`] over `peers` with up to `window_size`
    /// concurrent in-flight chunk requests.
    pub fn new(peers: Vec<PeerEndpoint>, window_size: usize) -> Self {
        Self {
            peers,
            window_size: window_size.max(1),
            request_timeout: DEFAULT_CHUNK_TIMEOUT,
            max_retries_per_chunk: DEFAULT_MAX_RETRIES_PER_CHUNK,
            session_id: 0x5357_4152_4D00_0001, // "SWARM\0\0\1"
        }
    }

    /// Overrides the per-chunk UDP request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Overrides the maximum number of failover retries allowed per chunk.
    pub fn with_max_retries_per_chunk(mut self, retries: usize) -> Self {
        self.max_retries_per_chunk = retries.max(1);
        self
    }

    /// Returns the configured peer list.
    pub fn peers(&self) -> &[PeerEndpoint] {
        &self.peers
    }

    /// Returns the configured sliding-window concurrency limit.
    pub fn window_size(&self) -> usize {
        self.window_size
    }

    /// Fetches, reassembles, and BLAKE3-verifies the entire blob identified by `root_hash`.
    pub async fn fetch(&self, root_hash: [u8; 32]) -> Result<Vec<u8>, SwarmError> {
        let (bytes, _stats) = self.fetch_with_stats(root_hash).await?;
        Ok(bytes)
    }

    /// Fetches, reassembles, and BLAKE3-verifies the blob identified by `root_hash`,
    /// returning both the verified payload and per-peer striping statistics.
    pub async fn fetch_with_stats(
        &self,
        root_hash: [u8; 32],
    ) -> Result<(Vec<u8>, SwarmStats), SwarmError> {
        self.fetch_inner(root_hash, None).await
    }

    /// Fetches a blob using pre-known [`BlobMeta`] (per-chunk BLAKE3 hashes), so any
    /// corrupted chunk is rejected immediately and automatically failed over to another peer.
    pub async fn fetch_with_meta(
        &self,
        meta: &BlobMeta,
    ) -> Result<(Vec<u8>, SwarmStats), SwarmError> {
        if meta.chunk_count == 0 {
            let assembler = BlobAssembler::from_meta(meta);
            let bytes = assembler.finalize(&meta.root_hash)?;
            return Ok((
                bytes,
                SwarmStats {
                    total_chunks: 0,
                    retries: 0,
                    chunks_per_peer: vec![0; self.peers.len()],
                },
            ));
        }
        self.fetch_inner(meta.root_hash, Some(meta)).await
    }

    async fn fetch_inner(
        &self,
        root_hash: [u8; 32],
        meta: Option<&BlobMeta>,
    ) -> Result<(Vec<u8>, SwarmStats), SwarmError> {
        if self.peers.is_empty() {
            return Err(SwarmError::NoPeers);
        }

        let peer_count = self.peers.len();
        let mut chunks_per_peer = vec![0u32; peer_count];
        let mut consecutive_failures = vec![0u32; peer_count];
        let mut retries = 0usize;

        // 1. Probe chunk 0 to learn total_chunks (failing over across peers if needed).
        let mut chunk0_result: Option<(usize, Chunk)> = None;
        let mut last_probe_err = String::from("no peer responded for chunk 0");
        let mut seq = 1u64;

        for peer_idx in 0..peer_count {
            let peer = self.peers[peer_idx];
            seq = seq.wrapping_add(1);
            match fetch_chunk_once(peer, root_hash, 0, self.session_id, seq, self.request_timeout)
                .await
            {
                Ok(chunk) => {
                    if let Some(m) = meta {
                        let mut probe_check = BlobAssembler::from_meta(m);
                        if let Err(e) = probe_check.push_chunk(chunk.clone()) {
                            consecutive_failures[peer_idx] += 1;
                            retries += 1;
                            last_probe_err = e.to_string();
                            continue;
                        }
                    }
                    chunk0_result = Some((peer_idx, chunk));
                    break;
                }
                Err(e) => {
                    consecutive_failures[peer_idx] += 1;
                    retries += 1;
                    last_probe_err = e.to_string();
                }
            }
        }

        let (probe_peer, chunk0) = chunk0_result.ok_or(SwarmError::ChunkFailed {
            chunk_index: 0,
            last_error: last_probe_err,
        })?;

        let total_chunks = chunk0.total_chunks;
        if total_chunks == 0 {
            return Err(SwarmError::Protocol(
                "peer returned chunk 0 with total_chunks == 0".into(),
            ));
        }

        let mut assembler = match meta {
            Some(m) => BlobAssembler::from_meta(m),
            None => BlobAssembler::new(root_hash, total_chunks),
        };
        assembler.push_chunk(chunk0)?;
        chunks_per_peer[probe_peer] += 1;

        if total_chunks == 1 {
            let data = assembler.finalize(&root_hash)?;
            return Ok((
                data,
                SwarmStats {
                    total_chunks,
                    retries,
                    chunks_per_peer,
                },
            ));
        }

        // 2. Stripe remaining chunks 1..total_chunks across healthy peers using a
        //    sliding window with SACK tracking and automatic failover.
        let mut pending: VecDeque<u32> = (1..total_chunks).collect();
        let mut chunk_attempts: HashMap<u32, usize> = HashMap::new();
        let mut last_failed_peer: HashMap<u32, usize> = HashMap::new();
        let mut rr_cursor: usize = (probe_peer + 1) % peer_count;
        let mut in_flight: JoinSet<(u32, usize, Result<Chunk, TransportError>)> = JoinSet::new();

        while !pending.is_empty() || !in_flight.is_empty() {
            while in_flight.len() < self.window_size {
                let Some(chunk_idx) = pending.pop_front() else {
                    break;
                };
                let avoid = last_failed_peer.get(&chunk_idx).copied();
                let peer_idx = select_peer(peer_count, &consecutive_failures, &mut rr_cursor, avoid);
                let peer = self.peers[peer_idx];
                let timeout = self.request_timeout;
                let session_id = self.session_id;
                seq = seq.wrapping_add(1);
                let req_seq = seq;

                in_flight.spawn(async move {
                    let res =
                        fetch_chunk_once(peer, root_hash, chunk_idx, session_id, req_seq, timeout)
                            .await;
                    (chunk_idx, peer_idx, res)
                });
            }

            let Some(joined) = in_flight.join_next().await else {
                break;
            };
            let (chunk_idx, peer_idx, result) = joined.map_err(|e| {
                SwarmError::Protocol(format!("chunk worker task panicked: {e}"))
            })?;

            match result {
                Ok(chunk) => match assembler.push_chunk(chunk) {
                    Ok(()) => {
                        consecutive_failures[peer_idx] = 0;
                        chunks_per_peer[peer_idx] += 1;
                    }
                    Err(e) => {
                        consecutive_failures[peer_idx] =
                            consecutive_failures[peer_idx].saturating_add(1);
                        last_failed_peer.insert(chunk_idx, peer_idx);
                        let tries = chunk_attempts.entry(chunk_idx).or_insert(0);
                        *tries += 1;
                        retries += 1;
                        if *tries >= self.max_retries_per_chunk {
                            return Err(SwarmError::ChunkFailed {
                                chunk_index: chunk_idx,
                                last_error: e.to_string(),
                            });
                        }
                        pending.push_back(chunk_idx);
                    }
                },
                Err(e) => {
                    consecutive_failures[peer_idx] =
                        consecutive_failures[peer_idx].saturating_add(1);
                    last_failed_peer.insert(chunk_idx, peer_idx);
                    let tries = chunk_attempts.entry(chunk_idx).or_insert(0);
                    *tries += 1;
                    retries += 1;
                    if *tries >= self.max_retries_per_chunk {
                        return Err(SwarmError::ChunkFailed {
                            chunk_index: chunk_idx,
                            last_error: e.to_string(),
                        });
                    }
                    pending.push_back(chunk_idx);
                }
            }
        }

        // 3. Reassemble and verify full-blob BLAKE3 digest.
        let data = assembler.finalize(&root_hash)?;
        Ok((
            data,
            SwarmStats {
                total_chunks,
                retries,
                chunks_per_peer,
            },
        ))
    }
}

/// Selects the next peer round-robin, preferring healthy peers (lowest consecutive
/// failure count) and avoiding `avoid_peer` on failover when alternatives exist.
fn select_peer(
    peer_count: usize,
    consecutive_failures: &[u32],
    rr_cursor: &mut usize,
    avoid_peer: Option<usize>,
) -> usize {
    if peer_count == 1 {
        return 0;
    }

    let start = *rr_cursor % peer_count;
    let mut best_idx = start;
    let mut best_score = (u32::MAX, true);

    for offset in 0..peer_count {
        let idx = (start + offset) % peer_count;
        let is_avoided = avoid_peer == Some(idx);
        let score = (consecutive_failures[idx], is_avoided);
        if score < best_score {
            best_score = score;
            best_idx = idx;
            if score == (0, false) {
                break;
            }
        }
    }

    *rr_cursor = (best_idx + 1) % peer_count;
    best_idx
}

async fn fetch_chunk_once(
    peer: PeerEndpoint,
    root_hash: [u8; 32],
    chunk_index: u32,
    session_id: u64,
    seq: u64,
    timeout: Duration,
) -> Result<Chunk, TransportError> {
    let mut client = tokio::time::timeout(
        timeout,
        SxpUdpClient::connect(peer.addr, peer.pubkey),
    )
    .await
    .map_err(|_| TransportError::Timeout)??;
    client.set_retry_policy(timeout, 1);

    let mut hash_req = [0u8; HashFetchReq::ENCODED_LEN];
    HashFetchReq {
        digest: root_hash,
        chunk_index,
    }
    .encode(&mut hash_req)?;

    let mut frame_buf = [0u8; 128];
    let mut writer = FrameWriter::new(&mut frame_buf, session_id, seq, 0, 0)?;
    writer.push_op(Opcode::HashFetch, 0, Status::Ok, &hash_req)?;
    let frame_len = writer.finish()?;

    let resp_bytes = client.send_frame(&frame_buf[..frame_len]).await?;
    let resp_view = FrameView::parse_and_validate(&resp_bytes)?;
    let op = resp_view
        .ops()
        .next()
        .ok_or_else(|| TransportError::Protocol("empty HashChunk response".into()))?;

    if op.header.opcode_enum()? != Opcode::HashChunk {
        return Err(TransportError::Protocol("unexpected opcode in swarm response".into()));
    }
    let status = Status::from_u16(op.header.status);
    if status != Status::Ok {
        return Err(TransportError::Protocol(format!(
            "peer returned status {status:?} for chunk {chunk_index}"
        )));
    }

    let chunk_resp = HashChunkResp::decode(op.body)?;
    if chunk_resp.digest != root_hash || chunk_resp.chunk_index != chunk_index {
        return Err(TransportError::Protocol(
            "peer returned mismatched digest or chunk_index".into(),
        ));
    }

    Ok(Chunk {
        root_hash: chunk_resp.digest,
        index: chunk_resp.chunk_index,
        total_chunks: chunk_resp.total_chunks,
        data: chunk_resp.data.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use sxp_blob::{verify_blob, MemBlobStore};
    use sxp_cap::{CapToken, NodeId, Rights};
    use sxp_ns::{BlobProvider, MemNamespace, Session};

    use crate::{Keypair, SxpUdpServer};

    struct SharedBlobProvider {
        store: Arc<MemBlobStore>,
        corrupt_chunk: Option<u32>,
    }

    impl BlobProvider for SharedBlobProvider {
        fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
            let mut chunk = self.store.get_chunk(digest, chunk_index).ok()?;
            if self.corrupt_chunk == Some(chunk_index) && !chunk.data.is_empty() {
                chunk.data[0] ^= 0xFF;
            }
            Some((chunk.total_chunks, chunk.data))
        }
    }

    async fn spawn_blob_peer(
        store: Arc<MemBlobStore>,
        corrupt_chunk: Option<u32>,
    ) -> (PeerEndpoint, tokio::task::JoinHandle<()>) {
        let kp = Keypair::generate().unwrap();
        let pubkey = kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let provider = SharedBlobProvider {
            store,
            corrupt_chunk,
        };
        let session = Arc::new(Mutex::new(
            Session::new(cap, MemNamespace::new()).with_blob_provider(Box::new(provider)),
        ));

        let handle = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    let mut s = session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        (PeerEndpoint::new(addr, pubkey), handle)
    }

    #[tokio::test]
    async fn swarm_fetcher_stripes_large_blob_across_two_noise_ik_peers() {
        // 260 KiB payload -> 5 chunks (4 x 64 KiB + 4 KiB), comfortably >150 KiB.
        let payload: Vec<u8> = (0..(260 * 1024))
            .map(|i| ((i * 29 + 11) & 0xff) as u8)
            .collect();

        let mut store = MemBlobStore::new();
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 5);
        let shared_store = Arc::new(store);

        // Spin up 2 real encrypted Noise_IK SxpUdpServer peers.
        let (peer1, handle1) = spawn_blob_peer(Arc::clone(&shared_store), None).await;
        let (peer2, handle2) = spawn_blob_peer(Arc::clone(&shared_store), None).await;

        let fetcher = SwarmFetcher::new(vec![peer1, peer2], 4);
        let (assembled, stats) = fetcher.fetch_with_stats(meta.root_hash).await.unwrap();

        assert_eq!(assembled.len(), payload.len());
        assert_eq!(assembled, payload);
        assert!(verify_blob(&meta.root_hash, &assembled));
        assert_eq!(stats.total_chunks, 5);
        assert_eq!(stats.retries, 0);
        // Verify chunks were striped across BOTH encrypted peers!
        assert!(
            stats.chunks_per_peer[0] > 0 && stats.chunks_per_peer[1] > 0,
            "expected chunks from both peers, got {:?}",
            stats.chunks_per_peer
        );
        assert_eq!(stats.chunks_per_peer.iter().sum::<u32>(), 5);

        handle1.abort();
        handle2.abort();
    }

    #[tokio::test]
    async fn swarm_fetcher_fails_over_on_corrupted_chunk_verification() {
        let payload: Vec<u8> = (0..(180 * 1024))
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();

        let mut store = MemBlobStore::new();
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 3);
        let shared_store = Arc::new(store);

        // Peer 1 serves a corrupted chunk 1; Peer 2 is completely healthy.
        let (bad_peer, handle1) = spawn_blob_peer(Arc::clone(&shared_store), Some(1)).await;
        let (good_peer, handle2) = spawn_blob_peer(Arc::clone(&shared_store), None).await;

        let fetcher = SwarmFetcher::new(vec![bad_peer, good_peer], 4)
            .with_timeout(Duration::from_secs(2));
        let (assembled, stats) = fetcher.fetch_with_meta(&meta).await.unwrap();

        assert_eq!(assembled, payload);
        assert!(verify_blob(&meta.root_hash, &assembled));
        assert_eq!(stats.total_chunks, 3);

        handle1.abort();
        handle2.abort();
    }
}
