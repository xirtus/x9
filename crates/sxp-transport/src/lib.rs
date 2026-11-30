//! Encrypted UDP + `Noise_IK_25519_ChaChaPoly_BLAKE2s` transport for SXP.
//!
//! Provides a lightweight, authenticated, end-to-end encrypted datagram transport
//! with transparent fragmentation so large SXP frames (including 64 KiB
//! `HashChunk` responses) traverse UDP cleanly even on macOS's 9216-byte default
//! `net.inet.udp.maxdgram` limit.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use snow::StatelessTransportState;
use sxp_blob::{BlobAssembler, Chunk};
use sxp_wire::payload::{HashChunkResp, HashFetchReq};
use sxp_wire::{FrameView, FrameWriter, Opcode, Status, WireError, FRAME_HEADER_LEN};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinSet;

pub mod discovery;
pub mod gossip;
pub mod nat;
pub mod onion;
pub mod ratelimit;
pub mod swarm;

/// Noise protocol pattern used by SXP UDP transport.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Maximum plaintext bytes per UDP fragment supported by the receive buffer (Linux loopback MTU).
const MAX_FRAG_PLAINTEXT_CAP: usize = 56_000;
/// Noise AEAD tag overhead (ChaCha20-Poly1305 = 16 bytes).
const NOISE_TAG_LEN: usize = 16;
/// Header length for `TAG_DATA`: `[tag:1][msg_id:4][frag_idx:2][frag_total:2][nonce:8]`.
const DATA_HEADER_LEN: usize = 17;
/// Maximum UDP datagram receive buffer size (accommodates up to 56 KiB Linux loopback fragments).
const MAX_DATAGRAM_LEN: usize = DATA_HEADER_LEN + MAX_FRAG_PLAINTEXT_CAP + NOISE_TAG_LEN + 64;
/// Maximum SXP response buffer size (320 KiB, accommodates up to 4 batched 64 KiB `HashChunk` ops + headers/compression).
const MAX_FRAME_LEN: usize = 320 * 1024;
/// Maximum number of `HashFetch` ops packed into a single compound `SXP9` request frame.
const MAX_HASH_FETCH_BATCH: usize = 4;
/// Default maximum number of reusable buffers retained by [`BufferPool`].
const DEFAULT_BUFFER_POOL_CAP: usize = 64;

const TAG_HANDSHAKE_INIT: u8 = 0x01;
const TAG_HANDSHAKE_RESP: u8 = 0x02;
const TAG_DATA: u8 = 0x03;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RETRIES: usize = 3;
const PUSH_CHANNEL_CAPACITY: usize = 256;

const MIN_RTO_MS: f64 = 40.0;
const MAX_RTO_MS: f64 = 2000.0;
const INITIAL_SRTT_MS: f64 = 100.0;
const INITIAL_RTTVAR_MS: f64 = 50.0;

static NEXT_FETCH_SEQ: AtomicU64 = AtomicU64::new(0x4841_5348_0000_0001);

/// Thread-safe reusable byte-buffer pool for minimizing per-datagram heap allocations
/// on UDP RX/TX hot paths.
#[derive(Clone, Debug)]
pub struct BufferPool {
    buffers: Arc<Mutex<Vec<Vec<u8>>>>,
    max_buffers: usize,
}

impl Default for BufferPool {
    fn default() -> Self {
        Self::new(DEFAULT_BUFFER_POOL_CAP)
    }
}

impl BufferPool {
    /// Create a new [`BufferPool`] retaining at most `max_buffers` pooled buffers.
    pub fn new(max_buffers: usize) -> Self {
        Self {
            buffers: Arc::new(Mutex::new(Vec::with_capacity(max_buffers.min(64)))),
            max_buffers,
        }
    }

    /// Acquire a cleared buffer with at least `min_cap` bytes of capacity.
    ///
    /// Reuses the best-fitting pooled buffer when available to avoid heap allocations.
    pub fn acquire(&self, min_cap: usize) -> Vec<u8> {
        let mut pool = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((best_idx, _)) = pool
            .iter()
            .enumerate()
            .filter(|(_, b)| b.capacity() >= min_cap)
            .min_by_key(|(_, b)| b.capacity())
        {
            let mut buf = pool.swap_remove(best_idx);
            buf.clear();
            return buf;
        }
        drop(pool);
        Vec::with_capacity(min_cap)
    }

    /// Return `buf` to the pool for reuse, dropping it if the pool is already at capacity.
    pub fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || self.max_buffers == 0 {
            return;
        }
        buf.clear();
        let mut pool = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < self.max_buffers {
            pool.push(buf);
        }
    }

    /// Return the number of buffers currently cached in the pool.
    pub fn len(&self) -> usize {
        self.buffers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Return `true` if no buffers are currently cached in the pool.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the maximum number of buffers this pool will retain.
    pub fn max_buffers(&self) -> usize {
        self.max_buffers
    }
}

struct PooledBuf<'a> {
    pool: &'a BufferPool,
    buf: Vec<u8>,
}

impl<'a> PooledBuf<'a> {
    fn acquire(pool: &'a BufferPool, len: usize) -> Self {
        let mut buf = pool.acquire(len);
        buf.resize(len, 0);
        Self { pool, buf }
    }
}

impl Drop for PooledBuf<'_> {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        self.pool.release(buf);
    }
}

/// Adaptive UDP fragmentation MTU profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MtuProfile {
    /// Safe across the public internet, WireGuard tunnels, and PPPoE (`1_200` byte max fragment payload).
    Wan = 0,
    /// Fast LAN / macOS jumbo datagrams (`8_400` byte max fragment payload).
    Lan = 1,
    /// Loopback interface (`8_400` bytes on macOS/BSD to respect 9216-byte `net.inet.udp.maxdgram`,
    /// `56_000` bytes on Linux to minimize 64 KiB chunk fragmentation).
    Loopback = 2,
}

impl MtuProfile {
    /// Return the maximum plaintext payload bytes per UDP fragment for this profile.
    pub const fn max_frag_payload(self) -> usize {
        match self {
            Self::Wan => 1_200,
            Self::Lan => 8_400,
            Self::Loopback => {
                #[cfg(target_os = "linux")]
                {
                    56_000
                }
                #[cfg(not(target_os = "linux"))]
                {
                    8_400
                }
            }
        }
    }

    /// Auto-select an [`MtuProfile`] for `remote_addr`:
    /// - [`MtuProfile::Loopback`] when `remote_addr.ip().is_loopback()`
    /// - [`MtuProfile::Lan`] for RFC1918 private IPv4, link-local, or IPv6 ULA addresses
    /// - [`MtuProfile::Wan`] otherwise
    pub fn for_addr(remote_addr: SocketAddr) -> Self {
        let ip = remote_addr.ip();
        if ip.is_loopback() {
            return Self::Loopback;
        }
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_private() || v4.is_link_local() {
                    Self::Lan
                } else {
                    Self::Wan
                }
            }
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                    Self::Lan
                } else {
                    Self::Wan
                }
            }
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Wan,
            1 => Self::Lan,
            _ => Self::Loopback,
        }
    }
}

/// Reusable session resumption ticket for fast `Noise_IK` reconnect with pre-seeded SRTT.
#[derive(Debug, Clone)]
pub struct SessionTicket {
    pub remote_addr: SocketAddr,
    pub remote_pubkey: [u8; 32],
    pub local_keypair: Keypair,
    pub srtt_ms: f64,
}

/// WireGuard / RFC 6479 style O(1), zero-allocation 64-bit sliding anti-replay window.
///
/// Tracks the highest authenticated nonce seen (`last_seq`) and a 64-bit bitmap of
/// received nonces in `[last_seq.saturating_sub(63), last_seq]`. Rejects duplicates
/// and packets older than the 64-packet window while allowing out-of-order UDP delivery.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    last_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Create a fresh, empty 64-bit sliding replay window.
    pub const fn new() -> Self {
        Self {
            last_seq: 0,
            bitmap: 0,
        }
    }

    /// Return `true` if `nonce` would be accepted without mutating window state.
    ///
    /// Use this before AEAD decryption to drop replayed/stale packets cheaply while
    /// preventing unauthenticated datagrams from advancing the window.
    #[inline]
    pub const fn would_accept(&self, nonce: u64) -> bool {
        if nonce > self.last_seq {
            return true;
        }
        let diff = self.last_seq - nonce;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// Validate `nonce` against the 64-bit sliding window and mark it as seen.
    ///
    /// Returns `true` if `nonce` is fresh (in-order or out-of-order within 64 packets),
    /// or `false` if it is a duplicate or older than `last_seq.saturating_sub(63)`.
    #[inline]
    pub fn check_and_update(&mut self, nonce: u64) -> bool {
        if nonce > self.last_seq {
            let shift = nonce - self.last_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.last_seq = nonce;
            true
        } else {
            let diff = self.last_seq - nonce;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

/// Jacobson/Karels (RFC 6298) EWMA round-trip time estimator.
///
/// Tracks smoothed RTT (`srtt`) and RTT variance (`rttvar`) and computes an adaptive
/// retransmission timeout `rto = clamp(srtt + 4 * rttvar, 40ms, 2000ms)`.
#[derive(Debug, Clone)]
pub struct RttEstimator {
    initialized: bool,
    srtt_ms: f64,
    rttvar_ms: f64,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RttEstimator {
    /// Create an uninitialized RTT estimator with conservative defaults.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            srtt_ms: INITIAL_SRTT_MS,
            rttvar_ms: INITIAL_RTTVAR_MS,
        }
    }

    /// Create an initialized RTT estimator pre-seeded from a cached session ticket's SRTT.
    pub fn with_seed_ms(srtt_ms: f64) -> Self {
        let clamped = if srtt_ms.is_finite() && srtt_ms >= 0.0 {
            srtt_ms
        } else {
            INITIAL_SRTT_MS
        };
        Self {
            initialized: true,
            srtt_ms: clamped,
            rttvar_ms: (clamped * 0.25).max(1.0),
        }
    }

    /// Record a new RTT measurement sample (RFC 6298: alpha = 1/8, beta = 1/4).
    pub fn update(&mut self, sample: Duration) {
        let r = sample.as_secs_f64() * 1000.0;
        if !self.initialized {
            self.srtt_ms = r;
            self.rttvar_ms = r * 0.5;
            self.initialized = true;
        } else {
            let err = (self.srtt_ms - r).abs();
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * r;
        }
    }

    /// Return the current smoothed RTT in milliseconds.
    pub fn srtt_ms(&self) -> f64 {
        self.srtt_ms
    }

    /// Return the current smoothed RTT as a [`Duration`].
    pub fn srtt(&self) -> Duration {
        Duration::from_secs_f64((self.srtt_ms / 1000.0).max(0.0))
    }

    /// Return the current RTT variance as a [`Duration`].
    pub fn rttvar(&self) -> Duration {
        Duration::from_secs_f64((self.rttvar_ms / 1000.0).max(0.0))
    }

    /// Compute the adaptive retransmission timeout:
    /// `clamp(srtt + 4 * rttvar, 40ms, 2000ms)`.
    pub fn rto(&self) -> Duration {
        let rto_ms = (self.srtt_ms + 4.0 * self.rttvar_ms).clamp(MIN_RTO_MS, MAX_RTO_MS);
        Duration::from_secs_f64(rto_ms / 1000.0)
    }
}

/// Additive Increase / Multiplicative Decrease (AIMD) congestion window controller
/// with slow start for parallel `hash://` swarm chunk fetching.
#[derive(Debug, Clone)]
pub struct CongestionController {
    cwnd: f64,
    min_cwnd: usize,
    max_cwnd: usize,
    ssthresh: f64,
}

impl Default for CongestionController {
    fn default() -> Self {
        Self::new(2, 32)
    }
}

impl CongestionController {
    /// Create a new AIMD [`CongestionController`] bounded by `[min_cwnd, max_cwnd]`.
    pub fn new(min_cwnd: usize, max_cwnd: usize) -> Self {
        let min_cwnd = min_cwnd.max(1);
        let max_cwnd = max_cwnd.max(min_cwnd);
        Self {
            cwnd: min_cwnd as f64,
            min_cwnd,
            max_cwnd,
            ssthresh: max_cwnd as f64,
        }
    }

    /// Record a successful chunk ACK:
    /// - Slow start (`cwnd < ssthresh`): `cwnd += 1.0`
    /// - Congestion avoidance (`cwnd >= ssthresh`): `cwnd += 1.0 / cwnd`
    /// Clamps `cwnd` to `[min_cwnd, max_cwnd]`.
    pub fn on_ack(&mut self) {
        if self.cwnd < self.ssthresh {
            self.cwnd += 1.0;
        } else {
            self.cwnd += 1.0 / self.cwnd.max(1.0);
        }
        self.cwnd = self.cwnd.clamp(self.min_cwnd as f64, self.max_cwnd as f64);
    }

    /// Record a packet loss / retry / timeout:
    /// `ssthresh = (cwnd / 2.0).max(min_cwnd as f64); cwnd = ssthresh;`.
    pub fn on_loss(&mut self) {
        self.ssthresh = (self.cwnd / 2.0).max(self.min_cwnd as f64);
        self.cwnd = self.ssthresh;
    }

    /// Return the current integer concurrency window clamped to `[min_cwnd, max_cwnd]`.
    pub fn window(&self) -> usize {
        (self.cwnd.floor() as usize).clamp(self.min_cwnd, self.max_cwnd)
    }

    /// Return the current fractional congestion window.
    pub fn cwnd(&self) -> f64 {
        self.cwnd
    }

    /// Return the current slow-start threshold.
    pub fn ssthresh(&self) -> f64 {
        self.ssthresh
    }
}

/// Errors returned by SXP encrypted UDP transport operations.
#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Noise(String),
    Wire(WireError),
    Timeout,
    Protocol(String),
    InvalidKey,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Noise(msg) => write!(f, "Noise error: {msg}"),
            Self::Wire(e) => write!(f, "Wire error: {e:?}"),
            Self::Timeout => write!(f, "UDP transport request timed out"),
            Self::Protocol(msg) => write!(f, "Transport protocol error: {msg}"),
            Self::InvalidKey => write!(f, "Invalid Noise X25519 key"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<snow::Error> for TransportError {
    fn from(e: snow::Error) -> Self {
        Self::Noise(e.to_string())
    }
}

impl From<WireError> for TransportError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

/// Static X25519 keypair for `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
#[derive(Clone)]
pub struct Keypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &encode_hex(&self.public))
            .finish_non_exhaustive()
    }
}

impl Keypair {
    /// Generate a fresh X25519 Noise static keypair.
    pub fn generate() -> Result<Self, TransportError> {
        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let kp = builder.generate_keypair()?;
        if kp.private.len() != 32 || kp.public.len() != 32 {
            return Err(TransportError::InvalidKey);
        }
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&kp.private);
        public.copy_from_slice(&kp.public);
        Ok(Self { private, public })
    }

    /// Construct a keypair from raw 32-byte private and public key arrays.
    pub fn from_bytes(private: [u8; 32], public: [u8; 32]) -> Self {
        Self { private, public }
    }

    /// Serialize keypair as 64 bytes (`[private: 32][public: 32]`).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.private);
        out[32..64].copy_from_slice(&self.public);
        out
    }

    /// Deserialize keypair from a 64-byte slice (`[private: 32][public: 32]`).
    pub fn from_slice(src: &[u8]) -> Result<Self, TransportError> {
        if src.len() != 64 {
            return Err(TransportError::InvalidKey);
        }
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&src[0..32]);
        public.copy_from_slice(&src[32..64]);
        Ok(Self { private, public })
    }

    /// Encode the 32-byte static public key as 64 lowercase hex characters.
    pub fn public_hex(&self) -> String {
        encode_hex(&self.public)
    }
}

/// Encode raw bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 64-character hex string into a 32-byte X25519 public key.
pub fn parse_pubkey_hex(hex: &str) -> Result<[u8; 32], TransportError> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(TransportError::InvalidKey);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or(TransportError::InvalidKey)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(TransportError::InvalidKey)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct PartialMessage {
    total: u16,
    received: u16,
    frags: Vec<Option<Vec<u8>>>,
}

impl PartialMessage {
    fn new(total: u16) -> Self {
        Self {
            total,
            received: 0,
            frags: vec![None; total as usize],
        }
    }

    fn insert(&mut self, idx: u16, data: Vec<u8>, pool: &BufferPool) -> Option<Vec<u8>> {
        let i = idx as usize;
        if i >= self.frags.len() {
            pool.release(data);
            return None;
        }
        if self.frags[i].is_none() {
            self.frags[i] = Some(data);
            self.received += 1;
        } else {
            pool.release(data);
        }
        if self.received == self.total {
            let total_len: usize = self
                .frags
                .iter()
                .map(|f| f.as_ref().map_or(0, Vec::len))
                .sum();
            let mut out = pool.acquire(total_len);
            for frag in &mut self.frags {
                if let Some(bytes) = frag.take() {
                    out.extend_from_slice(&bytes);
                    pool.release(bytes);
                }
            }
            Some(out)
        } else {
            None
        }
    }

    fn release_all(&mut self, pool: &BufferPool) {
        for frag in &mut self.frags {
            if let Some(bytes) = frag.take() {
                pool.release(bytes);
            }
        }
    }
}

fn clear_partials(partials: &mut HashMap<u32, PartialMessage>, pool: &BufferPool) {
    for (_, mut pm) in partials.drain() {
        pm.release_all(pool);
    }
}

fn extract_frame_seq(frame: &[u8]) -> Result<u64, TransportError> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(TransportError::Wire(WireError::BufferTooSmall));
    }
    Ok(u64::from_le_bytes([
        frame[24], frame[25], frame[26], frame[27], frame[28], frame[29], frame[30], frame[31],
    ]))
}

#[allow(clippy::too_many_arguments)]
async fn send_fragmented(
    socket: &UdpSocket,
    target: Option<SocketAddr>,
    transport: &StatelessTransportState,
    msg_id: u32,
    next_nonce: &AtomicU64,
    frame: &[u8],
    max_frag_payload: usize,
    pool: &BufferPool,
) -> Result<(), TransportError> {
    let max_frag = max_frag_payload.clamp(512, MAX_FRAG_PLAINTEXT_CAP);
    let frag_count = if frame.is_empty() {
        1usize
    } else {
        frame.len().div_ceil(max_frag)
    };
    let frag_total = u16::try_from(frag_count)
        .map_err(|_| TransportError::Protocol("frame exceeds max fragment count".into()))?;

    let mut pkt = PooledBuf::acquire(pool, DATA_HEADER_LEN + max_frag + NOISE_TAG_LEN);
    for idx in 0..frag_count {
        let chunk: &[u8] = if frame.is_empty() {
            &[]
        } else {
            let start = idx * max_frag;
            let end = (start + max_frag).min(frame.len());
            &frame[start..end]
        };
        let nonce = next_nonce.fetch_add(1, Ordering::Relaxed);

        let ct_len = transport.write_message(nonce, chunk, &mut pkt.buf[DATA_HEADER_LEN..])?;
        pkt.buf[0] = TAG_DATA;
        pkt.buf[1..5].copy_from_slice(&msg_id.to_le_bytes());
        pkt.buf[5..7].copy_from_slice(&(idx as u16).to_le_bytes());
        pkt.buf[7..9].copy_from_slice(&frag_total.to_le_bytes());
        pkt.buf[9..17].copy_from_slice(&nonce.to_le_bytes());

        let total_pkt_len = DATA_HEADER_LEN + ct_len;
        match target {
            Some(addr) => {
                socket.send_to(&pkt.buf[..total_pkt_len], addr).await?;
            }
            None => {
                socket.send(&pkt.buf[..total_pkt_len]).await?;
            }
        }
    }
    Ok(())
}

fn decrypt_fragment(
    transport: &StatelessTransportState,
    replay: &mut ReplayWindow,
    pkt: &[u8],
    pool: &BufferPool,
) -> Result<(u32, u16, u16, Vec<u8>), TransportError> {
    if pkt.len() < DATA_HEADER_LEN + NOISE_TAG_LEN || pkt[0] != TAG_DATA {
        return Err(TransportError::Protocol("truncated or invalid data packet".into()));
    }
    let msg_id = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let frag_idx = u16::from_le_bytes([pkt[5], pkt[6]]);
    let frag_total = u16::from_le_bytes([pkt[7], pkt[8]]);
    if frag_total == 0 || frag_idx >= frag_total {
        return Err(TransportError::Protocol("invalid fragment header".into()));
    }
    let nonce = u64::from_le_bytes([
        pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15], pkt[16],
    ]);
    // Fast-reject replayed or stale nonces before AEAD decryption without mutating state.
    if !replay.would_accept(nonce) {
        return Err(TransportError::Protocol("replayed or stale nonce".into()));
    }
    let ciphertext = &pkt[DATA_HEADER_LEN..];
    let mut plaintext = pool.acquire(ciphertext.len());
    plaintext.resize(ciphertext.len(), 0);
    let pt_len = match transport.read_message(nonce, ciphertext, &mut plaintext) {
        Ok(len) => len,
        Err(e) => {
            pool.release(plaintext);
            return Err(e.into());
        }
    };
    // Only advance the anti-replay window after Noise AEAD authentication succeeds.
    if !replay.check_and_update(nonce) {
        pool.release(plaintext);
        return Err(TransportError::Protocol("replayed or stale nonce".into()));
    }
    plaintext.truncate(pt_len);
    Ok((msg_id, frag_idx, frag_total, plaintext))
}

#[derive(Clone)]
struct PeerTx {
    transport: Arc<StatelessTransportState>,
    next_send_nonce: Arc<AtomicU64>,
    next_msg_id: Arc<AtomicU32>,
}

struct PeerSession {
    tx: PeerTx,
    replay: ReplayWindow,
    partial: HashMap<u32, PartialMessage>,
}

/// Cloneable handle for pushing unsolicited `FLAG_STREAM_PUSH` (`StreamData`) frames
/// from [`SxpUdpServer`] to connected Noise_IK UDP peers with zero polling.
#[derive(Clone)]
pub struct PushHandle {
    socket: Arc<UdpSocket>,
    peers: Arc<Mutex<HashMap<SocketAddr, PeerTx>>>,
    pool: BufferPool,
}

/// Alias for [`PushHandle`].
pub type ServerPushHandle = PushHandle;

impl PushHandle {
    /// Return the addresses of all currently authenticated UDP peers.
    pub fn connected_peers(&self) -> Vec<SocketAddr> {
        let map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        map.keys().copied().collect()
    }

    /// Encrypt, fragment, and push an SXP frame (e.g. `FLAG_STREAM_PUSH` + `StreamData`)
    /// directly to `peer` using its live `Noise_IK` session state.
    pub async fn push_to(&self, peer: SocketAddr, frame: &[u8]) -> Result<(), TransportError> {
        let peer_tx = {
            let map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&peer).cloned()
        }
        .ok_or_else(|| TransportError::Protocol(format!("unknown or disconnected peer {peer}")))?;

        let msg_id = peer_tx.next_msg_id.fetch_add(1, Ordering::Relaxed);
        let max_frag = MtuProfile::for_addr(peer).max_frag_payload();
        send_fragmented(
            &self.socket,
            Some(peer),
            &peer_tx.transport,
            msg_id,
            &peer_tx.next_send_nonce,
            frame,
            max_frag,
            &self.pool,
        )
        .await
    }

    /// Broadcast an encrypted SXP push frame to all connected peers.
    /// Returns the number of peers to which the frame was successfully transmitted.
    pub async fn broadcast_push(&self, frame: &[u8]) -> usize {
        let snapshot: Vec<(SocketAddr, PeerTx)> = {
            let map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(&addr, tx)| (addr, tx.clone())).collect()
        };
        let mut delivered = 0usize;
        for (addr, peer_tx) in snapshot {
            let msg_id = peer_tx.next_msg_id.fetch_add(1, Ordering::Relaxed);
            let max_frag = MtuProfile::for_addr(addr).max_frag_payload();
            if send_fragmented(
                &self.socket,
                Some(addr),
                &peer_tx.transport,
                msg_id,
                &peer_tx.next_send_nonce,
                frame,
                max_frag,
                &self.pool,
            )
            .await
            .is_ok()
            {
                delivered += 1;
            }
        }
        delivered
    }
}

/// Maximum number of active onion return-route entries tracked per [`SxpUdpServer`].
const MAX_ONION_ROUTES: usize = 4096;

/// Maximum number of active NAT rendezvous peer registrations tracked per [`SxpUdpServer`].
const MAX_RENDEZVOUS_PEERS: usize = 4096;

/// Encrypted UDP + `Noise_IK` server for SXP frames.
pub struct SxpUdpServer {
    socket: Arc<UdpSocket>,
    keypair: Keypair,
    peer_registry: Arc<Mutex<HashMap<SocketAddr, PeerTx>>>,
    pool: BufferPool,
    signing_key: Option<Arc<ed25519_dalek::SigningKey>>,
    rate_limiter: Option<ratelimit::RateLimiter>,
}

impl SxpUdpServer {
    /// Bind a UDP socket on `addr` using the provided Noise static [`Keypair`].
    pub async fn bind(addr: &str, keypair: Keypair) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self::from_socket(socket, keypair))
    }

    /// Wrap an already-bound [`UdpSocket`] (for example, after NAT rendezvous and
    /// [`nat::hole_punch_burst`]) as an encrypted [`SxpUdpServer`].
    pub fn from_socket(socket: UdpSocket, keypair: Keypair) -> Self {
        Self {
            socket: Arc::new(socket),
            keypair,
            peer_registry: Arc::new(Mutex::new(HashMap::new())),
            pool: BufferPool::default(),
            signing_key: None,
            rate_limiter: None,
        }
    }

    /// Attach an Ed25519 [`ed25519_dalek::SigningKey`] so this server automatically
    /// responds to authenticated `X9NP` STUN reflexive-address queries on the same UDP socket.
    pub fn with_signing_key(mut self, key: ed25519_dalek::SigningKey) -> Self {
        self.signing_key = Some(Arc::new(key));
        self
    }

    /// Attach a per-IP token-bucket [`ratelimit::RateLimiter`] to drop flood packets
    /// immediately after `recv_from`, before any Noise cryptography or heap allocation.
    pub fn with_rate_limiter(mut self, limiter: ratelimit::RateLimiter) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Return the local bound UDP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.socket.local_addr()?)
    }

    /// Return this server's 32-byte Noise X25519 static public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.keypair.public
    }

    /// Return a cloneable [`PushHandle`] for pushing unsolicited `FLAG_STREAM_PUSH`
    /// frames to connected peers over encrypted UDP.
    pub fn push_handle(&self) -> PushHandle {
        PushHandle {
            socket: Arc::clone(&self.socket),
            peers: Arc::clone(&self.peer_registry),
            pool: self.pool.clone(),
        }
    }

    /// Run the server loop: perform `Noise_IK` handshakes per peer, decrypt incoming
    /// SXP binary frames with anti-replay protection, dispatch them concurrently to
    /// `handler`, and send encrypted responses back without blocking other peers or
    /// in-flight requests.
    pub async fn serve<F>(&self, handler: F) -> Result<(), TransportError>
    where
        F: Fn(&[u8], &mut [u8]) -> Result<usize, WireError> + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let mut peers: HashMap<SocketAddr, PeerSession> = HashMap::new();
        let onion_routes: Arc<Mutex<HashMap<u64, SocketAddr>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let rendezvous_peers: Arc<Mutex<HashMap<[u8; 32], (SocketAddr, u64)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut rx_buf = PooledBuf::acquire(&self.pool, MAX_DATAGRAM_LEN);
        let mut hs_payload = [0u8; 256];
        let mut hs_resp = [0u8; 256];

        loop {
            let (n, peer_addr) = self.socket.recv_from(&mut rx_buf.buf).await?;
            if n == 0 {
                continue;
            }
            if let Some(ref limiter) = self.rate_limiter {
                if !limiter.allow(peer_addr.ip()) {
                    continue;
                }
            }
            let pkt = &rx_buf.buf[..n];

            // Multiplex special 4-byte magic datagrams (STUN/NAT rendezvous + Noise_N Onion routing)
            // on the same UDP socket with zero extra ports.
            if pkt.len() >= 4 {
                if pkt[..4] == nat::NAT_MAGIC {
                    if let (Some(nonce), Some(key)) =
                        (nat::decode_stun_request(pkt), self.signing_key.as_ref())
                    {
                        let now_secs = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let resp = nat::build_signed_stun_response(nonce, peer_addr, key, now_secs);
                        let wire = nat::encode_stun_response(&resp);
                        let sock = Arc::clone(&self.socket);
                        tokio::spawn(async move {
                            let _ = sock.send_to(&wire, peer_addr).await;
                        });
                    } else if let Some(req) = nat::decode_punch_rendezvous(pkt) {
                        let target_entry = {
                            let mut map = rendezvous_peers
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if map.len() >= MAX_RENDEZVOUS_PEERS
                                && !map.contains_key(&req.requester_node_id)
                            {
                                map.clear();
                            }
                            map.insert(req.requester_node_id, (peer_addr, req.nonce));
                            if req.requester_node_id != req.target_node_id {
                                map.get(&req.target_node_id).copied()
                            } else {
                                None
                            }
                        };
                        if let Some((target_addr, target_nonce)) = target_entry {
                            let offer_for_requester =
                                nat::encode_punch_offer(target_addr, req.nonce);
                            let offer_for_target =
                                nat::encode_punch_offer(peer_addr, target_nonce);
                            let sock = Arc::clone(&self.socket);
                            tokio::spawn(async move {
                                let _ = sock.send_to(&offer_for_requester, peer_addr).await;
                                let _ = sock.send_to(&offer_for_target, target_addr).await;
                            });
                        }
                    }
                    continue;
                }

                if pkt[..4] == onion::ONION_MAGIC {
                    let datagram = pkt.to_vec();
                    let priv_key = self.keypair.private;
                    let sock = Arc::clone(&self.socket);
                    let handler = Arc::clone(&handler);
                    let routes = Arc::clone(&onion_routes);
                    let pool = self.pool.clone();
                    tokio::spawn(async move {
                        match onion::peel_onion(&priv_key, &datagram) {
                            Ok(onion::OnionPeel::Forward {
                                circuit_id,
                                next_hop,
                                inner_packet,
                            }) => {
                                {
                                    let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
                                    if map.len() >= MAX_ONION_ROUTES && !map.contains_key(&circuit_id) {
                                        map.clear();
                                    }
                                    map.insert(circuit_id, peer_addr);
                                }
                                let _ = sock.send_to(&inner_packet, next_hop).await;
                            }
                            Ok(onion::OnionPeel::Exit {
                                circuit_id,
                                reply_key,
                                payload,
                            }) => {
                                let mut resp_buf = PooledBuf::acquire(&pool, MAX_FRAME_LEN);
                                if let Ok(resp_len) = handler(&payload, &mut resp_buf.buf) {
                                    if let Ok(sealed) = onion::seal_onion_reply(
                                        &reply_key,
                                        circuit_id,
                                        &resp_buf.buf[..resp_len],
                                    ) {
                                        let reply = onion::encode_onion_reply(circuit_id, &sealed);
                                        let _ = sock.send_to(&reply, peer_addr).await;
                                    }
                                }
                            }
                            Err(_) => {}
                        }
                    });
                    continue;
                }

                if pkt[..4] == onion::ONION_REPLY_MAGIC {
                    if let Some((circuit_id, _)) = onion::decode_onion_reply(pkt) {
                        let prev_peer = {
                            let map = onion_routes.lock().unwrap_or_else(|e| e.into_inner());
                            map.get(&circuit_id).copied()
                        };
                        if let Some(prev_peer) = prev_peer {
                            let reply_bytes = pkt.to_vec();
                            let sock = Arc::clone(&self.socket);
                            tokio::spawn(async move {
                                let _ = sock.send_to(&reply_bytes, prev_peer).await;
                            });
                        }
                    }
                    continue;
                }
            }

            match pkt[0] {
                TAG_HANDSHAKE_INIT => {
                    let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
                    let mut responder = builder
                        .local_private_key(&self.keypair.private)
                        .build_responder()?;
                    if responder.read_message(&pkt[1..], &mut hs_payload).is_err() {
                        continue;
                    }
                    hs_resp[0] = TAG_HANDSHAKE_RESP;
                    let Ok(resp_len) = responder.write_message(&[], &mut hs_resp[1..]) else {
                        continue;
                    };
                    let Ok(transport) = responder.into_stateless_transport_mode() else {
                        continue;
                    };
                    let peer_tx = PeerTx {
                        transport: Arc::new(transport),
                        next_send_nonce: Arc::new(AtomicU64::new(0)),
                        next_msg_id: Arc::new(AtomicU32::new(1)),
                    };
                    {
                        let mut reg = self.peer_registry.lock().unwrap_or_else(|e| e.into_inner());
                        reg.insert(peer_addr, peer_tx.clone());
                    }
                    if let Some(mut old) = peers.insert(
                        peer_addr,
                        PeerSession {
                            tx: peer_tx,
                            replay: ReplayWindow::new(),
                            partial: HashMap::new(),
                        },
                    ) {
                        clear_partials(&mut old.partial, &self.pool);
                    }
                    let resp_bytes = hs_resp[..1 + resp_len].to_vec();
                    let sock = Arc::clone(&self.socket);
                    tokio::spawn(async move {
                        let _ = sock.send_to(&resp_bytes, peer_addr).await;
                    });
                }
                TAG_DATA => {
                    let Some(peer) = peers.get_mut(&peer_addr) else {
                        continue;
                    };
                    let Ok((msg_id, frag_idx, frag_total, plaintext)) =
                        decrypt_fragment(&peer.tx.transport, &mut peer.replay, pkt, &self.pool)
                    else {
                        continue;
                    };

                    let complete_frame = if frag_total == 1 {
                        Some(plaintext)
                    } else {
                        // Cap in-flight partial messages per peer to bound memory.
                        if peer.partial.len() > 64 && !peer.partial.contains_key(&msg_id) {
                            clear_partials(&mut peer.partial, &self.pool);
                        }
                        let entry = peer
                            .partial
                            .entry(msg_id)
                            .or_insert_with(|| PartialMessage::new(frag_total));
                        let done = entry.insert(frag_idx, plaintext, &self.pool);
                        if done.is_some() {
                            peer.partial.remove(&msg_id);
                        }
                        done
                    };

                    if let Some(req_frame) = complete_frame {
                        let sock = Arc::clone(&self.socket);
                        let transport = Arc::clone(&peer.tx.transport);
                        let next_send_nonce = Arc::clone(&peer.tx.next_send_nonce);
                        let next_msg_id = Arc::clone(&peer.tx.next_msg_id);
                        let handler = Arc::clone(&handler);
                        let pool = self.pool.clone();
                        let peer_mtu = MtuProfile::for_addr(peer_addr).max_frag_payload();

                        tokio::spawn(async move {
                            let mut resp_buf = PooledBuf::acquire(&pool, MAX_FRAME_LEN);
                            let res = handler(&req_frame, &mut resp_buf.buf);
                            pool.release(req_frame);
                            if let Ok(resp_len) = res {
                                let resp_msg_id = next_msg_id.fetch_add(1, Ordering::Relaxed);
                                let _ = send_fragmented(
                                    &sock,
                                    Some(peer_addr),
                                    &transport,
                                    resp_msg_id,
                                    &next_send_nonce,
                                    &resp_buf.buf[..resp_len],
                                    peer_mtu,
                                    &pool,
                                )
                                .await;
                            }
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

struct PendingGuard<'a> {
    pending: &'a Mutex<HashMap<u64, oneshot::Sender<Vec<u8>>>>,
    seq: u64,
    active: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&self.seq);
        }
    }
}

/// Encrypted UDP + `Noise_IK` client with `FrameHeader::seq`-multiplexed async concurrency,
/// anti-replay protection, adaptive Jacobson/Karels SRTT, and unsolicited `FLAG_STREAM_PUSH`
/// subscription support.
///
/// Multiple concurrent tasks sharing `&SxpUdpClient` (or `Arc<SxpUdpClient>`) can keep
/// many encrypted SXP requests in flight simultaneously with zero head-of-line blocking.
pub struct SxpUdpClient {
    socket: Arc<UdpSocket>,
    remote_addr: SocketAddr,
    remote_pubkey: [u8; 32],
    local_keypair: Keypair,
    transport: Arc<StatelessTransportState>,
    next_send_nonce: AtomicU64,
    next_msg_id: AtomicU32,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Vec<u8>>>>>,
    push_tx: broadcast::Sender<Vec<u8>>,
    rtt: Arc<Mutex<RttEstimator>>,
    pool: BufferPool,
    mtu_profile: AtomicU8,
    rx_task: tokio::task::JoinHandle<()>,
    timeout_override: Option<Duration>,
    max_retries: usize,
}

impl Drop for SxpUdpClient {
    fn drop(&mut self) {
        self.rx_task.abort();
    }
}

impl SxpUdpClient {
    /// Connect to `server_addr` authenticated by `server_pubkey`, generating an ephemeral
    /// local static keypair and completing the `Noise_IK` handshake.
    pub async fn connect(
        server_addr: SocketAddr,
        server_pubkey: [u8; 32],
    ) -> Result<Self, TransportError> {
        let local_keypair = Keypair::generate()?;
        Self::connect_with_keypair(server_addr, server_pubkey, local_keypair).await
    }

    /// Connect to `server_addr` using an explicit local [`Keypair`].
    pub async fn connect_with_keypair(
        server_addr: SocketAddr,
        server_pubkey: [u8; 32],
        local_keypair: Keypair,
    ) -> Result<Self, TransportError> {
        Self::connect_inner(None, server_addr, server_pubkey, local_keypair, None).await
    }

    /// Connect to `server_addr` over an already-bound [`UdpSocket`] (for example,
    /// after NAT rendezvous and [`nat::hole_punch_burst`]) so encrypted SXP traffic
    /// traverses the exact punched NAT pinhole.
    pub async fn connect_with_socket(
        socket: UdpSocket,
        server_addr: SocketAddr,
        server_pubkey: [u8; 32],
    ) -> Result<Self, TransportError> {
        let local_keypair = Keypair::generate()?;
        Self::connect_inner(Some(socket), server_addr, server_pubkey, local_keypair, None).await
    }

    /// Reconnect using a previously exported [`SessionTicket`], reusing the authenticated
    /// local keypair and pre-seeding the [`RttEstimator`] with the cached `srtt_ms`.
    pub async fn connect_with_ticket(ticket: &SessionTicket) -> Result<Self, TransportError> {
        Self::connect_inner(
            None,
            ticket.remote_addr,
            ticket.remote_pubkey,
            ticket.local_keypair.clone(),
            Some(ticket.srtt_ms),
        )
        .await
    }

    async fn connect_inner(
        existing_socket: Option<UdpSocket>,
        server_addr: SocketAddr,
        server_pubkey: [u8; 32],
        local_keypair: Keypair,
        cached_srtt_ms: Option<f64>,
    ) -> Result<Self, TransportError> {
        let socket = match existing_socket {
            Some(sock) => sock,
            None => {
                let bind_addr = if server_addr.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                UdpSocket::bind(bind_addr).await?
            }
        };
        socket.connect(server_addr).await?;

        let builder = snow::Builder::new(NOISE_PATTERN.parse()?);
        let mut initiator = builder
            .local_private_key(&local_keypair.private)
            .remote_public_key(&server_pubkey)
            .build_initiator()?;

        let mut init_pkt = [0u8; 256];
        init_pkt[0] = TAG_HANDSHAKE_INIT;
        let msg1_len = initiator.write_message(&[], &mut init_pkt[1..])?;

        let mut rx_buf = [0u8; 256];
        let mut payload_buf = [0u8; 256];

        for attempt in 0..DEFAULT_MAX_RETRIES {
            let hs_start = Instant::now();
            let attempt_deadline = hs_start + DEFAULT_TIMEOUT;
            socket.send(&init_pkt[..1 + msg1_len]).await?;
            loop {
                let remaining = attempt_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, socket.recv(&mut rx_buf)).await {
                    Ok(Ok(n)) if n > 1 && rx_buf[0] == TAG_HANDSHAKE_RESP => {
                        let hs_rtt = hs_start.elapsed();
                        initiator.read_message(&rx_buf[1..n], &mut payload_buf)?;
                        let transport = Arc::new(initiator.into_stateless_transport_mode()?);
                        let socket = Arc::new(socket);
                        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Vec<u8>>>>> =
                            Arc::new(Mutex::new(HashMap::new()));
                        let (push_tx, _) = broadcast::channel(PUSH_CHANNEL_CAPACITY);
                        let mut rtt_est = match cached_srtt_ms {
                            Some(seed_ms) => RttEstimator::with_seed_ms(seed_ms),
                            None => RttEstimator::new(),
                        };
                        if attempt == 0 {
                            rtt_est.update(hs_rtt);
                        }
                        let rtt = Arc::new(Mutex::new(rtt_est));
                        let pool = BufferPool::default();
                        let mtu_profile = AtomicU8::new(MtuProfile::for_addr(server_addr) as u8);

                        let rx_socket = Arc::clone(&socket);
                        let rx_transport = Arc::clone(&transport);
                        let rx_pending = Arc::clone(&pending);
                        let rx_push_tx = push_tx.clone();
                        let rx_pool = pool.clone();
                        let rx_task = tokio::spawn(async move {
                            let mut rx_buf = PooledBuf::acquire(&rx_pool, MAX_DATAGRAM_LEN);
                            let mut partials: HashMap<u32, PartialMessage> = HashMap::new();
                            let mut replay = ReplayWindow::new();

                            loop {
                                let Ok(n) = rx_socket.recv(&mut rx_buf.buf).await else {
                                    break;
                                };
                                if n == 0 || rx_buf.buf[0] != TAG_DATA {
                                    continue;
                                }
                                let Ok((resp_msg_id, frag_idx, frag_total, plaintext)) =
                                    decrypt_fragment(
                                        &rx_transport,
                                        &mut replay,
                                        &rx_buf.buf[..n],
                                        &rx_pool,
                                    )
                                else {
                                    continue;
                                };

                                let complete_frame = if frag_total == 1 {
                                    Some(plaintext)
                                } else {
                                    if partials.len() > 64 && !partials.contains_key(&resp_msg_id) {
                                        clear_partials(&mut partials, &rx_pool);
                                    }
                                    let entry = partials
                                        .entry(resp_msg_id)
                                        .or_insert_with(|| PartialMessage::new(frag_total));
                                    let done = entry.insert(frag_idx, plaintext, &rx_pool);
                                    if done.is_some() {
                                        partials.remove(&resp_msg_id);
                                    }
                                    done
                                };

                                if let Some(frame) = complete_frame {
                                    if frame.len() >= FRAME_HEADER_LEN
                                        && (frame[5] & sxp_wire::flags::STREAM_PUSH) != 0
                                    {
                                        let _ = rx_push_tx.send(frame);
                                    } else if let Ok(seq) = extract_frame_seq(&frame) {
                                        let tx = {
                                            let mut map = rx_pending
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            map.remove(&seq)
                                        };
                                        if let Some(tx) = tx {
                                            let _ = tx.send(frame);
                                        } else {
                                            rx_pool.release(frame);
                                        }
                                    } else {
                                        rx_pool.release(frame);
                                    }
                                }
                            }
                        });

                        return Ok(Self {
                            socket,
                            remote_addr: server_addr,
                            remote_pubkey: server_pubkey,
                            local_keypair,
                            transport,
                            next_send_nonce: AtomicU64::new(0),
                            next_msg_id: AtomicU32::new(1),
                            pending,
                            push_tx,
                            rtt,
                            pool,
                            mtu_profile,
                            rx_task,
                            timeout_override: None,
                            max_retries: DEFAULT_MAX_RETRIES,
                        });
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) => return Err(TransportError::Io(e)),
                    Err(_) => break,
                }
            }
            if attempt + 1 >= DEFAULT_MAX_RETRIES {
                return Err(TransportError::Timeout);
            }
        }

        Err(TransportError::Timeout)
    }

    /// Export a reusable [`SessionTicket`] containing the remote endpoint, authenticated
    /// static keys, and current smoothed RTT for fast reconnect.
    pub fn export_ticket(&self) -> SessionTicket {
        SessionTicket {
            remote_addr: self.remote_addr,
            remote_pubkey: self.remote_pubkey,
            local_keypair: self.local_keypair.clone(),
            srtt_ms: self.srtt_ms(),
        }
    }

    /// Return the active [`MtuProfile`] used for outbound UDP fragmentation.
    pub fn mtu_profile(&self) -> MtuProfile {
        MtuProfile::from_u8(self.mtu_profile.load(Ordering::Relaxed))
    }

    /// Override the auto-selected [`MtuProfile`] for outbound UDP fragmentation.
    pub fn set_mtu_profile(&self, profile: MtuProfile) {
        self.mtu_profile.store(profile as u8, Ordering::Relaxed);
    }

    /// Return this client's local X25519 public key.
    pub fn local_public_key(&self) -> [u8; 32] {
        self.local_keypair.public
    }

    /// Return the current Jacobson/Karels smoothed RTT in milliseconds.
    pub fn srtt_ms(&self) -> f64 {
        self.rtt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .srtt_ms()
    }

    /// Return the current adaptive retransmission timeout (`clamp(srtt + 4*rttvar, 40ms, 2000ms)`).
    pub fn current_rto(&self) -> Duration {
        self.rtt.lock().unwrap_or_else(|e| e.into_inner()).rto()
    }

    /// Subscribe to unsolicited server-pushed `FLAG_STREAM_PUSH` frames (`StreamData`).
    ///
    /// Multiple subscribers can independently receive every pushed frame over the
    /// encrypted `Noise_IK` UDP channel with zero polling.
    pub fn subscribe_pushes(&self) -> broadcast::Receiver<Vec<u8>> {
        self.push_tx.subscribe()
    }

    /// Configure an explicit per-attempt timeout override and retry count.
    pub fn set_retry_policy(&mut self, timeout: Duration, max_retries: usize) {
        self.timeout_override = Some(timeout);
        self.max_retries = max_retries.max(1);
    }

    /// Encrypt `frame`, transmit it over UDP, and wait for the decrypted SXP response frame
    /// matching `FrameHeader::seq` (with adaptive SRTT timeout + retry and zero head-of-line blocking).
    pub async fn send_frame(&self, frame: &[u8]) -> Result<Vec<u8>, TransportError> {
        let seq = extract_frame_seq(frame)?;
        let (tx, mut rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(seq, tx);
        }
        let mut guard = PendingGuard {
            pending: &self.pending,
            seq,
            active: true,
        };

        for attempt in 0..self.max_retries {
            let msg_id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
            let attempt_timeout = match self.timeout_override {
                Some(explicit) => explicit,
                None => {
                    let base = self.current_rto();
                    let factor = 1u32.checked_shl(attempt as u32).unwrap_or(u32::MAX);
                    base.saturating_mul(factor)
                        .min(Duration::from_millis(MAX_RTO_MS as u64))
                }
            };

            let max_frag = self.mtu_profile().max_frag_payload();
            let send_start = Instant::now();
            send_fragmented(
                &self.socket,
                None,
                &self.transport,
                msg_id,
                &self.next_send_nonce,
                frame,
                max_frag,
                &self.pool,
            )
            .await?;

            match tokio::time::timeout(attempt_timeout, &mut rx).await {
                Ok(Ok(resp_frame)) => {
                    // Karn's algorithm: only update SRTT on unambiguous first-attempt completions.
                    if attempt == 0 {
                        let sample = send_start.elapsed();
                        let mut rtt = self.rtt.lock().unwrap_or_else(|e| e.into_inner());
                        rtt.update(sample);
                    }
                    guard.active = false;
                    return Ok(resp_frame);
                }
                Ok(Err(_)) => {
                    guard.active = false;
                    return Err(TransportError::Protocol(
                        "UDP client background receiver closed".into(),
                    ));
                }
                Err(_) if attempt + 1 < self.max_retries => continue,
                Err(_) => return Err(TransportError::Timeout),
            }
        }

        Err(TransportError::Timeout)
    }
}

async fn fetch_hash_chunks_batch(
    client: &SxpUdpClient,
    digest: [u8; 32],
    chunk_indices: &[u32],
) -> Result<Vec<Chunk>, TransportError> {
    if chunk_indices.is_empty() {
        return Ok(Vec::new());
    }

    let seq = NEXT_FETCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut frame_buf = [0u8; 512];
    let mut writer = FrameWriter::new(&mut frame_buf, 0x4841_5348, seq, 0, 0)?;
    let mut hash_req = [0u8; HashFetchReq::ENCODED_LEN];
    for &chunk_index in chunk_indices {
        HashFetchReq {
            digest,
            chunk_index,
        }
        .encode(&mut hash_req)?;
        writer.push_op(Opcode::HashFetch, 0, Status::Ok, &hash_req)?;
    }
    let frame_len = writer.finish()?;

    let resp_bytes = client.send_frame(&frame_buf[..frame_len]).await?;
    let is_compressed = resp_bytes.len() >= FRAME_HEADER_LEN
        && (resp_bytes[5] & sxp_wire::flags::COMPRESSED) != 0;

    let mut pooled_decomp: Option<Vec<u8>> = None;
    let view_slice: &[u8] = if is_compressed {
        let mut decomp = client.pool.acquire(MAX_FRAME_LEN);
        decomp.resize(MAX_FRAME_LEN, 0);
        let n = match sxp_wire::decompress_frame_payload(&resp_bytes, &mut decomp) {
            Ok(n) => n,
            Err(e) => {
                client.pool.release(decomp);
                client.pool.release(resp_bytes);
                return Err(e.into());
            }
        };
        decomp.truncate(n);
        pooled_decomp = Some(decomp);
        pooled_decomp.as_deref().unwrap()
    } else {
        &resp_bytes
    };

    let parse_result = (|| -> Result<Vec<Chunk>, TransportError> {
        let resp_view = FrameView::parse_and_validate(view_slice)?;
        let mut chunks = Vec::with_capacity(chunk_indices.len());
        for (&expected_idx, op) in chunk_indices.iter().zip(resp_view.ops()) {
            if op.header.opcode_enum()? != Opcode::HashChunk {
                return Err(TransportError::Protocol(
                    "unexpected opcode in HashFetch response".into(),
                ));
            }
            let status = Status::from_u16(op.header.status);
            if status != Status::Ok {
                return Err(TransportError::Protocol(format!(
                    "peer returned status {status:?} for chunk {expected_idx}"
                )));
            }
            let chunk_resp = HashChunkResp::decode(op.body)?;
            if chunk_resp.digest != digest || chunk_resp.chunk_index != expected_idx {
                return Err(TransportError::Protocol(
                    "peer returned mismatched digest or chunk_index".into(),
                ));
            }
            chunks.push(Chunk {
                root_hash: chunk_resp.digest,
                index: chunk_resp.chunk_index,
                total_chunks: chunk_resp.total_chunks,
                data: chunk_resp.data.to_vec(),
            });
        }
        if chunks.len() != chunk_indices.len() {
            return Err(TransportError::Protocol(format!(
                "expected {} HashChunk ops, got {}",
                chunk_indices.len(),
                chunks.len()
            )));
        }
        Ok(chunks)
    })();

    if let Some(decomp) = pooled_decomp {
        client.pool.release(decomp);
    }
    client.pool.release(resp_bytes);

    parse_result
}

async fn fetch_hash_chunk(
    client: &SxpUdpClient,
    digest: [u8; 32],
    chunk_index: u32,
) -> Result<Chunk, TransportError> {
    let mut chunks = fetch_hash_chunks_batch(client, digest, &[chunk_index]).await?;
    chunks
        .pop()
        .ok_or_else(|| TransportError::Protocol("empty HashChunk response".into()))
}

/// Fetch a content-addressed BLAKE3 blob over one or more connected [`SxpUdpClient`]s
/// using lowest-SRTT peer ordering and an adaptive AIMD [`CongestionController`] window
/// (`window.clamp(1, 32)` max concurrent in-flight `HashFetch` requests), then reassemble
/// in order and verify the full BLAKE3 digest.
pub async fn fetch_blob_parallel(
    clients: &[Arc<SxpUdpClient>],
    digest: [u8; 32],
    window: usize,
) -> Result<Vec<u8>, TransportError> {
    fetch_blob_resumable(clients, digest, window, Vec::new()).await
}

/// Resumable parallel BLAKE3 blob fetcher with lowest-SRTT peer prioritization and
/// AIMD congestion control ([`CongestionController`]).
///
/// Seeds [`BlobAssembler`] with `existing_chunks` (skipping already-downloaded chunks),
/// sorts `clients` by `srtt_ms()` ascending so the lowest-latency peer gets priority,
/// fetches only `missing_chunks()` using the adaptive AIMD window (`on_ack` on chunk
/// success, `on_loss` on retry/timeout), and verifies the complete BLAKE3 digest.
pub async fn fetch_blob_resumable(
    clients: &[Arc<SxpUdpClient>],
    digest: [u8; 32],
    max_window: usize,
    existing_chunks: Vec<(u32, Vec<u8>)>,
) -> Result<Vec<u8>, TransportError> {
    if clients.is_empty() {
        return Err(TransportError::Protocol(
            "fetch_blob_resumable requires at least one client".into(),
        ));
    }

    // Index any pre-existing chunks for O(1) lookup.
    let mut existing_map: HashMap<u32, Vec<u8>> = HashMap::with_capacity(existing_chunks.len());
    for (idx, data) in existing_chunks {
        existing_map.insert(idx, data);
    }

    // Fast path: if existing_chunks already form a complete, valid blob, verify and return
    // with zero network requests.
    if !existing_map.is_empty() {
        let count = existing_map.len() as u32;
        if (0..count).all(|i| existing_map.contains_key(&i)) {
            let total_len: usize = existing_map.values().map(Vec::len).sum();
            let mut assembled = Vec::with_capacity(total_len);
            for i in 0..count {
                if let Some(data) = existing_map.get(&i) {
                    assembled.extend_from_slice(data);
                }
            }
            if sxp_blob::verify_blob(&digest, &assembled) {
                return Ok(assembled);
            }
        }
    }

    // Sort peers by smoothed RTT ascending so the lowest-latency peer (e.g. LAN vs WAN)
    // gets priority for both probing and chunk dispatch.
    let mut sorted_clients: Vec<Arc<SxpUdpClient>> = clients.to_vec();
    sorted_clients.sort_by(|a, b| a.srtt_ms().total_cmp(&b.srtt_ms()));

    let max_window = max_window.clamp(1, 32);
    let min_cwnd = 2.min(max_window);
    let mut cc = CongestionController::new(min_cwnd, max_window);

    // 1. Probe the first missing chunk index to discover `total_chunks` without
    //    re-downloading any chunk already present in `existing_chunks`.
    let probe_idx = (0u32..)
        .find(|idx| !existing_map.contains_key(idx))
        .unwrap_or(0);

    let mut probe_chunk: Option<Chunk> = None;
    let mut last_err: Option<TransportError> = None;
    for client in &sorted_clients {
        match fetch_hash_chunk(client, digest, probe_idx).await {
            Ok(c) => {
                cc.on_ack();
                probe_chunk = Some(c);
                break;
            }
            Err(e) => {
                cc.on_loss();
                last_err = Some(e);
            }
        }
    }

    // Fallback: if `probe_idx > 0` failed (e.g. all indices were seeded but corrupted),
    // probe chunk 0 to learn `total_chunks`.
    if probe_chunk.is_none() && probe_idx > 0 {
        for client in &sorted_clients {
            match fetch_hash_chunk(client, digest, 0).await {
                Ok(c) => {
                    cc.on_ack();
                    probe_chunk = Some(c);
                    break;
                }
                Err(e) => {
                    cc.on_loss();
                    last_err = Some(e);
                }
            }
        }
    }

    let probe_chunk = match probe_chunk {
        Some(c) => c,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                TransportError::Protocol(format!("failed to fetch probe chunk {probe_idx}"))
            }));
        }
    };

    let total_chunks = probe_chunk.total_chunks;
    if total_chunks == 0 {
        return Err(TransportError::Protocol(
            "peer returned chunk with total_chunks == 0".into(),
        ));
    }

    // 2. Seed `BlobAssembler` with valid pre-existing chunks + the probed chunk.
    let mut assembler = BlobAssembler::new(digest, total_chunks);
    for (idx, data) in existing_map {
        if idx < total_chunks && idx != probe_chunk.index {
            let _ = assembler.push_chunk(Chunk {
                root_hash: digest,
                index: idx,
                total_chunks,
                data,
            });
        }
    }
    assembler
        .push_chunk(probe_chunk)
        .map_err(|e| TransportError::Protocol(e.to_string()))?;

    if assembler.is_complete() {
        return assembler
            .finalize(&digest)
            .map_err(|e| TransportError::Protocol(e.to_string()));
    }

    // 3. Fetch only `missing_chunks()` using compound batched `HashFetch` frames (up to 4 ops
    //    per SXP9 request), adaptive AIMD congestion window, and lowest-SRTT peer selection
    //    with automatic single-chunk fallback and retry/failover on error.
    let mut pending: VecDeque<u32> = assembler.missing_chunks().into_iter().collect();
    let mut in_flight_per_peer = vec![0usize; sorted_clients.len()];
    let mut chunk_attempts: HashMap<u32, usize> = HashMap::new();
    let mut last_failed_peer: HashMap<u32, usize> = HashMap::new();
    let max_chunk_attempts = DEFAULT_MAX_RETRIES.max(sorted_clients.len().saturating_mul(2));
    let mut batch_limit = MAX_HASH_FETCH_BATCH;
    let mut in_flight_chunks = 0usize;
    let mut in_flight: JoinSet<(Vec<u32>, usize, Result<Vec<Chunk>, TransportError>)> =
        JoinSet::new();

    while !pending.is_empty() || !in_flight.is_empty() {
        while in_flight_chunks < cc.window() {
            let Some(first_idx) = pending.pop_front() else {
                break;
            };
            let avoid = last_failed_peer.get(&first_idx).copied();
            let peer_idx = select_srtt_peer(&in_flight_per_peer, avoid);

            let remaining = pending.len() + 1;
            let budget = cc.window().saturating_sub(in_flight_chunks).max(1);
            let target_batch = if sorted_clients.len() > 1 && remaining <= sorted_clients.len() * 2 {
                remaining.div_ceil(sorted_clients.len()).min(batch_limit)
            } else {
                batch_limit
            }
            .min(budget);

            let mut batch = Vec::with_capacity(target_batch);
            batch.push(first_idx);
            while batch.len() < target_batch {
                if let Some(&next_idx) = pending.front() {
                    if last_failed_peer.get(&next_idx).copied() == Some(peer_idx) {
                        break;
                    }
                    batch.push(pending.pop_front().unwrap());
                } else {
                    break;
                }
            }

            in_flight_chunks += batch.len();
            in_flight_per_peer[peer_idx] += 1;
            let client = Arc::clone(&sorted_clients[peer_idx]);
            in_flight.spawn(async move {
                let res = fetch_hash_chunks_batch(&client, digest, &batch).await;
                (batch, peer_idx, res)
            });
        }

        if let Some(joined) = in_flight.join_next().await {
            let (batch, peer_idx, res) = joined.map_err(|e| {
                TransportError::Protocol(format!("parallel chunk fetch task panicked: {e}"))
            })?;
            in_flight_chunks = in_flight_chunks.saturating_sub(batch.len());
            in_flight_per_peer[peer_idx] = in_flight_per_peer[peer_idx].saturating_sub(1);

            match res {
                Ok(chunks) => {
                    for chunk in chunks {
                        cc.on_ack();
                        assembler
                            .push_chunk(chunk)
                            .map_err(|e| TransportError::Protocol(e.to_string()))?;
                    }
                }
                Err(e) => {
                    cc.on_loss();
                    if batch.len() > 1 {
                        // Fall back to single-chunk fetches in case a peer has a smaller resp_buf
                        // or one chunk in the batch failed independently.
                        batch_limit = 1;
                        for chunk_idx in batch {
                            last_failed_peer.insert(chunk_idx, peer_idx);
                            pending.push_back(chunk_idx);
                        }
                    } else if let Some(&chunk_idx) = batch.first() {
                        last_failed_peer.insert(chunk_idx, peer_idx);
                        let tries = chunk_attempts.entry(chunk_idx).or_insert(0);
                        *tries += 1;
                        if *tries >= max_chunk_attempts {
                            return Err(e);
                        }
                        pending.push_back(chunk_idx);
                    }
                }
            }
        }
    }

    // 4. Reassemble all chunks in order and verify the full BLAKE3 digest.
    assembler
        .finalize(&digest)
        .map_err(|e| TransportError::Protocol(e.to_string()))
}

/// Select the peer with the lowest `(avoided, in_flight_count, srtt_rank)` tuple.
/// Because `sorted_clients` is already ordered by `srtt_ms()` ascending, lower indices
/// have lower latency and receive priority on ties.
fn select_srtt_peer(in_flight_per_peer: &[usize], avoid_peer: Option<usize>) -> usize {
    if in_flight_per_peer.len() <= 1 {
        return 0;
    }
    let mut best_idx = 0usize;
    let mut best_score = (true, usize::MAX, usize::MAX);
    for (idx, &in_flight) in in_flight_per_peer.iter().enumerate() {
        let avoided = avoid_peer == Some(idx);
        let score = (avoided, in_flight, idx);
        if score < best_score {
            best_score = score;
            best_idx = idx;
        }
    }
    best_idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use sxp_cap::{CapToken, NodeId, Rights};
    use sxp_ns::{MemNamespace, Session};
    use sxp_wire::payload::{ReadReq, WalkReq};
    use sxp_wire::{FrameView, FrameWriter, Opcode, Status};

    #[tokio::test]
    async fn noise_ik_udp_pipelined_walk_read_clunk_roundtrip() {
        let server_kp = Keypair::generate().unwrap();
        let server_pub = server_kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", server_kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let mut ns = MemNamespace::new();
        ns.insert("/telemetry/temp", b"63.4C".to_vec());
        // Also test a large >64 KiB file to verify transparent UDP fragmentation!
        let large_payload: Vec<u8> = (0..70_000).map(|i| (i & 0xFF) as u8).collect();
        ns.insert("/blobs/big", large_payload.clone());

        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));

        let server_session = Arc::clone(&session);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    let mut s = server_session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client = SxpUdpClient::connect(addr, server_pub).await.unwrap();

        // 1. Single-datagram pipelined Walk + Read + Clunk
        let mut req_buf = [0u8; 256];
        let mut w = FrameWriter::new(&mut req_buf, 0x1234, 1, 0, 0).unwrap();

        let mut walk_buf = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 7,
            path: "/telemetry/temp",
        }
        .encode(&mut walk_buf)
        .unwrap();

        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 64,
        }
        .encode(&mut read_buf)
        .unwrap();

        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 7, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 7, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();

        let resp_bytes = client.send_frame(&req_buf[..req_len]).await.unwrap();
        let resp = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops.len(), 3);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"63.4C");
        assert_eq!(Status::from_u16(ops[2].header.status), Status::Ok);

        // 2. Large (>64 KiB) fragmented response roundtrip over encrypted UDP
        let mut req2 = [0u8; 256];
        let mut w2 = FrameWriter::new(&mut req2, 0x1234, 2, 0, 0).unwrap();
        let walk2_len = WalkReq {
            new_fid: 8,
            path: "/blobs/big",
        }
        .encode(&mut walk_buf)
        .unwrap();
        ReadReq {
            offset: 0,
            max_len: 70_000,
        }
        .encode(&mut read_buf)
        .unwrap();
        w2.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk2_len])
            .unwrap()
            .push_op(Opcode::Read, 8, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 8, Status::Ok, &[])
            .unwrap();
        let req2_len = w2.finish().unwrap();

        let resp2_bytes = client.send_frame(&req2[..req2_len]).await.unwrap();
        let resp2 = FrameView::parse_and_validate(&resp2_bytes).unwrap();
        let ops2: Vec<_> = resp2.ops().collect();
        assert_eq!(ops2.len(), 3);
        assert_eq!(ops2[1].body, large_payload.as_slice());

        server_task.abort();
    }

    #[tokio::test]
    async fn multiplexed_client_handles_8_concurrent_in_flight_requests() {
        let server_kp = Keypair::generate().unwrap();
        let server_pub = server_kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", server_kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let mut ns = MemNamespace::new();
        for i in 0u64..8 {
            let path = format!("/concurrent/item-{i}");
            // Mix small and multi-fragment payloads (>10 KiB for even indices).
            let payload = if i % 2 == 0 {
                vec![(0x40 + i) as u8; 12_000]
            } else {
                format!("response-payload-for-seq-{i}").into_bytes()
            };
            ns.insert(&path, payload);
        }

        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));

        let server_session = Arc::clone(&session);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    let mut s = server_session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client = Arc::new(SxpUdpClient::connect(addr, server_pub).await.unwrap());
        let mut join_set = tokio::task::JoinSet::new();

        for i in 0u64..8 {
            let client = Arc::clone(&client);
            let seq = 100 + i;
            let fid = 10 + i as u32;
            let path = format!("/concurrent/item-{i}");
            let expected = if i % 2 == 0 {
                vec![(0x40 + i) as u8; 12_000]
            } else {
                format!("response-payload-for-seq-{i}").into_bytes()
            };

            join_set.spawn(async move {
                let mut req_buf = [0u8; 256];
                let mut w = FrameWriter::new(&mut req_buf, 0xABCD, seq, 0, 0).unwrap();

                let mut walk_buf = [0u8; 64];
                let walk_len = WalkReq {
                    new_fid: fid,
                    path: &path,
                }
                .encode(&mut walk_buf)
                .unwrap();

                let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
                ReadReq {
                    offset: 0,
                    max_len: 16_384,
                }
                .encode(&mut read_buf)
                .unwrap();

                w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
                    .unwrap()
                    .push_op(Opcode::Read, fid, Status::Ok, &read_buf)
                    .unwrap()
                    .push_op(Opcode::Clunk, fid, Status::Ok, &[])
                    .unwrap();
                let req_len = w.finish().unwrap();

                let resp_bytes = client.send_frame(&req_buf[..req_len]).await.unwrap();
                let resp = FrameView::parse_and_validate(&resp_bytes).unwrap();
                assert_eq!(resp.header.seq, seq);
                let ops: Vec<_> = resp.ops().collect();
                assert_eq!(ops.len(), 3);
                assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
                assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
                assert_eq!(ops[1].body, expected.as_slice());
                assert_eq!(Status::from_u16(ops[2].header.status), Status::Ok);
                seq
            });
        }

        let mut completed_seqs = Vec::new();
        while let Some(res) = join_set.join_next().await {
            completed_seqs.push(res.unwrap());
        }
        completed_seqs.sort_unstable();
        assert_eq!(completed_seqs, (100u64..108).collect::<Vec<_>>());

        server_task.abort();
    }

    #[test]
    fn replay_window_accepts_in_order_out_of_order_and_rejects_replays_and_stale() {
        let mut win = ReplayWindow::new();

        // Nonce 0 accepted once, rejected on duplicate.
        assert!(win.would_accept(0));
        assert!(win.check_and_update(0));
        assert!(!win.would_accept(0));
        assert!(!win.check_and_update(0));

        // In-order sequence 1..=5.
        for n in 1..=5 {
            assert!(win.check_and_update(n));
        }
        assert!(!win.check_and_update(3));

        // Jump ahead to 70, leaving 6..=69 unseen.
        assert!(win.check_and_update(70));
        // Window covers [70 - 63, 70] = [7, 70].
        assert!(win.check_and_update(7)); // exact lower edge of 64-packet window
        assert!(!win.check_and_update(7)); // duplicate edge rejected
        assert!(!win.check_and_update(6)); // older than last_seq - 63 rejected
        assert!(!win.check_and_update(0)); // ancient nonce rejected

        // Out-of-order delivery within window accepted once, rejected on replay.
        assert!(win.check_and_update(50));
        assert!(win.check_and_update(69));
        assert!(win.check_and_update(8));
        assert!(!win.check_and_update(50));
        assert!(!win.check_and_update(69));

        // Large forward jump >= 64 resets window cleanly.
        assert!(win.check_and_update(500));
        assert!(!win.check_and_update(436)); // 500 - 64 -> too old
        assert!(win.check_and_update(437)); // 500 - 63 -> accepted
        assert!(!win.check_and_update(500)); // duplicate rejected
    }

    #[test]
    fn rtt_estimator_converges_and_clamps_rto() {
        // 1. Sub-millisecond LAN samples clamp RTO to 40ms floor.
        let mut lan = RttEstimator::new();
        for _ in 0..20 {
            lan.update(Duration::from_micros(300));
        }
        assert!((lan.srtt_ms() - 0.3).abs() < 0.05, "srtt_ms={}", lan.srtt_ms());
        assert_eq!(lan.rto(), Duration::from_millis(40));

        // 2. Steady 120ms WAN link converges SRTT -> ~120ms and RTO -> ~120ms..180ms.
        let mut wan = RttEstimator::new();
        wan.update(Duration::from_millis(200));
        for _ in 0..40 {
            wan.update(Duration::from_millis(120));
        }
        assert!(
            (wan.srtt_ms() - 120.0).abs() < 2.0,
            "wan srtt_ms={}",
            wan.srtt_ms()
        );
        let wan_rto = wan.rto();
        assert!(
            wan_rto >= Duration::from_millis(120) && wan_rto <= Duration::from_millis(200),
            "wan rto={wan_rto:?}"
        );

        // 3. Extreme high-latency link clamps RTO to 2000ms ceiling.
        let mut sat = RttEstimator::new();
        sat.update(Duration::from_millis(900));
        sat.update(Duration::from_millis(1800));
        assert_eq!(sat.rto(), Duration::from_millis(2000));
    }

    #[tokio::test]
    async fn server_rejects_replayed_udp_datagram_via_replay_window() {
        use std::sync::atomic::AtomicUsize;

        let server_kp = Keypair::generate().unwrap();
        let server_pub = server_kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", server_kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let dispatch_count = Arc::new(AtomicUsize::new(0));
        let server_hits = Arc::clone(&dispatch_count);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    server_hits.fetch_add(1, Ordering::SeqCst);
                    let len = req.len().min(resp.len());
                    resp[..len].copy_from_slice(&req[..len]);
                    Ok(len)
                })
                .await;
        });

        // Manually perform Noise_IK handshake so we can capture and replay an exact raw packet.
        let client_kp = Keypair::generate().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(addr).await.unwrap();

        let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
        let mut initiator = builder
            .local_private_key(&client_kp.private)
            .remote_public_key(&server_pub)
            .build_initiator()
            .unwrap();
        let mut hs_init = [0u8; 256];
        hs_init[0] = TAG_HANDSHAKE_INIT;
        let m1_len = initiator.write_message(&[], &mut hs_init[1..]).unwrap();
        sock.send(&hs_init[..1 + m1_len]).await.unwrap();

        let mut hs_resp = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut hs_resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hs_resp[0], TAG_HANDSHAKE_RESP);
        let mut tmp = [0u8; 64];
        initiator.read_message(&hs_resp[1..n], &mut tmp).unwrap();
        let transport = initiator.into_stateless_transport_mode().unwrap();

        // Build a single encrypted TAG_DATA packet with nonce = 0.
        let mut frame_buf = [0u8; 64];
        let mut w = FrameWriter::new(&mut frame_buf, 1, 1, 0, 0).unwrap();
        w.push_op(Opcode::Clunk, 0, Status::Ok, &[]).unwrap();
        let frame_len = w.finish().unwrap();

        let mut pkt = vec![0u8; DATA_HEADER_LEN + frame_len + NOISE_TAG_LEN];
        let ct_len = transport
            .write_message(0, &frame_buf[..frame_len], &mut pkt[DATA_HEADER_LEN..])
            .unwrap();
        pkt[0] = TAG_DATA;
        pkt[1..5].copy_from_slice(&1u32.to_le_bytes());
        pkt[5..7].copy_from_slice(&0u16.to_le_bytes());
        pkt[7..9].copy_from_slice(&1u16.to_le_bytes());
        pkt[9..17].copy_from_slice(&0u64.to_le_bytes());
        let wire_pkt = &pkt[..DATA_HEADER_LEN + ct_len];

        // First transmission succeeds and triggers handler once.
        sock.send(wire_pkt).await.unwrap();
        let mut resp_buf = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

        // Replay the EXACT same captured datagram 3 times -> must be silently dropped!
        for _ in 0..3 {
            sock.send(wire_pkt).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            dispatch_count.load(Ordering::SeqCst),
            1,
            "replayed Noise_IK UDP datagrams must never reach the handler"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn server_push_delivers_stream_push_over_noise_ik_udp_zero_polling() {
        let server_kp = Keypair::generate().unwrap();
        let server_pub = server_kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", server_kp).await.unwrap();
        let addr = server.local_addr().unwrap();
        let push_handle = server.push_handle();

        let mut ns = MemNamespace::new();
        ns.insert("/status", b"online".to_vec());
        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));

        let server_session = Arc::clone(&session);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    let mut s = server_session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client = SxpUdpClient::connect(addr, server_pub).await.unwrap();
        assert!(client.srtt_ms() >= 0.0 && client.srtt_ms() < 500.0);

        // Subscribe two independent watchers before the server pushes.
        let mut sub1 = client.subscribe_pushes();
        let mut sub2 = client.subscribe_pushes();

        // Wait briefly for server to register peer after handshake (already registered before TAG_HANDSHAKE_RESP).
        let peers = push_handle.connected_peers();
        assert_eq!(peers.len(), 1);
        let peer_addr = peers[0];

        // Construct an unsolicited FLAG_STREAM_PUSH frame carrying Opcode::StreamData.
        let push_payload = b"gpu0:temp=58.2C;util=91%";
        let mut push_buf = [0u8; 256];
        let mut pw = FrameWriter::new(
            &mut push_buf,
            0xCAFE,
            42,
            0,
            sxp_wire::flags::STREAM_PUSH,
        )
        .unwrap();
        pw.push_op(Opcode::StreamData, 9, Status::Ok, push_payload)
            .unwrap();
        let push_len = pw.finish().unwrap();

        push_handle
            .push_to(peer_addr, &push_buf[..push_len])
            .await
            .unwrap();

        // Both subscribers receive the decrypted push frame immediately over UDP.
        let got1 = tokio::time::timeout(Duration::from_secs(2), sub1.recv())
            .await
            .unwrap()
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(2), sub2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got1, got2);

        let view = FrameView::parse_and_validate(&got1).unwrap();
        assert_ne!(view.header.flags & sxp_wire::flags::STREAM_PUSH, 0);
        let op = view.ops().next().unwrap();
        assert_eq!(op.header.opcode_enum().unwrap(), Opcode::StreamData);
        assert_eq!(op.header.fid, 9);
        assert_eq!(op.body, push_payload);

        // Verify normal RPC send_frame still works cleanly after server pushes.
        let mut req_buf = [0u8; 128];
        let mut w = FrameWriter::new(&mut req_buf, 0xCAFE, 42, 0, 0).unwrap();
        let mut walk_buf = [0u8; 32];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/status",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 32,
        }
        .encode(&mut read_buf)
        .unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();

        let resp_bytes = client.send_frame(&req_buf[..req_len]).await.unwrap();
        let resp = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops[1].body, b"online");

        server_task.abort();
    }

    #[tokio::test]
    async fn fetch_blob_parallel_downloads_512kib_8_chunks_across_two_peers_window_4() {
        use sxp_blob::{verify_blob, MemBlobStore};
        use sxp_ns::BlobProvider;

        struct StoreProvider(Arc<MemBlobStore>);
        impl BlobProvider for StoreProvider {
            fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
                let c = self.0.get_chunk(digest, chunk_index).ok()?;
                Some((c.total_chunks, c.data))
            }
        }

        // 512 KiB = exactly 8 chunks of 64 KiB.
        let payload: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xff) as u8)
            .collect();
        let mut store = MemBlobStore::new();
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 8);
        let shared_store = Arc::new(store);

        let mut servers = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..2 {
            let kp = Keypair::generate().unwrap();
            let pubkey = kp.public;
            let server = SxpUdpServer::bind("127.0.0.1:0", kp).await.unwrap();
            let addr = server.local_addr().unwrap();

            let cap =
                CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
            let session = Arc::new(Mutex::new(
                Session::new(cap, MemNamespace::new())
                    .with_blob_provider(Box::new(StoreProvider(Arc::clone(&shared_store)))),
            ));

            let handle = tokio::spawn(async move {
                let _ = server
                    .serve(move |req, resp| {
                        let mut s = session.lock().unwrap();
                        s.dispatch(req, resp, 100)
                    })
                    .await;
            });
            servers.push(handle);

            let client = Arc::new(SxpUdpClient::connect(addr, pubkey).await.unwrap());
            clients.push(client);
        }

        let downloaded = fetch_blob_parallel(&clients, meta.root_hash, 4)
            .await
            .unwrap();
        assert_eq!(downloaded.len(), 512 * 1024);
        assert_eq!(downloaded, payload);
        assert!(verify_blob(&meta.root_hash, &downloaded));

        for h in servers {
            h.abort();
        }
    }

    #[test]
    fn congestion_controller_slow_start_aimd_loss_and_clamping() {
        let mut cc = CongestionController::default();
        assert_eq!(cc.window(), 2);
        assert_eq!(cc.ssthresh(), 32.0);

        // Slow start: cwnd < ssthresh -> +1.0 per ACK.
        for expected in 3..=16 {
            cc.on_ack();
            assert_eq!(cc.window(), expected);
        }

        // Multiplicative decrease on loss: ssthresh = max(16/2, 2) = 8, cwnd = 8.
        cc.on_loss();
        assert_eq!(cc.ssthresh(), 8.0);
        assert_eq!(cc.window(), 8);

        // Congestion avoidance (AIMD): cwnd >= ssthresh -> +1/cwnd per ACK.
        let before = cc.cwnd();
        cc.on_ack();
        assert!((cc.cwnd() - (before + 1.0 / 8.0)).abs() < 1e-9);
        assert_eq!(cc.window(), 8);
        // 8 more ACKs advance window from 8 -> 9 (additive ~1 per RTT).
        for _ in 0..8 {
            cc.on_ack();
        }
        assert_eq!(cc.window(), 9);

        // Clamping at max_cwnd = 32 even under many ACKs.
        for _ in 0..2000 {
            cc.on_ack();
        }
        assert_eq!(cc.window(), 32);
        assert_eq!(cc.cwnd(), 32.0);

        // Repeated losses clamp at min_cwnd = 2 and never drop below 2.
        for _ in 0..10 {
            cc.on_loss();
        }
        assert_eq!(cc.window(), 2);
        assert_eq!(cc.ssthresh(), 2.0);
    }

    #[tokio::test]
    async fn fetch_blob_resumable_fetches_only_4_missing_chunks_of_512kib_blob() {
        use sxp_blob::{verify_blob, MemBlobStore};
        use sxp_ns::BlobProvider;

        struct TrackingProvider {
            store: Arc<MemBlobStore>,
            requested: Arc<Mutex<Vec<u32>>>,
        }
        impl BlobProvider for TrackingProvider {
            fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
                self.requested.lock().unwrap().push(chunk_index);
                let c = self.store.get_chunk(digest, chunk_index).ok()?;
                Some((c.total_chunks, c.data))
            }
        }

        // 512 KiB = exactly 8 chunks of 64 KiB.
        let payload: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(53).wrapping_add(7)) & 0xff) as u8)
            .collect();
        let mut store = MemBlobStore::new();
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 8);

        // Pre-seed 4 chunks (0, 1, 2, 3) as already downloaded locally.
        let existing_chunks: Vec<(u32, Vec<u8>)> = (0u32..4)
            .map(|idx| (idx, store.get_chunk(&meta.root_hash, idx).unwrap().data))
            .collect();

        let shared_store = Arc::new(store);
        let requested_chunks: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));

        let mut servers = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..2 {
            let kp = Keypair::generate().unwrap();
            let pubkey = kp.public;
            let server = SxpUdpServer::bind("127.0.0.1:0", kp).await.unwrap();
            let addr = server.local_addr().unwrap();

            let cap =
                CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
            let provider = TrackingProvider {
                store: Arc::clone(&shared_store),
                requested: Arc::clone(&requested_chunks),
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
            servers.push(handle);

            let client = Arc::new(SxpUdpClient::connect(addr, pubkey).await.unwrap());
            clients.push(client);
        }

        let downloaded = fetch_blob_resumable(&clients, meta.root_hash, 4, existing_chunks)
            .await
            .unwrap();
        assert_eq!(downloaded.len(), 512 * 1024);
        assert_eq!(downloaded, payload);
        assert!(verify_blob(&meta.root_hash, &downloaded));

        // Verify ONLY the 4 missing chunks (4, 5, 6, 7) were fetched over UDP!
        let mut fetched = requested_chunks.lock().unwrap().clone();
        fetched.sort_unstable();
        assert_eq!(fetched, vec![4, 5, 6, 7]);

        for h in servers {
            h.abort();
        }
    }

    #[test]
    fn buffer_pool_reuses_buffers_and_respects_max_cap() {
        let pool = BufferPool::new(4);
        assert!(pool.is_empty());
        assert_eq!(pool.max_buffers(), 4);

        // Acquire, write, release, and re-acquire: must reuse the same heap allocation.
        let mut b1 = pool.acquire(1024);
        b1.extend_from_slice(b"hello sxp");
        let ptr1 = b1.as_ptr();
        let cap1 = b1.capacity();
        pool.release(b1);
        assert_eq!(pool.len(), 1);

        let b2 = pool.acquire(512);
        assert!(b2.is_empty());
        assert_eq!(b2.as_ptr(), ptr1);
        assert_eq!(b2.capacity(), cap1);
        assert!(pool.is_empty());
        pool.release(b2);

        // Best-fit selection: smaller request picks smaller buffer over huge buffer.
        let huge = pool.acquire(64 * 1024);
        let huge_ptr = huge.as_ptr();
        pool.release(huge);
        assert_eq!(pool.len(), 2);

        let small_again = pool.acquire(512);
        assert_eq!(small_again.as_ptr(), ptr1);
        let huge_again = pool.acquire(32 * 1024);
        assert_eq!(huge_again.as_ptr(), huge_ptr);

        // Cap enforcement: releasing 10 buffers into a cap-4 pool retains only 4.
        pool.release(small_again);
        pool.release(huge_again);
        for _ in 0..8 {
            pool.release(Vec::with_capacity(2048));
        }
        assert_eq!(pool.len(), 4);
    }

    #[test]
    fn mtu_profile_auto_selection_and_payload_bounds() {
        // Loopback IPv4 & IPv6
        assert_eq!(
            MtuProfile::for_addr("127.0.0.1:9000".parse().unwrap()),
            MtuProfile::Loopback
        );
        assert_eq!(
            MtuProfile::for_addr("[::1]:9000".parse().unwrap()),
            MtuProfile::Loopback
        );

        // RFC1918 private LAN IPv4 & IPv6 ULA / link-local
        assert_eq!(
            MtuProfile::for_addr("10.0.1.5:9000".parse().unwrap()),
            MtuProfile::Lan
        );
        assert_eq!(
            MtuProfile::for_addr("172.16.4.2:9000".parse().unwrap()),
            MtuProfile::Lan
        );
        assert_eq!(
            MtuProfile::for_addr("192.168.1.42:9000".parse().unwrap()),
            MtuProfile::Lan
        );
        assert_eq!(
            MtuProfile::for_addr("[fd12:3456:789a::1]:9000".parse().unwrap()),
            MtuProfile::Lan
        );

        // Public WAN addresses
        assert_eq!(
            MtuProfile::for_addr("1.1.1.1:9000".parse().unwrap()),
            MtuProfile::Wan
        );
        assert_eq!(
            MtuProfile::for_addr("8.8.8.8:9000".parse().unwrap()),
            MtuProfile::Wan
        );
        assert_eq!(
            MtuProfile::for_addr("[2606:4700:4700::1111]:9000".parse().unwrap()),
            MtuProfile::Wan
        );

        // Payload sizes per OS
        assert_eq!(MtuProfile::Wan.max_frag_payload(), 1_200);
        assert_eq!(MtuProfile::Lan.max_frag_payload(), 8_400);
        #[cfg(target_os = "linux")]
        assert_eq!(MtuProfile::Loopback.max_frag_payload(), 56_000);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(MtuProfile::Loopback.max_frag_payload(), 8_400);
    }

    #[tokio::test]
    async fn session_ticket_roundtrip_reconnect_reuses_keypair_and_seeds_srtt() {
        let server_kp = Keypair::generate().unwrap();
        let server_pub = server_kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", server_kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let mut ns = MemNamespace::new();
        ns.insert("/hello", b"resumed-ok".to_vec());
        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));

        let server_session = Arc::clone(&session);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    let mut s = server_session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client1 = SxpUdpClient::connect(addr, server_pub).await.unwrap();
        assert_eq!(client1.mtu_profile(), MtuProfile::Loopback);
        client1.set_mtu_profile(MtuProfile::Wan);
        assert_eq!(client1.mtu_profile(), MtuProfile::Wan);

        let mut ticket = client1.export_ticket();
        assert_eq!(ticket.remote_addr, addr);
        assert_eq!(ticket.remote_pubkey, server_pub);
        assert_eq!(ticket.local_keypair.public, client1.local_public_key());

        // Set a synthetic cached SRTT to verify pre-seeding on reconnect.
        ticket.srtt_ms = 80.0;
        drop(client1);

        let client2 = SxpUdpClient::connect_with_ticket(&ticket).await.unwrap();
        assert_eq!(client2.local_public_key(), ticket.local_keypair.public);
        // Pre-seeded 80ms blended with ~0.2ms loopback handshake -> ~70ms (not unseeded ~0.2ms).
        assert!(
            client2.srtt_ms() > 50.0 && client2.srtt_ms() < 85.0,
            "expected pre-seeded SRTT near 70ms, got {}",
            client2.srtt_ms()
        );

        // Verify live RPC works over the resumed client (including Wan MTU fragmentation).
        client2.set_mtu_profile(MtuProfile::Wan);
        let mut req_buf = [0u8; 128];
        let mut w = FrameWriter::new(&mut req_buf, 0x7777, 1, 0, 0).unwrap();
        let mut walk_buf = [0u8; 32];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/hello",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 32,
        }
        .encode(&mut read_buf)
        .unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();

        let resp_bytes = client2.send_frame(&req_buf[..req_len]).await.unwrap();
        let resp = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = resp.ops().collect();
        assert_eq!(ops[1].body, b"resumed-ok");

        server_task.abort();
    }

    #[tokio::test]
    async fn fetch_blob_resumable_packs_compound_batched_hash_fetch_frames() {
        use std::sync::atomic::AtomicUsize;
        use sxp_blob::{verify_blob, MemBlobStore};
        use sxp_ns::BlobProvider;

        struct StoreProvider(Arc<MemBlobStore>);
        impl BlobProvider for StoreProvider {
            fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
                let c = self.0.get_chunk(digest, chunk_index).ok()?;
                Some((c.total_chunks, c.data))
            }
        }

        // 512 KiB = 8 chunks of 64 KiB.
        let payload: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(29).wrapping_add(11)) & 0xff) as u8)
            .collect();
        let mut store = MemBlobStore::new();
        let meta = store.put(&payload);
        assert_eq!(meta.chunk_count, 8);
        let shared_store = Arc::new(store);

        let kp = Keypair::generate().unwrap();
        let pubkey = kp.public;
        let server = SxpUdpServer::bind("127.0.0.1:0", kp).await.unwrap();
        let addr = server.local_addr().unwrap();

        let cap = CapToken::mint(NodeId([1u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(
            Session::new(cap, MemNamespace::new())
                .with_blob_provider(Box::new(StoreProvider(Arc::clone(&shared_store)))),
        ));
        let frame_count = Arc::new(AtomicUsize::new(0));
        let server_frames = Arc::clone(&frame_count);

        let handle = tokio::spawn(async move {
            let _ = server
                .serve(move |req, resp| {
                    server_frames.fetch_add(1, Ordering::SeqCst);
                    let mut s = session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client = Arc::new(SxpUdpClient::connect(addr, pubkey).await.unwrap());
        let downloaded = fetch_blob_resumable(&[client], meta.root_hash, 4, Vec::new())
            .await
            .unwrap();
        assert_eq!(downloaded, payload);
        assert!(verify_blob(&meta.root_hash, &downloaded));

        // 1 probe frame (chunk 0) + 2 compound batched frames (chunks 1..=4, 5..=7) = 3 frames total!
        let total_frames = frame_count.load(Ordering::SeqCst);
        assert!(
            total_frames <= 4,
            "expected compound batched HashFetch to use <= 4 frames for 8 chunks, got {total_frames}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn live_udp_two_hop_onion_circuit_executes_walk_read_clunk() {
        use sxp_wire::payload::{ReadReq, WalkReq};

        // Relay server (never sees the SXP payload, only forwards to exit)
        let relay_kp = Keypair::generate().unwrap();
        let relay_pub = relay_kp.public;
        let relay_server = SxpUdpServer::bind("127.0.0.1:0", relay_kp).await.unwrap();
        let relay_addr = relay_server.local_addr().unwrap();
        let relay_handle = tokio::spawn(async move {
            let _ = relay_server
                .serve(|_req, _resp| Err(WireError::BufferTooSmall))
                .await;
        });

        // Exit server with a real MemNamespace
        let exit_kp = Keypair::generate().unwrap();
        let exit_pub = exit_kp.public;
        let exit_server = SxpUdpServer::bind("127.0.0.1:0", exit_kp).await.unwrap();
        let exit_addr = exit_server.local_addr().unwrap();

        let mut ns = MemNamespace::new();
        ns.insert("/secret/msg", b"hello-over-2-hop-onion".to_vec());
        let cap = CapToken::mint(NodeId([7u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));
        let exit_handle = tokio::spawn(async move {
            let _ = exit_server
                .serve(move |req, resp| {
                    let mut s = session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        // Build a real SXP compound Walk + Read + Clunk request frame
        let mut req_buf = [0u8; 256];
        let mut walk_buf = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/secret/msg",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 1024,
        }
        .encode(&mut read_buf)
        .unwrap();
        let mut fw = FrameWriter::new(&mut req_buf, 1, 42, 0, 0).unwrap();
        fw.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = fw.finish().unwrap();

        let hops = vec![
            onion::OnionHop {
                addr: relay_addr,
                noise_pubkey: relay_pub,
            },
            onion::OnionHop {
                addr: exit_addr,
                noise_pubkey: exit_pub,
            },
        ];

        let resp_bytes = onion::send_via_onion(&hops, &req_buf[..req_len])
            .await
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(ops.len(), 3);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"hello-over-2-hop-onion");

        relay_handle.abort();
        exit_handle.abort();
    }

    #[tokio::test]
    async fn live_udp_stun_query_returns_verified_observed_addr() {
        let kp = Keypair::generate().unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
        let expected_node_id = signing_key.verifying_key().to_bytes();

        let server = SxpUdpServer::bind("127.0.0.1:0", kp)
            .await
            .unwrap()
            .with_signing_key(signing_key);
        let server_addr = server.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let _ = server
                .serve(|_req, _resp| Err(WireError::BufferTooSmall))
                .await;
        });

        let stun = nat::query_stun(server_addr).await.unwrap();
        assert_eq!(stun.responder_node_id, expected_node_id);
        assert_eq!(stun.observed_addr.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_ne!(stun.observed_addr.port(), 0);

        handle.abort();
    }

    #[tokio::test]
    async fn live_udp_onion_reply_is_opaque_to_relay_and_rejects_bit_flip() {
        use std::sync::atomic::AtomicBool;
        use sxp_wire::payload::{ReadReq, WalkReq};

        let secret_body = b"ultra-confidential-onion-reply-payload";

        // Exit server hosting the secret file.
        let exit_kp = Keypair::generate().unwrap();
        let exit_pub = exit_kp.public;
        let exit_server = SxpUdpServer::bind("127.0.0.1:0", exit_kp).await.unwrap();
        let exit_addr = exit_server.local_addr().unwrap();

        let mut ns = MemNamespace::new();
        ns.insert("/vault/secret", secret_body.to_vec());
        let cap = CapToken::mint(NodeId([9u8; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));
        let exit_handle = tokio::spawn(async move {
            let _ = exit_server
                .serve(move |req, resp| {
                    let mut s = session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        // Eavesdropping intermediate relay that captures raw X9OR wire bytes and
        // optionally flips 1 bit in the X9OR reply to verify AEAD tamper rejection.
        let relay_kp = Keypair::generate().unwrap();
        let relay_pub = relay_kp.public;
        let relay_priv = relay_kp.private;
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();

        let captured_x9or: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let tamper_mode = Arc::new(AtomicBool::new(false));
        let relay_captured = Arc::clone(&captured_x9or);
        let relay_tamper = Arc::clone(&tamper_mode);
        let relay_handle = tokio::spawn(async move {
            let mut routes: HashMap<u64, SocketAddr> = HashMap::new();
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, from)) = relay_sock.recv_from(&mut buf).await else {
                    break;
                };
                let pkt = &buf[..n];
                if pkt.len() >= 4 && pkt[..4] == onion::ONION_MAGIC {
                    if let Ok(onion::OnionPeel::Forward {
                        circuit_id,
                        next_hop,
                        inner_packet,
                    }) = onion::peel_onion(&relay_priv, pkt)
                    {
                        routes.insert(circuit_id, from);
                        let _ = relay_sock.send_to(&inner_packet, next_hop).await;
                    }
                } else if pkt.len() >= 4 && pkt[..4] == onion::ONION_REPLY_MAGIC {
                    if let Some((circuit_id, _)) = onion::decode_onion_reply(pkt) {
                        let mut reply_wire = pkt.to_vec();
                        relay_captured.lock().unwrap().push(reply_wire.clone());
                        if relay_tamper.load(Ordering::SeqCst) {
                            let last = reply_wire.len() - 1;
                            reply_wire[last] ^= 0x01;
                        }
                        if let Some(&client_addr) = routes.get(&circuit_id) {
                            let _ = relay_sock.send_to(&reply_wire, client_addr).await;
                        }
                    }
                }
            }
        });

        let mut req_buf = [0u8; 256];
        let mut walk_buf = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/vault/secret",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 1024,
        }
        .encode(&mut read_buf)
        .unwrap();
        let mut fw = FrameWriter::new(&mut req_buf, 1, 77, 0, 0).unwrap();
        fw.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = fw.finish().unwrap();

        let hops = vec![
            onion::OnionHop {
                addr: relay_addr,
                noise_pubkey: relay_pub,
            },
            onion::OnionHop {
                addr: exit_addr,
                noise_pubkey: exit_pub,
            },
        ];

        // 1. Legitimate 2-hop request succeeds and returns decrypted plaintext.
        let resp_bytes = onion::send_via_onion(&hops, &req_buf[..req_len])
            .await
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(ops[1].body, secret_body);

        // Verify the intermediate relay NEVER saw the plaintext response inside X9OR.
        {
            let captured = captured_x9or.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(&captured[0][..4], &onion::ONION_REPLY_MAGIC);
            assert!(
                !captured[0]
                    .windows(secret_body.len())
                    .any(|w| w == secret_body),
                "intermediate relay must never see plaintext response on the wire"
            );
        }

        // 2. Flipping 1 bit in X9OR at the relay must be rejected by AEAD authentication.
        tamper_mode.store(true, Ordering::SeqCst);
        let tampered_res = onion::send_via_onion(&hops, &req_buf[..req_len]).await;
        assert!(
            tampered_res.is_err(),
            "bit-flipped X9OR reply must be rejected with TransportError"
        );

        relay_handle.abort();
        exit_handle.abort();
    }

    #[tokio::test]
    async fn live_udp_nat_rendezvous_hole_punch_and_encrypted_sxp_exchange() {
        use sxp_wire::payload::{ReadReq, WalkReq};

        // 1. Start a seed SxpUdpServer that coordinates PunchOffer NAT rendezvous.
        let seed_kp = Keypair::generate().unwrap();
        let seed_server = SxpUdpServer::bind("127.0.0.1:0", seed_kp).await.unwrap();
        let seed_addr = seed_server.local_addr().unwrap();
        let seed_handle = tokio::spawn(async move {
            let _ = seed_server
                .serve(|_req, _resp| Err(WireError::BufferTooSmall))
                .await;
        });

        // 2. Peer A and Peer B bind their own UDP sockets and register with the seed.
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let node_id_a = [0xA1u8; 32];
        let node_id_b = [0xB2u8; 32];

        let (peer_b_seen_by_a, peer_a_seen_by_b) = tokio::join!(
            nat::rendezvous_with_seed(
                &sock_a,
                seed_addr,
                node_id_a,
                node_id_b,
                Duration::from_secs(3),
            ),
            nat::rendezvous_with_seed(
                &sock_b,
                seed_addr,
                node_id_b,
                node_id_a,
                Duration::from_secs(3),
            ),
        );
        let peer_b_addr = peer_b_seen_by_a.unwrap();
        let peer_a_addr = peer_a_seen_by_b.unwrap();
        assert_eq!(peer_b_addr, addr_b);
        assert_eq!(peer_a_addr, addr_a);

        // 3. Both peers execute a simultaneous UDP hole-punch burst toward each other.
        let (punch_a, punch_b) = tokio::join!(
            nat::hole_punch_burst(&sock_a, peer_b_addr, 3, Duration::from_millis(5)),
            nat::hole_punch_burst(&sock_b, peer_a_addr, 3, Duration::from_millis(5)),
        );
        punch_a.unwrap();
        punch_b.unwrap();

        // 4. Peer A promotes its punched UDP socket to an encrypted SxpUdpServer,
        //    and Peer B connects over its punched UDP socket using SxpUdpClient.
        let peer_a_kp = Keypair::generate().unwrap();
        let peer_a_pub = peer_a_kp.public;
        let peer_a_server = SxpUdpServer::from_socket(sock_a, peer_a_kp);

        let mut ns = MemNamespace::new();
        ns.insert("/p2p/greeting", b"direct-over-punched-nat".to_vec());
        let cap = CapToken::mint(NodeId(node_id_a), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap();
        let session = Arc::new(Mutex::new(Session::new(cap, ns)));
        let peer_a_handle = tokio::spawn(async move {
            let _ = peer_a_server
                .serve(move |req, resp| {
                    let mut s = session.lock().unwrap();
                    s.dispatch(req, resp, 100)
                })
                .await;
        });

        let client_b = SxpUdpClient::connect_with_socket(sock_b, peer_a_addr, peer_a_pub)
            .await
            .unwrap();

        // 5. Exchange a real encrypted Noise_IK SXP frame (Walk + Read + Clunk).
        let mut req_buf = [0u8; 256];
        let mut walk_buf = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/p2p/greeting",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 1024,
        }
        .encode(&mut read_buf)
        .unwrap();
        let mut fw = FrameWriter::new(&mut req_buf, 0x9001, 1, 0, 0).unwrap();
        fw.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = fw.finish().unwrap();

        let resp_bytes = client_b.send_frame(&req_buf[..req_len]).await.unwrap();
        let view = FrameView::parse_and_validate(&resp_bytes).unwrap();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(ops.len(), 3);
        assert_eq!(Status::from_u16(ops[0].header.status), Status::Ok);
        assert_eq!(Status::from_u16(ops[1].header.status), Status::Ok);
        assert_eq!(ops[1].body, b"direct-over-punched-nat");

        peer_a_handle.abort();
        seed_handle.abort();
    }
}
