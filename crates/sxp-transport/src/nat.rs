//! Ed25519-signed STUN reflexive address discovery and direct P2P UDP hole-punching.
//!
//! Allows SXP nodes behind home/CGNAT routers to discover their reflexive public
//! `SocketAddr` from any peer via cryptographically authenticated [`StunResponse`]
//! messages (strictly verified with Ed25519 to prevent IP spoofing), then punch
//! direct bidirectional UDP holes using [`hole_punch_burst`].

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tokio::net::UdpSocket;

use crate::TransportError;

static NEXT_STUN_SEED: AtomicU64 = AtomicU64::new(1);

const STUN_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// 4-byte magic prefix identifying an SXP NAT traversal / STUN packet (`"X9NP"`).
pub const NAT_MAGIC: [u8; 4] = *b"X9NP";

/// IPv4 address tag inside NAT traversal wire messages.
const IP_KIND_V4: u8 = 4;

/// IPv6 address tag inside NAT traversal wire messages.
const IP_KIND_V6: u8 = 6;

/// Wire length of a `StunRequest` or `PunchPing` datagram: `magic(4) + kind(1) + nonce(8)`.
const NONCE_MSG_LEN: usize = 4 + 1 + 8;

/// Wire length of a `PunchOffer` rendezvous registration datagram:
/// `magic(4) + kind(1) + nonce(8) + requester_node_id(32) + target_node_id(32)`.
const PUNCH_RENDEZVOUS_LEN: usize = 4 + 1 + 8 + 32 + 32;

/// Fixed overhead of a `StunResponse` excluding the variable-length IP bytes:
/// `magic(4) + kind(1) + nonce(8) + ip_kind(1) + port(2) + responder_node_id(32) + timestamp(8) + signature(64)`.
const STUN_RESP_BASE_LEN: usize = 4 + 1 + 8 + 1 + 2 + 32 + 8 + 64;

/// Message discriminator for SXP NAT traversal datagrams.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMsgKind {
    /// Request the responder to echo back our observed reflexive [`SocketAddr`].
    StunRequest = 1,
    /// Ed25519-signed response reporting the requester's observed [`SocketAddr`].
    StunResponse = 2,
    /// Signaling offer proposing a peer address and coordination nonce for hole-punching.
    PunchOffer = 3,
    /// Lightweight UDP keepalive/probe packet used to open NAT pinholes.
    PunchPing = 4,
}

impl NatMsgKind {
    /// Convert a raw wire byte into a [`NatMsgKind`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::StunRequest),
            2 => Some(Self::StunResponse),
            3 => Some(Self::PunchOffer),
            4 => Some(Self::PunchPing),
            _ => None,
        }
    }
}

/// Ed25519-signed reflexive address response from an SXP STUN responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunResponse {
    /// Request nonce echoed back and covered by `signature` to prevent replay.
    pub nonce: u64,
    /// Reflexive public [`SocketAddr`] observed by the responder.
    pub observed_addr: SocketAddr,
    /// Self-certifying Ed25519 public key (`node_id`) of the responder.
    pub responder_node_id: [u8; 32],
    /// Responder's Unix timestamp in seconds when the observation was made.
    pub timestamp: u64,
    /// Ed25519 signature over the canonical response header and fields.
    pub signature: [u8; 64],
}

/// Encode a STUN discovery request containing a caller-generated `nonce`.
pub fn encode_stun_request(nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(NONCE_MSG_LEN);
    out.extend_from_slice(&NAT_MAGIC);
    out.push(NatMsgKind::StunRequest as u8);
    out.extend_from_slice(&nonce.to_le_bytes());
    out
}

/// Decode a STUN discovery request, returning its `nonce` if valid.
pub fn decode_stun_request(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != NONCE_MSG_LEN
        || bytes[..4] != NAT_MAGIC
        || bytes[4] != NatMsgKind::StunRequest as u8
    {
        return None;
    }
    Some(u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]))
}

/// Construct and Ed25519-sign a [`StunResponse`] for `observed_addr` bound to `nonce`.
pub fn build_signed_stun_response(
    nonce: u64,
    observed_addr: SocketAddr,
    signing_key: &SigningKey,
    timestamp: u64,
) -> StunResponse {
    let responder_node_id = signing_key.verifying_key().to_bytes();
    let payload = stun_response_signing_payload(nonce, observed_addr, &responder_node_id, timestamp);
    let signature = signing_key.sign(&payload).to_bytes();
    StunResponse {
        nonce,
        observed_addr,
        responder_node_id,
        timestamp,
        signature,
    }
}

/// Serialize a [`StunResponse`] into its canonical wire representation.
pub fn encode_stun_response(resp: &StunResponse) -> Vec<u8> {
    let mut out = stun_response_signing_payload(
        resp.nonce,
        resp.observed_addr,
        &resp.responder_node_id,
        resp.timestamp,
    );
    out.extend_from_slice(&resp.signature);
    out
}

/// Decode a wire-encoded [`StunResponse`], verify that its `nonce` matches
/// `expected_nonce`, and strictly verify its Ed25519 signature against
/// `responder_node_id` using [`VerifyingKey::verify_strict`].
pub fn decode_and_verify_stun_response(
    bytes: &[u8],
    expected_nonce: u64,
) -> Option<StunResponse> {
    if bytes.len() < STUN_RESP_BASE_LEN + 4
        || bytes[..4] != NAT_MAGIC
        || bytes[4] != NatMsgKind::StunResponse as u8
    {
        return None;
    }

    let nonce = u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]);
    if nonce != expected_nonce {
        return None;
    }

    let (observed_addr, addr_len) = decode_socket_addr(&bytes[13..])?;
    let expected_total_len = 13 + addr_len + 32 + 8 + 64;
    if bytes.len() != expected_total_len {
        return None;
    }

    let mut cursor = 13 + addr_len;
    let mut responder_node_id = [0u8; 32];
    responder_node_id.copy_from_slice(&bytes[cursor..cursor + 32]);
    cursor += 32;

    let timestamp = u64::from_le_bytes([
        bytes[cursor],
        bytes[cursor + 1],
        bytes[cursor + 2],
        bytes[cursor + 3],
        bytes[cursor + 4],
        bytes[cursor + 5],
        bytes[cursor + 6],
        bytes[cursor + 7],
    ]);
    cursor += 8;

    let signed_payload = &bytes[..cursor];
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[cursor..cursor + 64]);

    let verifying_key = VerifyingKey::from_bytes(&responder_node_id).ok()?;
    let sig = Signature::from_bytes(&signature);
    verifying_key.verify_strict(signed_payload, &sig).ok()?;

    Some(StunResponse {
        nonce,
        observed_addr,
        responder_node_id,
        timestamp,
        signature,
    })
}

/// Rendezvous registration sent via `NatMsgKind::PunchOffer` (`X9NP` + `3`) to a seed
/// server so two NAT-ed peers can discover each other's observed reflexive endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchRendezvous {
    /// Caller-generated coordination nonce echoed back in the seed's `PunchOffer` reply.
    pub nonce: u64,
    /// 32-byte identity (`node_id`) of the registering peer.
    pub requester_node_id: [u8; 32],
    /// 32-byte identity (`node_id`) of the target peer to hole-punch with.
    pub target_node_id: [u8; 32],
}

/// Encode a `PunchOffer` rendezvous registration datagram for a seed server.
pub fn encode_punch_rendezvous(req: &PunchRendezvous) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUNCH_RENDEZVOUS_LEN);
    out.extend_from_slice(&NAT_MAGIC);
    out.push(NatMsgKind::PunchOffer as u8);
    out.extend_from_slice(&req.nonce.to_le_bytes());
    out.extend_from_slice(&req.requester_node_id);
    out.extend_from_slice(&req.target_node_id);
    out
}

/// Decode a `PunchOffer` rendezvous registration datagram, returning [`PunchRendezvous`] if valid.
pub fn decode_punch_rendezvous(bytes: &[u8]) -> Option<PunchRendezvous> {
    if bytes.len() != PUNCH_RENDEZVOUS_LEN
        || bytes[..4] != NAT_MAGIC
        || bytes[4] != NatMsgKind::PunchOffer as u8
    {
        return None;
    }
    let nonce = u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]);
    let mut requester_node_id = [0u8; 32];
    requester_node_id.copy_from_slice(&bytes[13..45]);
    let mut target_node_id = [0u8; 32];
    target_node_id.copy_from_slice(&bytes[45..77]);
    Some(PunchRendezvous {
        nonce,
        requester_node_id,
        target_node_id,
    })
}

/// Register `requester_node_id` with a seed server at `seed_addr` using `socket` and wait
/// for the seed to pair us with `target_node_id`, returning `target_node_id`'s observed
/// reflexive [`SocketAddr`].
///
/// Using the caller's own `socket` ensures the seed observes the exact NAT-mapped endpoint
/// that will subsequently be used for [`hole_punch_burst`] and encrypted SXP traffic.
pub async fn rendezvous_with_seed(
    socket: &UdpSocket,
    seed_addr: SocketAddr,
    requester_node_id: [u8; 32],
    target_node_id: [u8; 32],
    timeout: Duration,
) -> Result<SocketAddr, TransportError> {
    let seq = NEXT_STUN_SEED.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one(seq);
    let req = encode_punch_rendezvous(&PunchRendezvous {
        nonce,
        requester_node_id,
        target_node_id,
    });
    socket.send_to(&req, seed_addr).await?;

    let deadline = Instant::now() + timeout;
    let resend_interval = Duration::from_millis(250);
    let mut rx_buf = [0u8; 512];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        let step = remaining.min(resend_interval);
        match tokio::time::timeout(step, socket.recv_from(&mut rx_buf)).await {
            Ok(Ok((n, _from))) => {
                if let Some((peer_addr, resp_nonce)) = decode_punch_offer(&rx_buf[..n]) {
                    if resp_nonce == nonce {
                        return Ok(peer_addr);
                    }
                }
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(TransportError::Timeout);
                }
                socket.send_to(&req, seed_addr).await?;
            }
        }
    }
}

/// Encode a `PunchOffer` signaling datagram advertising `peer_addr` and coordination `nonce`.
pub fn encode_punch_offer(peer_addr: SocketAddr, nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 8 + 19);
    out.extend_from_slice(&NAT_MAGIC);
    out.push(NatMsgKind::PunchOffer as u8);
    out.extend_from_slice(&nonce.to_le_bytes());
    encode_socket_addr(&mut out, peer_addr);
    out
}

/// Decode a `PunchOffer` signaling datagram, returning `(peer_addr, nonce)` if valid.
pub fn decode_punch_offer(bytes: &[u8]) -> Option<(SocketAddr, u64)> {
    if bytes.len() < 4 + 1 + 8 + 7
        || bytes[..4] != NAT_MAGIC
        || bytes[4] != NatMsgKind::PunchOffer as u8
    {
        return None;
    }
    let nonce = u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]);
    let (addr, consumed) = decode_socket_addr(&bytes[13..])?;
    if bytes.len() != 13 + consumed {
        return None;
    }
    Some((addr, nonce))
}

/// Encode a lightweight `PunchPing` UDP hole-punching probe datagram.
pub fn encode_punch_ping(nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(NONCE_MSG_LEN);
    out.extend_from_slice(&NAT_MAGIC);
    out.push(NatMsgKind::PunchPing as u8);
    out.extend_from_slice(&nonce.to_le_bytes());
    out
}

/// Decode a `PunchPing` UDP probe datagram, returning its `nonce` if valid.
pub fn decode_punch_ping(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != NONCE_MSG_LEN
        || bytes[..4] != NAT_MAGIC
        || bytes[4] != NatMsgKind::PunchPing as u8
    {
        return None;
    }
    Some(u64::from_le_bytes([
        bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
    ]))
}

/// Transmit a burst of `PunchPing` UDP packets to `peer_addr` to open a NAT mapping
/// for direct peer-to-peer SXP datagrams.
pub async fn hole_punch_burst(
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    attempts: usize,
    interval: Duration,
) -> Result<(), TransportError> {
    for attempt in 0..attempts {
        let ping = encode_punch_ping(attempt as u64);
        socket.send_to(&ping, peer_addr).await?;
        if attempt + 1 < attempts && !interval.is_zero() {
            tokio::time::sleep(interval).await;
        }
    }
    Ok(())
}

/// Query an SXP node at `seed_addr` for our observed reflexive [`SocketAddr`],
/// strictly verifying the responder's Ed25519 signature and echoed nonce (3-second timeout).
pub async fn query_stun(seed_addr: SocketAddr) -> Result<StunResponse, TransportError> {
    let bind_addr = if seed_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;

    let seq = NEXT_STUN_SEED.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one(seq);
    let req = encode_stun_request(nonce);
    socket.send_to(&req, seed_addr).await?;

    let deadline = Instant::now() + STUN_QUERY_TIMEOUT;
    let mut rx_buf = [0u8; 512];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
            Ok(Ok((n, _from))) => {
                if let Some(resp) = decode_and_verify_stun_response(&rx_buf[..n], nonce) {
                    return Ok(resp);
                }
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => return Err(TransportError::Timeout),
        }
    }
}

fn stun_response_signing_payload(
    nonce: u64,
    observed_addr: SocketAddr,
    responder_node_id: &[u8; 32],
    timestamp: u64,
) -> Vec<u8> {
    let ip_len = match observed_addr {
        SocketAddr::V4(_) => 4,
        SocketAddr::V6(_) => 16,
    };
    let mut out = Vec::with_capacity(4 + 1 + 8 + 1 + ip_len + 2 + 32 + 8);
    out.extend_from_slice(&NAT_MAGIC);
    out.push(NatMsgKind::StunResponse as u8);
    out.extend_from_slice(&nonce.to_le_bytes());
    encode_socket_addr(&mut out, observed_addr);
    out.extend_from_slice(responder_node_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out
}

fn encode_socket_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V4(v4) => {
            buf.push(IP_KIND_V4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_le_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(IP_KIND_V6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_le_bytes());
        }
    }
}

fn decode_socket_addr(bytes: &[u8]) -> Option<(SocketAddr, usize)> {
    let &family = bytes.first()?;
    match family {
        IP_KIND_V4 => {
            if bytes.len() < 1 + 4 + 2 {
                return None;
            }
            let ip = Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            let port = u16::from_le_bytes([bytes[5], bytes[6]]);
            Some((SocketAddr::V4(SocketAddrV4::new(ip, port)), 7))
        }
        IP_KIND_V6 => {
            if bytes.len() < 1 + 16 + 2 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_le_bytes([bytes[17], bytes[18]]);
            Some((SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)), 19))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_request_roundtrip_and_validation() {
        let nonce = 0x1234_5678_9ABC_DEF0u64;
        let encoded = encode_stun_request(nonce);
        assert_eq!(&encoded[..4], &NAT_MAGIC);
        assert_eq!(decode_stun_request(&encoded), Some(nonce));

        // Bad magic rejected
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(decode_stun_request(&bad_magic), None);

        // Wrong kind rejected
        let mut wrong_kind = encoded.clone();
        wrong_kind[4] = NatMsgKind::PunchPing as u8;
        assert_eq!(decode_stun_request(&wrong_kind), None);

        // Truncated or trailing bytes rejected
        assert_eq!(decode_stun_request(&encoded[..12]), None);
        let mut extra = encoded;
        extra.push(0);
        assert_eq!(decode_stun_request(&extra), None);
    }

    #[test]
    fn stun_response_ed25519_sign_verify_ipv4_and_ipv6() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let nonce = 0xCAFE_BABE_0000_0007u64;
        let ts = 1_750_000_123u64;

        for observed in [
            "203.0.113.42:51820".parse::<SocketAddr>().unwrap(),
            "[2001:db8:abcd::9]:44321".parse::<SocketAddr>().unwrap(),
        ] {
            let resp = build_signed_stun_response(nonce, observed, &sk, ts);
            assert_eq!(resp.nonce, nonce);
            assert_eq!(resp.observed_addr, observed);
            assert_eq!(resp.responder_node_id, sk.verifying_key().to_bytes());
            assert_eq!(resp.timestamp, ts);

            let wire = encode_stun_response(&resp);
            assert_eq!(&wire[..4], &NAT_MAGIC);

            let verified = decode_and_verify_stun_response(&wire, nonce).unwrap();
            assert_eq!(verified, resp);

            // Wrong expected nonce rejected
            assert!(decode_and_verify_stun_response(&wire, nonce ^ 1).is_none());
        }
    }

    #[test]
    fn stun_response_rejects_tampering_and_forged_signature() {
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let nonce = 999_001u64;
        let observed: SocketAddr = "198.51.100.7:7070".parse().unwrap();
        let resp = build_signed_stun_response(nonce, observed, &sk, 1_700_000_000);
        let wire = encode_stun_response(&resp);

        // Tamper with observed IP byte (spoof attempt)
        let mut spoofed_ip = wire.clone();
        spoofed_ip[14] ^= 0x01;
        assert!(decode_and_verify_stun_response(&spoofed_ip, nonce).is_none());

        // Tamper with observed port
        let mut spoofed_port = wire.clone();
        spoofed_port[18] ^= 0x02;
        assert!(decode_and_verify_stun_response(&spoofed_port, nonce).is_none());

        // Tamper with timestamp
        let mut tampered_ts = wire.clone();
        tampered_ts[13 + 7 + 32] ^= 0x04;
        assert!(decode_and_verify_stun_response(&tampered_ts, nonce).is_none());

        // Tamper with signature
        let mut bad_sig = wire.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x80;
        assert!(decode_and_verify_stun_response(&bad_sig, nonce).is_none());

        // Swap responder_node_id to another key without re-signing
        let other_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let mut wrong_key = wire;
        wrong_key[13 + 7..13 + 7 + 32].copy_from_slice(&other_sk.verifying_key().to_bytes());
        assert!(decode_and_verify_stun_response(&wrong_key, nonce).is_none());
    }

    #[test]
    fn punch_offer_and_ping_roundtrip() {
        let addr: SocketAddr = "192.0.2.55:9090".parse().unwrap();
        let offer = encode_punch_offer(addr, 77);
        assert_eq!(decode_punch_offer(&offer), Some((addr, 77)));
        assert_eq!(decode_punch_rendezvous(&offer), None);

        let rendezvous = PunchRendezvous {
            nonce: 0x1122_3344_5566_7788,
            requester_node_id: [0xAA; 32],
            target_node_id: [0xBB; 32],
        };
        let encoded_rv = encode_punch_rendezvous(&rendezvous);
        assert_eq!(decode_punch_rendezvous(&encoded_rv), Some(rendezvous));
        assert_eq!(decode_punch_offer(&encoded_rv), None);

        let ping = encode_punch_ping(88);
        assert_eq!(decode_punch_ping(&ping), Some(88));
        assert_eq!(NatMsgKind::from_u8(1), Some(NatMsgKind::StunRequest));
        assert_eq!(NatMsgKind::from_u8(2), Some(NatMsgKind::StunResponse));
        assert_eq!(NatMsgKind::from_u8(3), Some(NatMsgKind::PunchOffer));
        assert_eq!(NatMsgKind::from_u8(4), Some(NatMsgKind::PunchPing));
        assert_eq!(NatMsgKind::from_u8(99), None);
    }

    #[tokio::test]
    async fn hole_punch_burst_delivers_expected_pings() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();

        hole_punch_burst(&sender, recv_addr, 3, Duration::from_millis(5))
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        for expected in 0..3u64 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(decode_punch_ping(&buf[..n]), Some(expected));
        }
    }
}
