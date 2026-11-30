//! Opt-in layered `Noise_N` onion routing for SXP UDP transport.
//!
//! Provides I2P-grade multi-hop privacy for sensitive traffic without taxing
//! direct LAN SXP speeds. Each hop is wrapped in an independent 0-RTT
//! `Noise_N_25519_ChaChaPoly_BLAKE2s` ephemeral-static layer (48 bytes of
//! cryptographic overhead per hop: 32-byte X25519 ephemeral public key +
//! 16-byte Poly1305 AEAD authentication tag).
//!
//! Each relay peels exactly one layer using its static X25519 private key:
//! - Intermediate relays (`Forward`) see only the `circuit_id`, the immediate
//!   `next_hop` [`SocketAddr`], and the opaque `inner_packet`.
//! - The final relay (`Exit`) recovers the `circuit_id` and raw SXP9 `payload`.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::TransportError;

static NEXT_CIRCUIT_SEED: AtomicU64 = AtomicU64::new(1);

const ONION_CLIENT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ONION_REPLY_DATAGRAM: usize = 65_535;

/// 4-byte magic prefix identifying a forward-bound SXP onion packet (`"X9ON"`).
pub const ONION_MAGIC: [u8; 4] = *b"X9ON";

/// 4-byte magic prefix identifying a return-path SXP onion reply (`"X9OR"`).
pub const ONION_REPLY_MAGIC: [u8; 4] = *b"X9OR";

/// One-way 0-RTT Noise pattern used for each stateless forward onion layer.
pub const ONION_NOISE_PATTERN: &str = "Noise_N_25519_ChaChaPoly_BLAKE2s";

/// 0-RTT PSK-authenticated Noise pattern used for end-to-end encrypted `X9OR` return-path replies.
///
/// The exit node seals the response with the per-circuit `reply_key` (PSK) and `circuit_id`
/// bound in the Noise prologue, producing a 48-byte overhead (`e` ephemeral key + Poly1305 tag)
/// that is completely opaque to all intermediate relays.
pub const ONION_REPLY_NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";

/// Cryptographic overhead added by each `Noise_N` layer:
/// 32-byte ephemeral X25519 public key + 16-byte ChaCha20-Poly1305 tag.
pub const ONION_LAYER_OVERHEAD: usize = 32 + 16;

/// Maximum Noise message size per the Noise Protocol Framework specification.
const MAX_NOISE_MSG_LEN: usize = 65_535;

/// Inner layer kind: forward `inner_packet` to `next_hop`.
const ONION_KIND_FORWARD: u8 = 0x01;

/// Inner layer kind: deliver `payload` locally at the exit node.
const ONION_KIND_EXIT: u8 = 0x02;

/// IPv4 address tag inside a `Forward` onion layer.
const IP_KIND_V4: u8 = 4;

/// IPv6 address tag inside a `Forward` onion layer.
const IP_KIND_V6: u8 = 6;

/// A single relay hop in an [`OnionCircuit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionHop {
    /// UDP socket address of this relay.
    pub addr: SocketAddr,
    /// Static X25519 Noise public key of this relay.
    pub noise_pubkey: [u8; 32],
}

/// Ordered sequence of relay hops forming an opt-in SXP onion circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionCircuit {
    /// Caller-chosen circuit identifier carried inside each layer.
    pub circuit_id: u64,
    /// Ordered hops from Entry (`hops[0]`) through intermediate relays to Exit (`hops[len - 1]`).
    pub hops: Vec<OnionHop>,
}

impl OnionCircuit {
    /// Construct a new [`OnionCircuit`], validating that at least one hop is present.
    pub fn new(circuit_id: u64, hops: Vec<OnionHop>) -> Result<Self, TransportError> {
        if hops.is_empty() {
            return Err(TransportError::Protocol(
                "onion circuit requires at least one hop".to_owned(),
            ));
        }
        Ok(Self { circuit_id, hops })
    }

    /// Return the UDP address of the entry hop, if the circuit is non-empty.
    pub fn entry_addr(&self) -> Option<SocketAddr> {
        self.hops.first().map(|h| h.addr)
    }

    /// Wrap `payload` in layered `Noise_N` encryption for every hop in this circuit.
    pub fn wrap(&self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        wrap_onion(&self.hops, self.circuit_id, payload)
    }

    /// Wrap `payload` in layered `Noise_N` encryption and return `(packet, reply_key)`
    /// for end-to-end encrypted `X9OR` return-path replies.
    pub fn wrap_with_reply_key(
        &self,
        payload: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), TransportError> {
        wrap_onion_with_reply_key(&self.hops, self.circuit_id, payload)
    }
}

/// Result of peeling one `Noise_N` onion layer at a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionPeel {
    /// Intermediate relay instruction: forward `inner_packet` verbatim to `next_hop`.
    Forward {
        circuit_id: u64,
        next_hop: SocketAddr,
        inner_packet: Vec<u8>,
    },
    /// Exit relay instruction: deliver the decrypted raw SXP9 `payload` and seal
    /// the return-path `X9OR` response end-to-end using `reply_key`.
    Exit {
        circuit_id: u64,
        reply_key: [u8; 32],
        payload: Vec<u8>,
    },
}

/// Wrap `payload` into a multi-hop `Noise_N` onion packet targeting `hops`,
/// embedding a freshly generated 32-byte per-circuit `reply_key` inside the
/// innermost Exit layer for end-to-end encrypted `X9OR` return-path replies.
///
/// Layers are sealed from the innermost Exit hop (`hops[hops.len() - 1]`) outward
/// to the Entry hop (`hops[0]`). Returns `(packet, reply_key)` where `packet`
/// begins with [`ONION_MAGIC`] and is ready to transmit to `hops[0].addr`.
pub fn wrap_onion_with_reply_key(
    hops: &[OnionHop],
    circuit_id: u64,
    payload: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), TransportError> {
    if hops.is_empty() {
        return Err(TransportError::Protocol(
            "onion circuit requires at least one hop".to_owned(),
        ));
    }

    let reply_key = crate::Keypair::generate()?.private;

    // Innermost layer: Exit (kind = 0x02 | circuit_id: u64 LE | reply_key: 32B | payload)
    let exit_hop = &hops[hops.len() - 1];
    let mut exit_plain = Vec::with_capacity(1 + 8 + 32 + payload.len());
    exit_plain.push(ONION_KIND_EXIT);
    exit_plain.extend_from_slice(&circuit_id.to_le_bytes());
    exit_plain.extend_from_slice(&reply_key);
    exit_plain.extend_from_slice(payload);

    let mut current_packet = seal_layer(&exit_hop.noise_pubkey, &exit_plain)?;

    // Outer layers: Forward (kind = 0x01 | circuit_id: u64 LE | ip_kind | ip | port: u16 LE | inner_packet)
    for idx in (0..hops.len() - 1).rev() {
        let next_addr = hops[idx + 1].addr;
        let addr_len = match next_addr {
            SocketAddr::V4(_) => 1 + 4 + 2,
            SocketAddr::V6(_) => 1 + 16 + 2,
        };
        let mut forward_plain = Vec::with_capacity(1 + 8 + addr_len + current_packet.len());
        forward_plain.push(ONION_KIND_FORWARD);
        forward_plain.extend_from_slice(&circuit_id.to_le_bytes());
        encode_socket_addr(&mut forward_plain, next_addr);
        forward_plain.extend_from_slice(&current_packet);

        current_packet = seal_layer(&hops[idx].noise_pubkey, &forward_plain)?;
    }

    Ok((current_packet, reply_key))
}

/// Wrap `payload` into a multi-hop `Noise_N` onion packet targeting `hops`.
///
/// Layers are sealed from the innermost Exit hop (`hops[hops.len() - 1]`) outward
/// to the Entry hop (`hops[0]`). The returned packet begins with [`ONION_MAGIC`]
/// and is ready to transmit to `hops[0].addr`.
pub fn wrap_onion(
    hops: &[OnionHop],
    circuit_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    wrap_onion_with_reply_key(hops, circuit_id, payload).map(|(pkt, _)| pkt)
}

/// Peel one `Noise_N` onion layer using `relay_private_key`.
///
/// Validates [`ONION_MAGIC`], authenticates and decrypts the outer `Noise_N`
/// envelope, and returns either [`OnionPeel::Forward`] (for intermediate relays)
/// or [`OnionPeel::Exit`] (for the final hop).
pub fn peel_onion(
    relay_private_key: &[u8; 32],
    packet: &[u8],
) -> Result<OnionPeel, TransportError> {
    if packet.len() < ONION_MAGIC.len() + ONION_LAYER_OVERHEAD {
        return Err(TransportError::Protocol(
            "onion packet too short".to_owned(),
        ));
    }
    if packet[..4] != ONION_MAGIC {
        return Err(TransportError::Protocol(
            "invalid onion packet magic".to_owned(),
        ));
    }

    let ciphertext = &packet[4..];
    if ciphertext.len() > MAX_NOISE_MSG_LEN {
        return Err(TransportError::Protocol(
            "onion layer exceeds maximum Noise message size".to_owned(),
        ));
    }

    let mut responder = snow::Builder::new(ONION_NOISE_PATTERN.parse()?)
        .local_private_key(relay_private_key)
        .build_responder()?;
    let mut plaintext = vec![0u8; ciphertext.len()];
    let plain_len = responder.read_message(ciphertext, &mut plaintext)?;
    plaintext.truncate(plain_len);

    if plaintext.len() < 1 + 8 {
        return Err(TransportError::Protocol(
            "decrypted onion layer is truncated".to_owned(),
        ));
    }

    let kind = plaintext[0];
    let circuit_id = u64::from_le_bytes([
        plaintext[1],
        plaintext[2],
        plaintext[3],
        plaintext[4],
        plaintext[5],
        plaintext[6],
        plaintext[7],
        plaintext[8],
    ]);

    match kind {
        ONION_KIND_FORWARD => {
            let (next_hop, consumed) = decode_socket_addr(&plaintext[9..])?;
            let inner_packet = plaintext[9 + consumed..].to_vec();
            Ok(OnionPeel::Forward {
                circuit_id,
                next_hop,
                inner_packet,
            })
        }
        ONION_KIND_EXIT => {
            if plaintext.len() < 1 + 8 + 32 {
                return Err(TransportError::Protocol(
                    "decrypted onion exit layer is truncated".to_owned(),
                ));
            }
            let mut reply_key = [0u8; 32];
            reply_key.copy_from_slice(&plaintext[9..41]);
            Ok(OnionPeel::Exit {
                circuit_id,
                reply_key,
                payload: plaintext[41..].to_vec(),
            })
        }
        other => Err(TransportError::Protocol(format!(
            "unknown onion layer kind: 0x{other:02x}"
        ))),
    }
}

/// Seal a return-path onion reply payload end-to-end using `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`
/// keyed with `reply_key` and bound to `circuit_id` via the Noise prologue.
///
/// The returned ciphertext (ephemeral X25519 pubkey + ChaCha20-Poly1305 AEAD ciphertext/tag)
/// is opaque to all intermediate relays and rejects any bit-flip or `circuit_id` substitution.
pub fn seal_onion_reply(
    reply_key: &[u8; 32],
    circuit_id: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let cipher_capacity = plaintext
        .len()
        .checked_add(ONION_LAYER_OVERHEAD)
        .ok_or_else(|| TransportError::Protocol("onion reply length overflow".to_owned()))?;
    if cipher_capacity > MAX_NOISE_MSG_LEN {
        return Err(TransportError::Protocol(format!(
            "onion reply size ({cipher_capacity} bytes) exceeds Noise limit ({MAX_NOISE_MSG_LEN})"
        )));
    }

    let mut initiator = snow::Builder::new(ONION_REPLY_NOISE_PATTERN.parse()?)
        .prologue(&circuit_id.to_le_bytes())
        .psk(0, reply_key)
        .build_initiator()?;

    let mut out = vec![0u8; cipher_capacity];
    let written = initiator.write_message(plaintext, &mut out)?;
    out.truncate(written);
    Ok(out)
}

/// Authenticate and decrypt an end-to-end sealed return-path onion reply using `reply_key`
/// and `circuit_id` (bound in the Noise prologue).
pub fn open_onion_reply(
    reply_key: &[u8; 32],
    circuit_id: u64,
    sealed: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if sealed.len() < ONION_LAYER_OVERHEAD {
        return Err(TransportError::Protocol(
            "sealed onion reply too short".to_owned(),
        ));
    }
    if sealed.len() > MAX_NOISE_MSG_LEN {
        return Err(TransportError::Protocol(
            "sealed onion reply exceeds maximum Noise message size".to_owned(),
        ));
    }

    let mut responder = snow::Builder::new(ONION_REPLY_NOISE_PATTERN.parse()?)
        .prologue(&circuit_id.to_le_bytes())
        .psk(0, reply_key)
        .build_responder()?;

    let mut plaintext = vec![0u8; sealed.len()];
    let plain_len = responder.read_message(sealed, &mut plaintext)?;
    plaintext.truncate(plain_len);
    Ok(plaintext)
}

/// Encode a lightweight onion reply envelope (`[ONION_REPLY_MAGIC][circuit_id: 8B LE][payload]`).
pub fn encode_onion_reply(circuit_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ONION_REPLY_MAGIC.len() + 8 + payload.len());
    out.extend_from_slice(&ONION_REPLY_MAGIC);
    out.extend_from_slice(&circuit_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode an onion reply envelope, returning `(circuit_id, payload)` if valid.
pub fn decode_onion_reply(packet: &[u8]) -> Option<(u64, &[u8])> {
    if packet.len() < ONION_REPLY_MAGIC.len() + 8 || packet[..4] != ONION_REPLY_MAGIC {
        return None;
    }
    let circuit_id = u64::from_le_bytes([
        packet[4], packet[5], packet[6], packet[7], packet[8], packet[9], packet[10], packet[11],
    ]);
    Some((circuit_id, &packet[12..]))
}

/// Send a raw SXP9 `payload` through a multi-hop `Noise_N` onion circuit over UDP
/// and await + decrypt the matching end-to-end encrypted `X9OR` return-path reply (3-second timeout).
pub async fn send_via_onion(hops: &[OnionHop], payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    let entry = hops.first().ok_or_else(|| {
        TransportError::Protocol("onion circuit requires at least one hop".to_owned())
    })?;

    let bind_addr = if entry.addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;

    let seq = NEXT_CIRCUIT_SEED.fetch_add(1, Ordering::Relaxed);
    let circuit_id = RandomState::new().hash_one(seq);
    let (packet, reply_key) = wrap_onion_with_reply_key(hops, circuit_id, payload)?;
    socket.send_to(&packet, entry.addr).await?;

    let deadline = Instant::now() + ONION_CLIENT_TIMEOUT;
    let mut rx_buf = vec![0u8; MAX_ONION_REPLY_DATAGRAM];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut rx_buf)).await {
            Ok(Ok((n, _from))) => {
                if let Some((cid, body)) = decode_onion_reply(&rx_buf[..n]) {
                    if cid == circuit_id {
                        return open_onion_reply(&reply_key, circuit_id, body);
                    }
                }
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => return Err(TransportError::Timeout),
        }
    }
}

/// Encrypt one onion layer with 0-RTT `Noise_N_25519_ChaChaPoly_BLAKE2s` and prepend [`ONION_MAGIC`].
fn seal_layer(remote_pubkey: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
    let cipher_capacity = plaintext
        .len()
        .checked_add(ONION_LAYER_OVERHEAD)
        .ok_or_else(|| TransportError::Protocol("onion layer length overflow".to_owned()))?;
    if cipher_capacity > MAX_NOISE_MSG_LEN {
        return Err(TransportError::Protocol(format!(
            "onion layer size ({cipher_capacity} bytes) exceeds Noise limit ({MAX_NOISE_MSG_LEN})"
        )));
    }

    let mut initiator = snow::Builder::new(ONION_NOISE_PATTERN.parse()?)
        .remote_public_key(remote_pubkey)
        .build_initiator()?;

    let mut out = vec![0u8; ONION_MAGIC.len() + cipher_capacity];
    out[..4].copy_from_slice(&ONION_MAGIC);
    let written = initiator.write_message(plaintext, &mut out[4..])?;
    out.truncate(ONION_MAGIC.len() + written);
    Ok(out)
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

fn decode_socket_addr(bytes: &[u8]) -> Result<(SocketAddr, usize), TransportError> {
    if bytes.is_empty() {
        return Err(TransportError::Protocol(
            "truncated onion next_hop address".to_owned(),
        ));
    }
    match bytes[0] {
        IP_KIND_V4 => {
            if bytes.len() < 1 + 4 + 2 {
                return Err(TransportError::Protocol(
                    "truncated IPv4 onion next_hop".to_owned(),
                ));
            }
            let ip = Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            let port = u16::from_le_bytes([bytes[5], bytes[6]]);
            Ok((SocketAddr::V4(SocketAddrV4::new(ip, port)), 7))
        }
        IP_KIND_V6 => {
            if bytes.len() < 1 + 16 + 2 {
                return Err(TransportError::Protocol(
                    "truncated IPv6 onion next_hop".to_owned(),
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_le_bytes([bytes[17], bytes[18]]);
            Ok((SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)), 19))
        }
        other => Err(TransportError::Protocol(format!(
            "invalid onion IP address family: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keypair;

    #[test]
    fn three_hop_onion_circuit_roundtrip_and_isolation() {
        let entry_kp = Keypair::generate().unwrap();
        let middle_kp = Keypair::generate().unwrap();
        let exit_kp = Keypair::generate().unwrap();

        let entry_addr: SocketAddr = "10.0.0.1:7070".parse().unwrap();
        let middle_addr: SocketAddr = "10.0.0.2:7071".parse().unwrap();
        let exit_addr: SocketAddr = "[2001:db8::3]:7072".parse().unwrap();

        let circuit_id = 0xDEAD_BEEF_CAFE_0001u64;
        let payload = b"SXP9-secret-frame-payload-0123456789";

        let circuit = OnionCircuit::new(
            circuit_id,
            vec![
                OnionHop {
                    addr: entry_addr,
                    noise_pubkey: entry_kp.public,
                },
                OnionHop {
                    addr: middle_addr,
                    noise_pubkey: middle_kp.public,
                },
                OnionHop {
                    addr: exit_addr,
                    noise_pubkey: exit_kp.public,
                },
            ],
        )
        .unwrap();

        assert_eq!(circuit.entry_addr(), Some(entry_addr));

        let (pkt_for_entry, expected_reply_key) = circuit.wrap_with_reply_key(payload).unwrap();
        assert_eq!(&pkt_for_entry[..4], &ONION_MAGIC);

        // Middle and Exit cannot peel Entry's outer layer.
        assert!(peel_onion(&middle_kp.private, &pkt_for_entry).is_err());
        assert!(peel_onion(&exit_kp.private, &pkt_for_entry).is_err());

        // Hop 1 (Entry) sees only Middle's address and an opaque inner packet.
        let pkt_for_middle = match peel_onion(&entry_kp.private, &pkt_for_entry).unwrap() {
            OnionPeel::Forward {
                circuit_id: cid,
                next_hop,
                inner_packet,
            } => {
                assert_eq!(cid, circuit_id);
                assert_eq!(next_hop, middle_addr);
                assert_eq!(&inner_packet[..4], &ONION_MAGIC);
                // Entry cannot see the final plaintext payload.
                assert!(!inner_packet
                    .windows(payload.len())
                    .any(|w| w == payload));
                inner_packet
            }
            OnionPeel::Exit { .. } => panic!("entry hop must peel as Forward"),
        };

        // Entry and Exit cannot peel Middle's layer.
        assert!(peel_onion(&entry_kp.private, &pkt_for_middle).is_err());
        assert!(peel_onion(&exit_kp.private, &pkt_for_middle).is_err());

        // Hop 2 (Middle) sees only Exit's IPv6 address and an opaque inner packet.
        let pkt_for_exit = match peel_onion(&middle_kp.private, &pkt_for_middle).unwrap() {
            OnionPeel::Forward {
                circuit_id: cid,
                next_hop,
                inner_packet,
            } => {
                assert_eq!(cid, circuit_id);
                assert_eq!(next_hop, exit_addr);
                assert_eq!(&inner_packet[..4], &ONION_MAGIC);
                assert!(!inner_packet
                    .windows(payload.len())
                    .any(|w| w == payload));
                inner_packet
            }
            OnionPeel::Exit { .. } => panic!("middle hop must peel as Forward"),
        };

        // Hop 3 (Exit) recovers the exact original SXP payload and per-circuit reply_key.
        match peel_onion(&exit_kp.private, &pkt_for_exit).unwrap() {
            OnionPeel::Exit {
                circuit_id: cid,
                reply_key,
                payload: recovered,
            } => {
                assert_eq!(cid, circuit_id);
                assert_eq!(reply_key, expected_reply_key);
                assert_eq!(recovered, payload);
            }
            OnionPeel::Forward { .. } => panic!("exit hop must peel as Exit"),
        }
    }

    #[test]
    fn onion_rejects_tampering_bad_magic_and_empty_circuit() {
        let entry_kp = Keypair::generate().unwrap();
        let exit_kp = Keypair::generate().unwrap();

        assert!(wrap_onion(&[], 1, b"hello").is_err());
        assert!(OnionCircuit::new(1, vec![]).is_err());

        let hops = vec![
            OnionHop {
                addr: "127.0.0.1:9001".parse().unwrap(),
                noise_pubkey: entry_kp.public,
            },
            OnionHop {
                addr: "127.0.0.1:9002".parse().unwrap(),
                noise_pubkey: exit_kp.public,
            },
        ];

        let pkt = wrap_onion(&hops, 42, b"SXP9-authenticated-payload").unwrap();

        // Bad magic rejected
        let mut bad_magic = pkt.clone();
        bad_magic[0] ^= 0xFF;
        assert!(peel_onion(&entry_kp.private, &bad_magic).is_err());

        // Flipping a bit in the ephemeral key rejected by Poly1305 AEAD
        let mut tampered_eph = pkt.clone();
        tampered_eph[4] ^= 0x01;
        assert!(peel_onion(&entry_kp.private, &tampered_eph).is_err());

        // Flipping a bit in the ciphertext / tag rejected by Poly1305 AEAD
        let mut tampered_tag = pkt.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert!(peel_onion(&entry_kp.private, &tampered_tag).is_err());

        // Truncated packet rejected
        assert!(peel_onion(&entry_kp.private, &pkt[..10]).is_err());
    }

    #[test]
    fn onion_reply_roundtrip() {
        let reply = encode_onion_reply(99, b"reply-frame");
        let (cid, body) = decode_onion_reply(&reply).unwrap();
        assert_eq!(cid, 99);
        assert_eq!(body, b"reply-frame");
        assert!(decode_onion_reply(b"NOPE12345678").is_none());
    }

    #[test]
    fn onion_reply_e2e_hides_plaintext_and_rejects_tamper() {
        let reply_key = Keypair::generate().unwrap().private;
        let circuit_id = 0x1234_5678_9ABC_DEF0u64;
        let secret_reply = b"TOP-SECRET-SXP9-RETURN-PAYLOAD-9876543210";

        let sealed = seal_onion_reply(&reply_key, circuit_id, secret_reply).unwrap();
        let wire = encode_onion_reply(circuit_id, &sealed);
        assert_eq!(&wire[..4], &ONION_REPLY_MAGIC);

        // Intermediate relays only see X9OR + circuit_id + opaque ciphertext:
        // plaintext MUST NOT appear anywhere on the wire.
        assert!(
            !wire.windows(secret_reply.len()).any(|w| w == secret_reply),
            "X9OR wire bytes must not contain plaintext response"
        );

        let (cid, body) = decode_onion_reply(&wire).unwrap();
        assert_eq!(cid, circuit_id);
        let opened = open_onion_reply(&reply_key, cid, body).unwrap();
        assert_eq!(opened, secret_reply);

        // Flipping 1 bit in ephemeral key, ciphertext, or Poly1305 tag must fail AEAD check.
        for bit_idx in [0usize, 15, 32, sealed.len() / 2, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[bit_idx] ^= 0x01;
            assert!(
                open_onion_reply(&reply_key, circuit_id, &tampered).is_err(),
                "flipping bit at offset {bit_idx} must be rejected"
            );
        }

        // Mismatched circuit_id (prologue binding) or wrong reply_key must fail.
        assert!(open_onion_reply(&reply_key, circuit_id ^ 1, &sealed).is_err());
        let mut wrong_key = reply_key;
        wrong_key[0] ^= 0x80;
        assert!(open_onion_reply(&wrong_key, circuit_id, &sealed).is_err());

        // Truncated sealed payload must fail.
        assert!(open_onion_reply(&reply_key, circuit_id, &sealed[..16]).is_err());
    }
}
