//! Signed WAN / Headscale peer gossip table encoding and verification.
//!
//! Peers exchange compact binary peer tables (`"SXPG"`) carrying each known
//! peer's reachable [`SocketAddr`] (IPv4 or IPv6) paired with its self-signed
//! Ed25519 [`PeerBeacon`]. Receivers strictly verify every beacon's Ed25519
//! signature and timestamp freshness, silently discarding any forged,
//! corrupted, or stale entries without panicking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::discovery::PeerBeacon;

/// 4-byte magic prefix identifying an SXP peer gossip table (`"SXPG"`).
pub const GOSSIP_MAGIC: [u8; 4] = *b"SXPG";

const IP_KIND_V4: u8 = 4;
const IP_KIND_V6: u8 = 6;

/// A gossiped peer entry pairing a signed [`PeerBeacon`] with its reachable UDP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    pub beacon: PeerBeacon,
    pub addr: SocketAddr,
}

/// Encode a slice of [`PeerEntry`] records into the compact `"SXPG"` binary format:
///
/// ```text
/// [magic: 4 ("SXPG")][count: u16 LE]
///   for each entry:
///     [ip_kind: u8 (4 or 6)][ip_bytes: 4 or 16][port: u16 LE][beacon_len: u16 LE][beacon_bytes]
/// ```
pub fn encode_peer_table(entries: &[PeerEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + entries.len().saturating_mul(180));
    out.extend_from_slice(&GOSSIP_MAGIC);
    // Placeholder for entry count; backfilled once entries are serialized.
    out.extend_from_slice(&0u16.to_le_bytes());

    let mut written: u16 = 0;
    for entry in entries {
        if written == u16::MAX {
            break;
        }
        let beacon_bytes = entry.beacon.encode();
        let Ok(beacon_len) = u16::try_from(beacon_bytes.len()) else {
            continue;
        };

        match entry.addr.ip() {
            IpAddr::V4(v4) => {
                out.push(IP_KIND_V4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(IP_KIND_V6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&entry.addr.port().to_le_bytes());
        out.extend_from_slice(&beacon_len.to_le_bytes());
        out.extend_from_slice(&beacon_bytes);
        written += 1;
    }

    out[4..6].copy_from_slice(&written.to_le_bytes());
    out
}

/// Decode a compact `"SXPG"` binary peer table and strictly verify every
/// [`PeerBeacon`]'s Ed25519 signature and timestamp freshness via
/// [`PeerBeacon::decode_and_verify`].
///
/// Forged, corrupted, stale, or truncated entries are silently skipped without
/// panicking.
pub fn decode_and_verify_peer_table(
    bytes: &[u8],
    now_secs: u64,
    max_skew_secs: u64,
) -> Vec<PeerEntry> {
    if bytes.len() < 6 || bytes[0..4] != GOSSIP_MAGIC {
        return Vec::new();
    }

    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let mut cursor = 6usize;
    let mut verified = Vec::new();

    for _ in 0..count {
        if cursor >= bytes.len() {
            break;
        }
        let ip_kind = bytes[cursor];
        cursor += 1;

        let ip = match ip_kind {
            IP_KIND_V4 => {
                let Some(end) = cursor.checked_add(4) else {
                    break;
                };
                if end > bytes.len() {
                    break;
                }
                let octets = [
                    bytes[cursor],
                    bytes[cursor + 1],
                    bytes[cursor + 2],
                    bytes[cursor + 3],
                ];
                cursor = end;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            IP_KIND_V6 => {
                let Some(end) = cursor.checked_add(16) else {
                    break;
                };
                if end > bytes.len() {
                    break;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[cursor..end]);
                cursor = end;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => break,
        };

        let Some(meta_end) = cursor.checked_add(4) else {
            break;
        };
        if meta_end > bytes.len() {
            break;
        }
        let port = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
        let beacon_len = u16::from_le_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        cursor = meta_end;

        let Some(beacon_end) = cursor.checked_add(beacon_len) else {
            break;
        };
        if beacon_end > bytes.len() {
            break;
        }
        let beacon_slice = &bytes[cursor..beacon_end];
        cursor = beacon_end;

        if let Ok(beacon) = PeerBeacon::decode_and_verify(beacon_slice, now_secs, max_skew_secs) {
            verified.push(PeerEntry {
                beacon,
                addr: SocketAddr::new(ip, port),
            });
        }
    }

    verified
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::net::{SocketAddrV4, SocketAddrV6};

    #[test]
    fn gossip_table_encode_decode_roundtrip_ipv4_and_ipv6() {
        let now = 1_750_000_000;
        let sk1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22u8; 32]);

        let entry1 = PeerEntry {
            beacon: PeerBeacon::new_signed("zimacube-lan", &sk1, [0xAAu8; 32], 7070, 8080, now),
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 12), 7070)),
        };
        let entry2 = PeerEntry {
            beacon: PeerBeacon::new_signed("vps-wan", &sk2, [0xBBu8; 32], 7071, 8081, now - 5),
            addr: SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x42),
                7071,
                0,
                0,
            )),
        };

        let encoded = encode_peer_table(&[entry1.clone(), entry2.clone()]);
        assert_eq!(&encoded[0..4], &GOSSIP_MAGIC);
        assert_eq!(u16::from_le_bytes([encoded[4], encoded[5]]), 2);

        let decoded = decode_and_verify_peer_table(&encoded, now, 60);
        assert_eq!(decoded, vec![entry1, entry2]);
    }

    #[test]
    fn gossip_table_rejects_tampered_and_stale_beacon_while_keeping_valid_peers() {
        let now = 1_750_000_000;
        let sk1 = SigningKey::from_bytes(&[0x31u8; 32]);
        let sk2 = SigningKey::from_bytes(&[0x32u8; 32]);
        let sk3 = SigningKey::from_bytes(&[0x33u8; 32]);
        let sk4 = SigningKey::from_bytes(&[0x34u8; 32]);

        let valid1 = PeerEntry {
            beacon: PeerBeacon::new_signed("peer-good-1", &sk1, [0x01u8; 32], 7001, 8001, now),
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 1), 7001)),
        };
        let mut tampered_beacon =
            PeerBeacon::new_signed("peer-forged", &sk2, [0x02u8; 32], 7002, 8002, now);
        // Flip a bit in the signed payload without re-signing.
        tampered_beacon.udp_port ^= 0x0001;
        let forged = PeerEntry {
            beacon: tampered_beacon,
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 2), 7002)),
        };
        let stale = PeerEntry {
            beacon: PeerBeacon::new_signed(
                "peer-stale",
                &sk3,
                [0x03u8; 32],
                7003,
                8003,
                now - 10_000,
            ),
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 3), 7003)),
        };
        let valid2 = PeerEntry {
            beacon: PeerBeacon::new_signed("peer-good-2", &sk4, [0x04u8; 32], 7004, 8004, now),
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 4), 7004)),
        };

        let encoded = encode_peer_table(&[valid1.clone(), forged, stale, valid2.clone()]);
        let decoded = decode_and_verify_peer_table(&encoded, now, 60);

        assert_eq!(decoded, vec![valid1, valid2]);
    }

    #[test]
    fn gossip_table_handles_malformed_and_truncated_buffers_without_panicking() {
        assert!(decode_and_verify_peer_table(&[], 1_000, 60).is_empty());
        assert!(decode_and_verify_peer_table(b"NOPE\x01\x00", 1_000, 60).is_empty());
        // Valid header claiming 5 entries, but truncated immediately.
        assert!(decode_and_verify_peer_table(b"SXPG\x05\x00\x04\x01\x02", 1_000, 60).is_empty());
        // Unknown IP kind byte.
        assert!(decode_and_verify_peer_table(b"SXPG\x01\x00\x99\x00\x00", 1_000, 60).is_empty());
    }
}
