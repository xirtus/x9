//! Ed25519-signed UDP LAN peer discovery beacons for SXP nodes.
//!
//! Nodes periodically broadcast signed [`PeerBeacon`] datagrams containing their
//! human-readable name, self-certifying Ed25519 `node_id`, static X25519
//! `noise_pubkey`, UDP/WebSocket ports, and Unix timestamp. Receivers strictly
//! verify the Ed25519 signature and timestamp freshness before invoking the
//! discovery callback.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tokio::net::UdpSocket;

use crate::TransportError;

/// 4-byte magic prefix identifying an SXP peer discovery beacon (`"SXPB"`).
pub const DISCOVERY_MAGIC: [u8; 4] = *b"SXPB";

/// Maximum UTF-8 byte length of a beacon's `name` field.
const MAX_NAME_LEN: usize = 255;

/// Fixed overhead excluding `name`:
/// `magic(4) + name_len(2) + node_id(32) + noise_pubkey(32) + udp_port(2) + ws_port(2) + timestamp(8) + signature(64)`
const MIN_BEACON_LEN: usize = 4 + 2 + 32 + 32 + 2 + 2 + 8 + 64;

/// Default maximum allowed clock skew (in seconds) when verifying incoming LAN beacons.
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;

/// Default periodic broadcast interval for [`spawn_discovery`].
const BROADCAST_INTERVAL: Duration = Duration::from_secs(2);

/// Errors returned when decoding or verifying a [`PeerBeacon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryError {
    BadMagic,
    Truncated,
    NameTooLong,
    InvalidUtf8,
    InvalidPublicKey,
    InvalidSignature,
    StaleTimestamp,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "invalid discovery beacon magic"),
            Self::Truncated => write!(f, "truncated or malformed discovery beacon"),
            Self::NameTooLong => write!(f, "discovery beacon name exceeds 255 bytes"),
            Self::InvalidUtf8 => write!(f, "discovery beacon name is not valid UTF-8"),
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 node_id public key"),
            Self::InvalidSignature => write!(f, "invalid Ed25519 beacon signature"),
            Self::StaleTimestamp => write!(f, "discovery beacon timestamp outside allowed skew"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// Ed25519-signed peer announcement beacon broadcast over UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBeacon {
    pub name: String,
    pub node_id: [u8; 32],
    pub noise_pubkey: [u8; 32],
    pub udp_port: u16,
    pub ws_port: u16,
    pub timestamp: u64,
    pub signature: [u8; 64],
}

impl PeerBeacon {
    /// Construct and Ed25519-sign a new [`PeerBeacon`] using `signing_key`.
    pub fn new_signed(
        name: impl Into<String>,
        signing_key: &SigningKey,
        noise_pubkey: [u8; 32],
        udp_port: u16,
        ws_port: u16,
        timestamp: u64,
    ) -> Self {
        let name = name.into();
        let node_id = signing_key.verifying_key().to_bytes();
        let mut beacon = Self {
            name,
            node_id,
            noise_pubkey,
            udp_port,
            ws_port,
            timestamp,
            signature: [0u8; 64],
        };
        let payload = beacon.signing_payload();
        beacon.signature = signing_key.sign(&payload).to_bytes();
        beacon
    }

    /// Canonical byte payload covered by `self.signature`.
    fn signing_payload(&self) -> Vec<u8> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().min(u16::MAX as usize) as u16;
        let mut out = Vec::with_capacity(4 + 2 + name_bytes.len() + 32 + 32 + 2 + 2 + 8);
        out.extend_from_slice(&DISCOVERY_MAGIC);
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&name_bytes[..name_len as usize]);
        out.extend_from_slice(&self.node_id);
        out.extend_from_slice(&self.noise_pubkey);
        out.extend_from_slice(&self.udp_port.to_le_bytes());
        out.extend_from_slice(&self.ws_port.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out
    }

    /// Serialize this beacon into its canonical wire representation.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_payload();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode a wire-encoded [`PeerBeacon`], strictly verifying its Ed25519 signature
    /// against `node_id` and checking that `timestamp` is within `max_skew_secs` of `now_secs`.
    pub fn decode_and_verify(
        bytes: &[u8],
        now_secs: u64,
        max_skew_secs: u64,
    ) -> Result<Self, DiscoveryError> {
        if bytes.len() < MIN_BEACON_LEN {
            return Err(DiscoveryError::Truncated);
        }
        if bytes[0..4] != DISCOVERY_MAGIC {
            return Err(DiscoveryError::BadMagic);
        }

        let name_len = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        if name_len > MAX_NAME_LEN {
            return Err(DiscoveryError::NameTooLong);
        }

        let expected_len = MIN_BEACON_LEN + name_len;
        if bytes.len() != expected_len {
            return Err(DiscoveryError::Truncated);
        }

        let name_end = 6 + name_len;
        let name = std::str::from_utf8(&bytes[6..name_end])
            .map_err(|_| DiscoveryError::InvalidUtf8)?
            .to_owned();

        let mut cursor = name_end;
        let mut node_id = [0u8; 32];
        node_id.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let mut noise_pubkey = [0u8; 32];
        noise_pubkey.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let udp_port = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
        cursor += 2;

        let ws_port = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
        cursor += 2;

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

        let verifying_key =
            VerifyingKey::from_bytes(&node_id).map_err(|_| DiscoveryError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&signature);
        verifying_key
            .verify_strict(signed_payload, &sig)
            .map_err(|_| DiscoveryError::InvalidSignature)?;

        if now_secs.abs_diff(timestamp) > max_skew_secs {
            return Err(DiscoveryError::StaleTimestamp);
        }

        Ok(Self {
            name,
            node_id,
            noise_pubkey,
            udp_port,
            ws_port,
            timestamp,
            signature,
        })
    }
}

/// A verified peer discovered via UDP broadcast beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub beacon: PeerBeacon,
    pub addr: SocketAddr,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Bind a UDP socket on `0.0.0.0:<bind_port>` with `SO_REUSEADDR` and broadcast enabled.
fn bind_discovery_socket(bind_port: u16) -> Result<UdpSocket, TransportError> {
    let std_sock = bind_reuse_std_udp(bind_port)?;
    std_sock.set_nonblocking(true)?;
    std_sock.set_broadcast(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn bind_reuse_std_udp(bind_port: u16) -> std::io::Result<std::net::UdpSocket> {
    use std::os::unix::io::FromRawFd;

    #[cfg(target_os = "macos")]
    const SOL_SOCKET: i32 = 0xffff;
    #[cfg(target_os = "macos")]
    const SO_REUSEADDR: i32 = 0x0004;
    #[cfg(target_os = "macos")]
    const SO_REUSEPORT: i32 = 0x0200;

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: i32 = 1;
    #[cfg(target_os = "linux")]
    const SO_REUSEADDR: i32 = 2;
    #[cfg(target_os = "linux")]
    const SO_REUSEPORT: i32 = 15;

    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SockAddrIn {
        sin_len: u8,
        sin_family: u8,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *const std::ffi::c_void,
            option_len: u32,
        ) -> i32;
        fn bind(fd: i32, address: *const SockAddrIn, address_len: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    // SAFETY: Standard POSIX UDP socket creation, setsockopt, and bind with validated
    // struct layout and error checks before transferring ownership to std::net::UdpSocket.
    unsafe {
        let fd = socket(AF_INET, SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let one: i32 = 1;
        let opt_ptr = (&one as *const i32).cast::<std::ffi::c_void>();
        let opt_len = std::mem::size_of::<i32>() as u32;

        if setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, opt_ptr, opt_len) < 0 {
            let err = std::io::Error::last_os_error();
            close(fd);
            return Err(err);
        }
        // Best-effort SO_REUSEPORT so multiple local nodes can share the discovery port.
        let _ = setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, opt_ptr, opt_len);

        #[cfg(target_os = "macos")]
        let addr = SockAddrIn {
            sin_len: std::mem::size_of::<SockAddrIn>() as u8,
            sin_family: AF_INET as u8,
            sin_port: bind_port.to_be(),
            sin_addr: 0,
            sin_zero: [0; 8],
        };

        #[cfg(target_os = "linux")]
        let addr = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: bind_port.to_be(),
            sin_addr: 0,
            sin_zero: [0; 8],
        };

        if bind(
            fd,
            &addr as *const SockAddrIn,
            std::mem::size_of::<SockAddrIn>() as u32,
        ) < 0
        {
            let err = std::io::Error::last_os_error();
            close(fd);
            return Err(err);
        }

        Ok(std::net::UdpSocket::from_raw_fd(fd))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn bind_reuse_std_udp(bind_port: u16) -> std::io::Result<std::net::UdpSocket> {
    std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, bind_port))
}

/// Spawn a background UDP peer discovery task on `bind_port`.
///
/// Periodically broadcasts `local_beacon.encode()` to `255.255.255.255:<bind_port>`
/// (and `127.0.0.1:<bind_port>` for local loopback testing), listens for incoming
/// beacons, ignores self (`beacon.node_id == local_beacon.node_id`), strictly
/// verifies Ed25519 signatures, and invokes `on_peer` for every valid remote peer.
pub async fn spawn_discovery(
    bind_port: u16,
    local_beacon: PeerBeacon,
    on_peer: impl Fn(DiscoveredPeer) + Send + Sync + 'static,
) -> Result<tokio::task::JoinHandle<()>, TransportError> {
    let socket = bind_discovery_socket(bind_port)?;
    let actual_port = socket.local_addr()?.port();
    let bcast_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, actual_port));
    let loopback_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, actual_port));
    let encoded_local = local_beacon.encode();
    let local_node_id = local_beacon.node_id;

    let handle = tokio::spawn(async move {
        let mut rx_buf = [0u8; 1024];
        let mut ticker = tokio::time::interval(BROADCAST_INTERVAL);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _ = socket.send_to(&encoded_local, bcast_addr).await;
                    let _ = socket.send_to(&encoded_local, loopback_addr).await;
                }
                recv_res = socket.recv_from(&mut rx_buf) => {
                    let Ok((n, src_addr)) = recv_res else {
                        break;
                    };
                    if let Ok(beacon) = PeerBeacon::decode_and_verify(
                        &rx_buf[..n],
                        now_unix_secs(),
                        DEFAULT_MAX_SKEW_SECS,
                    ) {
                        if beacon.node_id == local_node_id {
                            continue;
                        }
                        on_peer(DiscoveredPeer {
                            beacon,
                            addr: src_addr,
                        });
                    }
                }
            }
        }
    });

    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn peer_beacon_ed25519_sign_verify_roundtrip() {
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let noise_pub = [0xABu8; 32];
        let beacon = PeerBeacon::new_signed("beau-5090", &sk, noise_pub, 7070, 8080, 1_700_000_000);

        assert_eq!(beacon.name, "beau-5090");
        assert_eq!(beacon.node_id, sk.verifying_key().to_bytes());
        assert_eq!(beacon.noise_pubkey, noise_pub);
        assert_eq!(beacon.udp_port, 7070);
        assert_eq!(beacon.ws_port, 8080);
        assert_eq!(beacon.timestamp, 1_700_000_000);

        let encoded = beacon.encode();
        assert_eq!(&encoded[0..4], &DISCOVERY_MAGIC);

        let decoded = PeerBeacon::decode_and_verify(&encoded, 1_700_000_010, 60).unwrap();
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn peer_beacon_rejects_tampering_and_bad_magic() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let beacon = PeerBeacon::new_signed("node-alpha", &sk, [0x22u8; 32], 9000, 9001, 10_000);
        let encoded = beacon.encode();

        // Tamper with magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            PeerBeacon::decode_and_verify(&bad_magic, 10_000, 60),
            Err(DiscoveryError::BadMagic)
        );

        // Tamper with name byte
        let mut tampered_name = encoded.clone();
        tampered_name[6] ^= 0x01;
        assert_eq!(
            PeerBeacon::decode_and_verify(&tampered_name, 10_000, 60),
            Err(DiscoveryError::InvalidSignature)
        );

        // Tamper with udp_port byte
        let mut tampered_port = encoded.clone();
        let port_offset = 6 + beacon.name.len() + 32 + 32;
        tampered_port[port_offset] ^= 0x01;
        assert_eq!(
            PeerBeacon::decode_and_verify(&tampered_port, 10_000, 60),
            Err(DiscoveryError::InvalidSignature)
        );

        // Tamper with signature byte
        let mut tampered_sig = encoded.clone();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] ^= 0x80;
        assert_eq!(
            PeerBeacon::decode_and_verify(&tampered_sig, 10_000, 60),
            Err(DiscoveryError::InvalidSignature)
        );

        // Truncated payload
        assert_eq!(
            PeerBeacon::decode_and_verify(&encoded[..encoded.len() - 1], 10_000, 60),
            Err(DiscoveryError::Truncated)
        );
    }

    #[test]
    fn peer_beacon_rejects_stale_and_future_timestamps() {
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let beacon = PeerBeacon::new_signed("stale-node", &sk, [0x33u8; 32], 4000, 4001, 1_000);
        let encoded = beacon.encode();

        // Exactly at max skew boundary -> accepted
        assert!(PeerBeacon::decode_and_verify(&encoded, 1_060, 60).is_ok());
        assert!(PeerBeacon::decode_and_verify(&encoded, 940, 60).is_ok());

        // Past max skew (stale) -> rejected
        assert_eq!(
            PeerBeacon::decode_and_verify(&encoded, 1_061, 60),
            Err(DiscoveryError::StaleTimestamp)
        );

        // Too far in the future -> rejected
        assert_eq!(
            PeerBeacon::decode_and_verify(&encoded, 939, 60),
            Err(DiscoveryError::StaleTimestamp)
        );
    }

    #[tokio::test]
    async fn spawn_discovery_exchanges_signed_beacons_and_ignores_self() {
        let now = now_unix_secs();
        let sk_a = SigningKey::from_bytes(&[0xA1u8; 32]);
        let sk_b = SigningKey::from_bytes(&[0xB2u8; 32]);

        let beacon_a = PeerBeacon::new_signed("node-a", &sk_a, [0x1Au8; 32], 7001, 8001, now);
        let beacon_b = PeerBeacon::new_signed("node-b", &sk_b, [0x2Bu8; 32], 7002, 8002, now);

        // Pick an ephemeral free port first, then release it for both discovery tasks.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let seen_by_a: Arc<Mutex<Vec<DiscoveredPeer>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_by_a_cb = Arc::clone(&seen_by_a);

        let handle_a = spawn_discovery(port, beacon_a.clone(), move |peer| {
            seen_by_a_cb.lock().unwrap().push(peer);
        })
        .await
        .unwrap();

        // Send node B's signed beacon directly to loopback:port (works deterministically
        // regardless of host multicast/broadcast routing) and also send node A's own beacon
        // to verify self-filtering.
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        sender.send_to(&beacon_a.encode(), target).await.unwrap();
        sender.send_to(&beacon_b.encode(), target).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let found = {
                let guard = seen_by_a.lock().unwrap();
                guard.clone()
            };
            if !found.is_empty() {
                assert!(found.iter().all(|p| p.beacon.node_id != beacon_a.node_id));
                assert_eq!(found[0].beacon, beacon_b);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for peer beacon"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        handle_a.abort();
    }
}
