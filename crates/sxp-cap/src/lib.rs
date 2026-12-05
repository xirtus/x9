#![no_std]

//! Hybrid addressing (`hash://`, `live://`, `cap://`, `sex://`) and
//! attenuated capability tokens (`CapToken`) for SXP / SexOS PKU boundaries.

#[cfg(test)]
extern crate std;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// 32-byte self-certifying node identity (Ed25519 public key).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub const ANY: Self = Self([0u8; 32]);

    /// Construct a self-certifying [`NodeId`] from an Ed25519 verifying key.
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        Self(key.to_bytes())
    }

    /// Decode this [`NodeId`] into an Ed25519 [`VerifyingKey`].
    pub fn to_verifying_key(&self) -> Result<VerifyingKey, CapError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| CapError::InvalidSignature)
    }
}

/// 32-byte BLAKE3 content digest for `hash://blake3:<hex>` resources.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Blake3Hash(pub [u8; 32]);

impl Blake3Hash {
    /// Compute the BLAKE3-256 digest of `data` without heap allocation.
    pub fn hash_bytes(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    /// Encode this 32-byte digest as 64 lowercase ASCII hexadecimal bytes (`no_std`).
    pub fn to_hex(&self) -> [u8; 64] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        let mut i = 0;
        while i < 32 {
            let b = self.0[i];
            out[i * 2] = HEX[(b >> 4) as usize];
            out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
            i += 1;
        }
        out
    }
}

/// Capability permission bitmask.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u16);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const STREAM: Self = Self(1 << 2);
    pub const EXEC: Self = Self(1 << 3);
    pub const DELEGATE: Self = Self(1 << 4);
    /// Make new files and directories (`Create`, the target of `Rename`/`CommitPath`).
    pub const CREATE: Self = Self(1 << 5);
    /// Remove or move away (`Unlink`, the source of `Rename`, replacing on commit).
    pub const DELETE: Self = Self(1 << 6);
    pub const ALL: Self = Self(0x007F);

    /// Parses the `ops=` letters of a `cap://` URI: `r` read, `w` write, `c` create,
    /// `d` delete/rename, `s` stream, `x` exec, `g` delegate (grant). Unknown or
    /// repeated letters are refused, so a typo never widens a share.
    pub fn from_ops(ops: &str) -> Option<Self> {
        let mut r = 0u16;
        for ch in ops.bytes() {
            let bit = match ch {
                b'r' => Self::READ.0,
                b'w' => Self::WRITE.0,
                b'c' => Self::CREATE.0,
                b'd' => Self::DELETE.0,
                b's' => Self::STREAM.0,
                b'x' => Self::EXEC.0,
                b'g' => Self::DELEGATE.0,
                _ => return None,
            };
            if r & bit != 0 {
                return None;
            }
            r |= bit;
        }
        Some(Self(r))
    }

    /// The `ops=` letters for these rights, in canonical order `rwcdsxg`.
    pub fn to_ops(self, out: &mut [u8; 7]) -> &str {
        let mut n = 0;
        for (bit, ch) in [
            (Self::READ, b'r'),
            (Self::WRITE, b'w'),
            (Self::CREATE, b'c'),
            (Self::DELETE, b'd'),
            (Self::STREAM, b's'),
            (Self::EXEC, b'x'),
            (Self::DELEGATE, b'g'),
        ] {
            if self.contains(bit) {
                out[n] = ch;
                n += 1;
            }
        }
        core::str::from_utf8(&out[..n]).unwrap_or("")
    }

    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// Maximum byte length of an inline capability path prefix.
pub const MAX_PREFIX_LEN: usize = 64;

/// Canonical byte length of the signed [`CapToken`] body (all fields before `signature`).
pub const CAP_TOKEN_SIGNING_LEN: usize = 144;

/// Canonical serialized byte length of a full [`CapToken`] (`144` body + `64` signature).
pub const CAP_TOKEN_LEN: usize = CAP_TOKEN_SIGNING_LEN + 64;

/// Fixed-layout, `no_std` attenuated capability token enforced at mount time
/// and SexOS PKU domain boundaries.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapToken {
    pub issuer: NodeId,
    pub subject: NodeId,
    pub rights: Rights,
    pub prefix_len: u8,
    pub _pad: u8,
    pub pku_domain: u32,
    /// Unix epoch seconds (`0` means session-scoped / non-expiring).
    pub expires_at: u64,
    pub path_prefix: [u8; MAX_PREFIX_LEN],
    /// Ed25519 signature over the canonical token body (populated by Factotum).
    pub signature: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<CapToken>() == CAP_TOKEN_LEN);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    PrefixTooLong,
    InvalidPrefix,
    CannotDelegate,
    RightsEscalation,
    PathEscape,
    ExpiryEscalation,
    Expired,
    PkuMismatch,
    PermissionDenied,
    InvalidSignature,
    InvalidEncoding,
}

impl CapToken {
    /// Mint a root capability token for `path_prefix` (must start with `/`).
    pub fn mint(
        issuer: NodeId,
        subject: NodeId,
        rights: Rights,
        pku_domain: u32,
        expires_at: u64,
        prefix: &str,
    ) -> Result<Self, CapError> {
        let bytes = prefix.as_bytes();
        if bytes.is_empty() || bytes[0] != b'/' {
            return Err(CapError::InvalidPrefix);
        }
        if bytes.len() > MAX_PREFIX_LEN {
            return Err(CapError::PrefixTooLong);
        }
        let mut path_prefix = [0u8; MAX_PREFIX_LEN];
        path_prefix[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            issuer,
            subject,
            rights,
            prefix_len: bytes.len() as u8,
            _pad: 0,
            pku_domain,
            expires_at,
            path_prefix,
            signature: [0u8; 64],
        })
    }

    pub fn prefix_str(&self) -> &str {
        let len = (self.prefix_len as usize).min(MAX_PREFIX_LEN);
        core::str::from_utf8(&self.path_prefix[..len]).unwrap_or("/")
    }

    /// Derive a strictly attenuated child capability token.
    ///
    /// Guarantees monotonicity: a delegated token can never expand rights,
    /// escape the parent's path subtree, or outlive the parent's expiration.
    pub fn attenuate(
        &self,
        new_subject: NodeId,
        new_rights: Rights,
        new_expires_at: u64,
        new_prefix: &str,
    ) -> Result<Self, CapError> {
        if !self.rights.contains(Rights::DELEGATE) {
            return Err(CapError::CannotDelegate);
        }
        if !self.rights.contains(new_rights) {
            return Err(CapError::RightsEscalation);
        }
        if !path_within_prefix(new_prefix, self.prefix_str()) {
            return Err(CapError::PathEscape);
        }
        if self.expires_at != 0 && (new_expires_at == 0 || new_expires_at > self.expires_at) {
            return Err(CapError::ExpiryEscalation);
        }
        Self::mint(
            self.issuer,
            new_subject,
            new_rights,
            self.pku_domain,
            new_expires_at,
            new_prefix,
        )
    }

    /// Authorize an access to `path` with `required` rights in `pku_domain` at `now_secs`.
    pub fn authorize(
        &self,
        path: &str,
        required: Rights,
        pku_domain: u32,
        now_secs: u64,
    ) -> Result<(), CapError> {
        if self.expires_at != 0 && now_secs > self.expires_at {
            return Err(CapError::Expired);
        }
        if self.pku_domain != 0 && self.pku_domain != pku_domain {
            return Err(CapError::PkuMismatch);
        }
        if !self.rights.contains(required) {
            return Err(CapError::PermissionDenied);
        }
        if !path_within_prefix(path, self.prefix_str()) {
            return Err(CapError::PathEscape);
        }
        Ok(())
    }

    /// Return the canonical little-endian byte representation of the token body
    /// covered by [`CapToken::signature`].
    pub fn signing_bytes(&self) -> [u8; CAP_TOKEN_SIGNING_LEN] {
        let mut out = [0u8; CAP_TOKEN_SIGNING_LEN];
        out[0..32].copy_from_slice(&self.issuer.0);
        out[32..64].copy_from_slice(&self.subject.0);
        out[64..66].copy_from_slice(&self.rights.0.to_le_bytes());
        out[66] = self.prefix_len;
        out[67] = 0; // canonical padding byte
        out[68..72].copy_from_slice(&self.pku_domain.to_le_bytes());
        out[72..80].copy_from_slice(&self.expires_at.to_le_bytes());
        out[80..144].copy_from_slice(&self.path_prefix);
        out
    }

    /// Serialize this capability token into its canonical 208-byte wire representation.
    pub fn to_bytes(&self) -> [u8; CAP_TOKEN_LEN] {
        let mut out = [0u8; CAP_TOKEN_LEN];
        out[0..CAP_TOKEN_SIGNING_LEN].copy_from_slice(&self.signing_bytes());
        out[CAP_TOKEN_SIGNING_LEN..CAP_TOKEN_LEN].copy_from_slice(&self.signature);
        out
    }

    /// Deserialize a [`CapToken`] from its canonical 208-byte wire representation.
    pub fn from_bytes(src: &[u8]) -> Result<Self, CapError> {
        if src.len() != CAP_TOKEN_LEN {
            return Err(CapError::InvalidEncoding);
        }
        let mut issuer = [0u8; 32];
        issuer.copy_from_slice(&src[0..32]);
        let mut subject = [0u8; 32];
        subject.copy_from_slice(&src[32..64]);
        let rights = Rights(u16::from_le_bytes([src[64], src[65]]));
        let prefix_len = src[66];
        let _pad = src[67];
        if prefix_len == 0 || (prefix_len as usize) > MAX_PREFIX_LEN {
            return Err(CapError::InvalidPrefix);
        }
        let pku_domain = u32::from_le_bytes([src[68], src[69], src[70], src[71]]);
        let expires_at = u64::from_le_bytes([
            src[72], src[73], src[74], src[75], src[76], src[77], src[78], src[79],
        ]);
        let mut path_prefix = [0u8; MAX_PREFIX_LEN];
        path_prefix.copy_from_slice(&src[80..144]);
        let prefix_slice = &path_prefix[..prefix_len as usize];
        if prefix_slice[0] != b'/' || core::str::from_utf8(prefix_slice).is_err() {
            return Err(CapError::InvalidPrefix);
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&src[144..208]);

        Ok(Self {
            issuer: NodeId(issuer),
            subject: NodeId(subject),
            rights,
            prefix_len,
            _pad,
            pku_domain,
            expires_at,
            path_prefix,
            signature,
        })
    }

    /// Sign this token's canonical body with `signing_key` (Ed25519).
    pub fn sign(&mut self, signing_key: &SigningKey) {
        let msg = self.signing_bytes();
        let sig = signing_key.sign(&msg);
        self.signature = sig.to_bytes();
    }

    /// Strictly verify this token's Ed25519 signature against `self.issuer`.
    pub fn verify_signature(&self) -> Result<(), CapError> {
        let verifying_key = self.issuer.to_verifying_key()?;
        let sig = Signature::from_bytes(&self.signature);
        let msg = self.signing_bytes();
        verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| CapError::InvalidSignature)
    }
}

/// Returns `true` if `path` lies cleanly inside `prefix` without `..` traversal.
pub fn path_within_prefix(path: &str, prefix: &str) -> bool {
    if !path.starts_with('/') || !prefix.starts_with('/') {
        return false;
    }
    // Reject path traversal components.
    for seg in path.split('/') {
        if seg == ".." {
            return false;
        }
    }
    if prefix == "/" {
        return true;
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if path == clean_prefix {
        return true;
    }
    path.starts_with(clean_prefix) && path.as_bytes().get(clean_prefix.len()) == Some(&b'/')
}

/// Parsed SXP hybrid URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SxpUri<'a> {
    /// Immutable content-addressed resource: `hash://blake3:<64-hex-chars>`
    Hash { digest: Blake3Hash },
    /// Mutable Plan 9 namespace mount or live stream: `live://<node>/<path>`
    Live { node: &'a str, path: &'a str },
    /// Capability-bearing reference: `cap://<authority>/<token>`
    Cap { authority: &'a str, token: &'a str },
    /// Human-facing SexOS/Lugosi navigation URI: `sex://<node>/<path>`
    Sex { node: &'a str, path: &'a str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriError {
    MissingScheme,
    UnknownScheme,
    EmptyAuthority,
    InvalidHashDigest,
    InvalidPath,
}

impl<'a> SxpUri<'a> {
    pub fn parse(input: &'a str) -> Result<Self, UriError> {
        let (scheme, rest) = input.split_once("://").ok_or(UriError::MissingScheme)?;
        match scheme {
            "hash" => {
                let hex = rest
                    .strip_prefix("blake3:")
                    .ok_or(UriError::InvalidHashDigest)?;
                let digest = parse_hex32(hex).ok_or(UriError::InvalidHashDigest)?;
                Ok(Self::Hash {
                    digest: Blake3Hash(digest),
                })
            }
            "live" => {
                let (node, path) = split_authority_path(rest)?;
                Ok(Self::Live { node, path })
            }
            "cap" => {
                let (authority, token) = rest.split_once('/').ok_or(UriError::InvalidPath)?;
                if authority.is_empty() || token.is_empty() {
                    return Err(UriError::EmptyAuthority);
                }
                Ok(Self::Cap { authority, token })
            }
            "xp" | "x9" | "x" | "sex" => {
                let (node, path) = split_authority_path(rest)?;
                Ok(Self::Sex { node, path })
            }
            _ => Err(UriError::UnknownScheme),
        }
    }
}

fn split_authority_path(rest: &str) -> Result<(&str, &str), UriError> {
    if rest.is_empty() {
        return Err(UriError::EmptyAuthority);
    }
    match rest.find('/') {
        Some(idx) => {
            let node = &rest[..idx];
            let path = &rest[idx..];
            if node.is_empty() {
                return Err(UriError::EmptyAuthority);
            }
            Ok((node, path))
        }
        None => Ok((rest, "/")),
    }
}

fn parse_hex32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_hybrid_uri_schemes() {
        let live = SxpUri::parse("live://beau-5090/gpu0/queue").unwrap();
        assert_eq!(
            live,
            SxpUri::Live {
                node: "beau-5090",
                path: "/gpu0/queue"
            }
        );

        let sex = SxpUri::parse("sex://xirtus.dev").unwrap();
        assert_eq!(
            sex,
            SxpUri::Sex {
                node: "xirtus.dev",
                path: "/"
            }
        );

        let hash_uri =
            "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
        let parsed = SxpUri::parse(hash_uri).unwrap();
        match parsed {
            SxpUri::Hash { digest } => {
                assert_eq!(digest.0[0], 0xaf);
                assert_eq!(digest.0[31], 0x62);
            }
            _ => panic!("expected hash uri"),
        }

        let cap = SxpUri::parse("cap://beau-5090/tok_abc123").unwrap();
        assert_eq!(
            cap,
            SxpUri::Cap {
                authority: "beau-5090",
                token: "tok_abc123"
            }
        );
    }

    #[test]
    fn capability_attenuation_enforces_monotonic_narrowing() {
        let issuer = NodeId([1u8; 32]);
        let agent = NodeId([2u8; 32]);
        let root = CapToken::mint(
            issuer,
            agent,
            Rights::READ.union(Rights::STREAM).union(Rights::DELEGATE),
            5,
            1_000,
            "/gpu0",
        )
        .unwrap();

        // Valid attenuation to /gpu0/temp with READ only.
        let narrowed = root
            .attenuate(agent, Rights::READ, 900, "/gpu0/temp")
            .unwrap();
        assert!(narrowed
            .authorize("/gpu0/temp", Rights::READ, 5, 800)
            .is_ok());
        assert_eq!(
            narrowed.authorize("/gpu0/queue", Rights::READ, 5, 800),
            Err(CapError::PathEscape)
        );
        assert_eq!(
            narrowed.authorize("/gpu0/temp", Rights::WRITE, 5, 800),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            narrowed.authorize("/gpu0/temp", Rights::READ, 9, 800),
            Err(CapError::PkuMismatch)
        );
        assert_eq!(
            narrowed.authorize("/gpu0/temp", Rights::READ, 5, 901),
            Err(CapError::Expired)
        );

        // Reject rights escalation & prefix escape.
        assert_eq!(
            root.attenuate(agent, Rights::WRITE, 900, "/gpu0/temp"),
            Err(CapError::RightsEscalation)
        );
        assert_eq!(
            root.attenuate(agent, Rights::READ, 900, "/gpu0/../wallet"),
            Err(CapError::PathEscape)
        );
    }

    #[test]
    fn blake3_hash_bytes_and_to_hex_match_known_vector() {
        // Known BLAKE3-256 test vector for empty input:
        // af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
        let empty_hash = Blake3Hash::hash_bytes(b"");
        let hex = empty_hash.to_hex();
        let hex_str = core::str::from_utf8(&hex).unwrap();
        assert_eq!(
            hex_str,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        let hello_hash = Blake3Hash::hash_bytes(b"hello sxp");
        assert_ne!(hello_hash, empty_hash);
        // Roundtrip through hash://blake3:<hex> URI parser.
        let uri = std::format!(
            "hash://blake3:{}",
            core::str::from_utf8(&hello_hash.to_hex()).unwrap()
        );
        assert_eq!(
            SxpUri::parse(&uri).unwrap(),
            SxpUri::Hash { digest: hello_hash }
        );
    }

    #[test]
    fn cap_token_ed25519_sign_verify_serialization_and_tamper_rejection() {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let issuer = NodeId::from_verifying_key(&verifying_key);
        assert_eq!(issuer.to_verifying_key().unwrap(), verifying_key);

        let subject = NodeId([0x99u8; 32]);
        let mut token = CapToken::mint(
            issuer,
            subject,
            Rights::READ.union(Rights::STREAM),
            7,
            1_800_000_000,
            "/gpu0/metrics",
        )
        .unwrap();

        // Unsigned token must fail verification.
        assert_eq!(token.verify_signature(), Err(CapError::InvalidSignature));

        // Sign and verify.
        token.sign(&signing_key);
        assert!(token.verify_signature().is_ok());

        // Canonical byte roundtrip preserves signature validity.
        let bytes = token.to_bytes();
        assert_eq!(bytes.len(), CAP_TOKEN_LEN);
        let decoded = CapToken::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, token);
        assert!(decoded.verify_signature().is_ok());

        // Reject wrong length on from_bytes.
        assert_eq!(
            CapToken::from_bytes(&bytes[..CAP_TOKEN_LEN - 1]),
            Err(CapError::InvalidEncoding)
        );

        // Tamper with rights -> must reject signature.
        let mut tampered_rights = decoded;
        tampered_rights.rights = Rights::ALL;
        assert_eq!(
            tampered_rights.verify_signature(),
            Err(CapError::InvalidSignature)
        );

        // Tamper with pku_domain -> must reject signature.
        let mut tampered_pku = decoded;
        tampered_pku.pku_domain = 0;
        assert_eq!(
            tampered_pku.verify_signature(),
            Err(CapError::InvalidSignature)
        );

        // Tamper with signature byte -> must reject signature.
        let mut tampered_sig = decoded;
        tampered_sig.signature[0] ^= 0x01;
        assert_eq!(
            tampered_sig.verify_signature(),
            Err(CapError::InvalidSignature)
        );

        // Wrong issuer key -> must reject signature.
        let other_key = SigningKey::from_bytes(&[0x24u8; 32]);
        let mut wrong_issuer = decoded;
        wrong_issuer.issuer = NodeId::from_verifying_key(&other_key.verifying_key());
        assert_eq!(
            wrong_issuer.verify_signature(),
            Err(CapError::InvalidSignature)
        );
    }

    #[test]
    fn adversarial_fuzz_5000_cap_tokens_and_sxp_uris_zero_panics() {
        struct Xorshift64(u64);
        impl Xorshift64 {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn next_usize(&mut self, bound: usize) -> usize {
                (self.next_u64() as usize) % bound
            }
        }

        let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
        let mut valid_token = CapToken::mint(
            issuer,
            NodeId([0x77u8; 32]),
            Rights::READ.union(Rights::STREAM),
            3,
            1_900_000_000,
            "/gpu0/metrics",
        )
        .unwrap();
        valid_token.sign(&signing_key);
        let valid_bytes = valid_token.to_bytes();

        let uri_seeds = [
            "live://beau-5090/gpu0/queue",
            "sex://xirtus.dev/ui/index",
            "cap://beau-5090/tok_abc123",
            "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "xp://node/path",
            "x9://node",
            "x://node/a/b",
        ];
        let alphabet: &[u8] =
            b"abcdefghijklmnopqrstuvwxyz0123456789:/.-_ABCDEFGHIJKLMNOPQRSTUVWXYZ";

        let mut rng = Xorshift64(0x4341_505F_4655_5A5A);
        let mut buf = [0u8; 256];
        let mut uri_buf = std::vec::Vec::with_capacity(128);

        for i in 0..5_000usize {
            // 1. Fuzz CapToken::from_bytes with pure random & mutated 208-byte tokens
            let slice: &[u8] = if i % 2 == 0 {
                let len = if i % 4 == 0 {
                    CAP_TOKEN_LEN
                } else {
                    rng.next_usize(256)
                };
                for b in &mut buf[..len] {
                    *b = rng.next_u64() as u8;
                }
                &buf[..len]
            } else {
                buf[..CAP_TOKEN_LEN].copy_from_slice(&valid_bytes);
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let idx = rng.next_usize(CAP_TOKEN_LEN);
                    buf[idx] ^= 1u8 << rng.next_usize(8);
                }
                let len = if rng.next_usize(4) == 0 {
                    rng.next_usize(CAP_TOKEN_LEN)
                } else {
                    CAP_TOKEN_LEN
                };
                &buf[..len]
            };

            if let Ok(tok) = CapToken::from_bytes(slice) {
                let _ = tok.prefix_str();
                let _ = tok.authorize("/gpu0/metrics", Rights::READ, 3, 100);
                let _ = tok.verify_signature();
            }

            // 2. Fuzz SxpUri::parse with random ASCII, UTF-8, and mutated valid URIs
            uri_buf.clear();
            if i % 2 == 0 {
                let len = rng.next_usize(120);
                for _ in 0..len {
                    let ch = alphabet[rng.next_usize(alphabet.len())];
                    uri_buf.push(ch);
                }
                if let Ok(s) = core::str::from_utf8(&uri_buf) {
                    let _ = SxpUri::parse(s);
                }
            } else {
                let seed = uri_seeds[i % uri_seeds.len()].as_bytes();
                uri_buf.extend_from_slice(seed);
                let mutations = 1 + rng.next_usize(5);
                for _ in 0..mutations {
                    if !uri_buf.is_empty() {
                        let idx = rng.next_usize(uri_buf.len());
                        uri_buf[idx] = alphabet[rng.next_usize(alphabet.len())];
                    }
                }
                let cut = if rng.next_usize(3) == 0 && !uri_buf.is_empty() {
                    rng.next_usize(uri_buf.len())
                } else {
                    uri_buf.len()
                };
                if let Ok(s) = core::str::from_utf8(&uri_buf[..cut]) {
                    let _ = SxpUri::parse(s);
                }
            }
        }
    }
    #[test]
    fn ops_letters_round_trip_and_refuse_typos() {
        let r = Rights::from_ops("rwcd").unwrap();
        assert!(
            r.contains(Rights::CREATE)
                && r.contains(Rights::DELETE)
                && !r.contains(Rights::DELEGATE)
        );
        let mut buf = [0u8; 7];
        assert_eq!(r.to_ops(&mut buf), "rwcd");
        assert_eq!(Rights::ALL.to_ops(&mut buf), "rwcdsxg");
        assert_eq!(Rights::from_ops("").unwrap(), Rights::NONE);
        assert_eq!(Rights::from_ops("rr"), None);
        assert_eq!(Rights::from_ops("rwX"), None);
    }
}
