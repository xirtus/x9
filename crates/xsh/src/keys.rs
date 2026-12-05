//! Identities: an Ed25519 key and an ML-DSA-87 key that always sign together.
use crate::{Error, Rng};
use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::Signer;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use sha2::{Digest, Sha384};

pub const ED_PUBLIC: usize = 32;
pub const MLDSA_PUBLIC: usize = 2592;
/// A public identity on the wire: the Ed25519 key, then the ML-DSA-87 key.
pub const PUBLIC_LEN: usize = ED_PUBLIC + MLDSA_PUBLIC;
pub const ED_SIGNATURE: usize = 64;
pub const MLDSA_SIGNATURE: usize = 4627;
/// A signature on the wire: the Ed25519 signature, then the ML-DSA-87 one.
pub const SIGNATURE_LEN: usize = ED_SIGNATURE + MLDSA_SIGNATURE;
/// The secret an identity grows from.
pub const SEED_LEN: usize = 64;

/// Bound into every signature so an xsh signature is never valid anywhere else.
const CONTEXT: &[u8] = b"xsh1";

/// SHA-384 of a public identity. This is what people compare and what files pin.
pub type Fingerprint = [u8; 48];

/// The secret half. Keep the seed it came from; nothing else needs storing.
pub struct Identity {
    ed: ed25519_dalek::SigningKey,
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    public: PublicIdentity,
}

impl Identity {
    /// The first 32 bytes seed Ed25519, the last 32 seed ML-DSA-87.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Identity {
        let ed = ed25519_dalek::SigningKey::from_bytes(seed[..32].try_into().expect("32 bytes"));
        let mut xi = ml_dsa::Seed::default();
        xi.copy_from_slice(&seed[32..]);
        let mldsa = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi);
        let public = PublicIdentity {
            ed: ed.verifying_key().to_bytes(),
            mldsa: mldsa.expanded_key().verifying_key().encode().to_vec(),
        };
        Identity { ed, mldsa, public }
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// Both signatures over `message`. The ML-DSA signature is hedged with fresh
    /// randomness (FIPS 204 section 3.4), which blunts fault and side-channel attacks.
    pub fn sign(&self, message: &[u8], rng: Rng) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        let mut bound = Vec::with_capacity(CONTEXT.len() + message.len());
        bound.extend_from_slice(CONTEXT);
        bound.extend_from_slice(message);
        out.extend_from_slice(&self.ed.sign(&bound).to_bytes());
        let mut rnd = ml_dsa::B32::default();
        rng(&mut rnd);
        // FIPS 204 algorithm 2: M' = 0 || len(ctx) || ctx || M.
        let head = [0u8, CONTEXT.len() as u8];
        let sig = self.mldsa.expanded_key().sign_internal(&[&head, CONTEXT, message], &rnd);
        out.extend_from_slice(&sig.encode());
        out
    }
}

/// The public half: what the other side learns and pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    ed: [u8; ED_PUBLIC],
    mldsa: Vec<u8>,
}

impl PublicIdentity {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBLIC_LEN);
        v.extend_from_slice(&self.ed);
        v.extend_from_slice(&self.mldsa);
        v
    }

    pub fn decode(bytes: &[u8]) -> Result<PublicIdentity, Error> {
        if bytes.len() != PUBLIC_LEN {
            return Err(Error::Malformed);
        }
        let ed: [u8; ED_PUBLIC] = bytes[..ED_PUBLIC].try_into().expect("32 bytes");
        ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|_| Error::Signature)?;
        Ok(PublicIdentity { ed, mldsa: bytes[ED_PUBLIC..].to_vec() })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Sha384::new().chain_update(self.ed).chain_update(&self.mldsa).finalize().into()
    }

    /// `xsh-sha384:` and 96 hex digits: the form files and people use.
    pub fn fingerprint_text(&self) -> String {
        fingerprint_text(&self.fingerprint())
    }

    /// True only when BOTH signatures are good.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&self.ed) else { return false };
        let ed_sig = ed25519_dalek::Signature::from_bytes(signature[..ED_SIGNATURE].try_into().expect("64 bytes"));
        let mut bound = Vec::with_capacity(CONTEXT.len() + message.len());
        bound.extend_from_slice(CONTEXT);
        bound.extend_from_slice(message);
        let ed_ok = key.verify_strict(&bound, &ed_sig).is_ok();
        let Ok(vk_bytes) = EncodedVerifyingKey::<MlDsa87>::try_from(&self.mldsa[..]) else { return false };
        let Ok(sig_bytes) = EncodedSignature::<MlDsa87>::try_from(&signature[ED_SIGNATURE..]) else { return false };
        let Some(sig) = ml_dsa::Signature::<MlDsa87>::decode(&sig_bytes) else { return false };
        let pq_ok = ml_dsa::VerifyingKey::<MlDsa87>::decode(&vk_bytes).verify_with_context(message, CONTEXT, &sig);
        ed_ok & pq_ok
    }
}

pub fn fingerprint_text(fp: &Fingerprint) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::from("xsh-sha384:");
    for b in fp {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Reads the text form back. Letters may be either case.
pub fn parse_fingerprint(text: &str) -> Option<Fingerprint> {
    let hex = text.strip_prefix("xsh-sha384:")?.as_bytes();
    if hex.len() != 96 {
        return None;
    }
    let mut fp = [0u8; 48];
    for (i, pair) in hex.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        fp[i] = (hi * 16 + lo) as u8;
    }
    Some(fp)
}
