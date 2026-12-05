//! The handshake: four messages, after which both sides hold a `Session`.
//!
//! ```text
//! client                                                    server
//!   1 Hello   X25519 key, ML-KEM-1024 key              -->
//!   <--       2 Hello  X25519 key, ML-KEM ciphertext, {identity, signatures}
//!   3 Auth    {identity, signatures}                   -->
//!   <--       4 Finish {verdict, session id}
//! ```
//!
//! Parts in braces are sealed with keys that come from both key agreements, so no
//! one watching learns who is talking. Each side signs the hash of everything said so
//! far, so a signature cannot be lifted into another handshake, and the client's
//! signature covers the server's identity. The traffic keys come from HKDF-SHA-384
//! over both shared secrets and the whole conversation.
use crate::keys::{Fingerprint, Identity, PublicIdentity, PUBLIC_LEN, SIGNATURE_LEN};
use crate::record::{Keys, Session, SESSION_ID, TAG};
use crate::{Error, Rng};
use alloc::vec::Vec;
use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey, StaticSecret};

/// Names the protocol and every algorithm in it. Hashed into the conversation, so
/// two sides that disagree about any of it never reach the same keys.
pub const SUITE: &[u8] = b"xsh/1 mlkem1024+x25519 ed25519+mldsa87 aes256gcm hkdf-sha384";

const MAGIC: &[u8; 4] = b"xsh1";
const X: usize = 32;
const EK: usize = 1568;
const CT: usize = 1568;
const HELLO_1: usize = 1 + MAGIC.len() + X + EK;
const HELLO_2_CLEAR: usize = 1 + X + CT;
const PROOF: usize = PUBLIC_LEN + SIGNATURE_LEN;
const HELLO_2: usize = HELLO_2_CLEAR + PROOF + TAG;
const AUTH_3: usize = 1 + PROOF + TAG;
const FINISH_4: usize = 1 + 1 + SESSION_ID + TAG;

/// Verdict codes in message 4. Zero is welcome; a server may use others above 2.
pub const WELCOME: u8 = 0;
pub const REFUSED_UNKNOWN_KEY: u8 = 1;
pub const REFUSED_BUSY: u8 = 2;

/// Everything said so far, hashed.
#[derive(Clone)]
struct Said(Sha384);

impl Said {
    fn new() -> Said {
        let mut said = Said(Sha384::new());
        said.add(SUITE);
        said
    }

    fn add(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u32).to_be_bytes());
        self.0.update(bytes);
    }

    fn hash(&self) -> [u8; 48] {
        self.0.clone().finalize().into()
    }
}

/// The secret both key agreements gave, ready to derive keys from.
struct Shared(Hkdf<Sha384>);

impl Shared {
    fn new(pq: &[u8], classic: &[u8; 32]) -> Shared {
        let mut both = Vec::with_capacity(pq.len() + 32);
        both.extend_from_slice(pq);
        both.extend_from_slice(classic);
        let salt: [u8; 48] = Sha384::digest(SUITE).into();
        Shared(Hkdf::<Sha384>::new(Some(&salt), &both))
    }

    fn secret(&self, purpose: &[u8], said: &Said) -> [u8; 48] {
        let mut out = [0u8; 48];
        self.0.expand_multi_info(&[b"xsh1 ", purpose, &said.hash()], &mut out).expect("48 bytes fit");
        out
    }

    fn keys(&self, purpose: &[u8], said: &Said) -> Keys {
        Keys::new(self.secret(purpose, said))
    }
}

fn x25519(secret: &StaticSecret, theirs: &[u8]) -> Result<[u8; 32], Error> {
    let theirs: [u8; 32] = theirs.try_into().map_err(|_| Error::Malformed)?;
    let shared = secret.diffie_hellman(&PublicKey::from(theirs));
    // A low-order point would give a secret the sender did not help choose.
    if !shared.was_contributory() {
        return Err(Error::Malformed);
    }
    Ok(shared.to_bytes())
}

fn signed(role: &[u8], said: &Said) -> Vec<u8> {
    let mut m = Vec::with_capacity(role.len() + 48);
    m.extend_from_slice(role);
    m.extend_from_slice(&said.hash());
    m
}

fn prove(identity: &Identity, role: &[u8], said: &Said, rng: Rng) -> Vec<u8> {
    let mut proof = identity.public().encode();
    proof.extend_from_slice(&identity.sign(&signed(role, said), rng));
    proof
}

fn check(proof: &[u8], role: &[u8], said: &Said) -> Result<PublicIdentity, Error> {
    if proof.len() != PROOF {
        return Err(Error::Malformed);
    }
    let who = PublicIdentity::decode(&proof[..PUBLIC_LEN])?;
    if !who.verify(&signed(role, said), &proof[PUBLIC_LEN..]) {
        return Err(Error::Signature);
    }
    Ok(who)
}

/// The client's side. `start`, then `hello`, then `finish`.
pub struct ClientHandshake {
    x: StaticSecret,
    kem_seed: [u8; 64],
    said: Said,
    shared: Option<Shared>,
}

impl ClientHandshake {
    /// Returns message 1.
    pub fn start(rng: Rng) -> (ClientHandshake, Vec<u8>) {
        let (mut x, mut kem_seed) = ([0u8; 32], [0u8; 64]);
        rng(&mut x);
        rng(&mut kem_seed);
        let x = StaticSecret::from(x);
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(Array::from(kem_seed));
        let mut m1 = Vec::with_capacity(HELLO_1);
        m1.push(1);
        m1.extend_from_slice(MAGIC);
        m1.extend_from_slice(PublicKey::from(&x).as_bytes());
        m1.extend_from_slice(&dk.encapsulation_key().to_bytes());
        let mut said = Said::new();
        said.add(&m1);
        (ClientHandshake { x, kem_seed, said, shared: None }, m1)
    }

    /// Takes message 2 and returns message 3 with the server's identity.
    ///
    /// With `expected` set, any other server is an error and nothing about the
    /// client is sent to it. Without it the caller must decide whether to trust the
    /// returned identity before going on; the client's own identity is in message 3,
    /// so a caller that will not talk to strangers should pin.
    pub fn hello(&mut self, m2: &[u8], me: &Identity, expected: Option<&Fingerprint>, rng: Rng) -> Result<(Vec<u8>, PublicIdentity), Error> {
        if m2.len() != HELLO_2 || m2[0] != 2 {
            return Err(Error::Malformed);
        }
        let (clear, sealed) = m2.split_at(HELLO_2_CLEAR);
        let classic = x25519(&self.x, &clear[1..1 + X])?;
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(Array::from(self.kem_seed));
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(&clear[1 + X..]).map_err(|_| Error::Malformed)?;
        let shared = Shared::new(&dk.decapsulate(&ct), &classic);
        self.said.add(clear);
        let proof = shared.keys(b"server hello", &self.said).open(0, &[], sealed)?;
        let server = check(&proof, b"xsh1 server", &self.said)?;
        if let Some(want) = expected {
            if &server.fingerprint() != want {
                return Err(Error::WrongServer);
            }
        }
        self.said.add(sealed);
        let mut m3 = Vec::with_capacity(AUTH_3);
        m3.push(3);
        let proof = prove(me, b"xsh1 client", &self.said, rng);
        m3.extend_from_slice(&shared.keys(b"client auth", &self.said).seal(0, &[], &proof));
        self.said.add(&m3);
        self.shared = Some(shared);
        Ok((m3, server))
    }

    /// Takes message 4: the session, or the server's refusal.
    pub fn finish(mut self, m4: &[u8]) -> Result<Session, Error> {
        let shared = self.shared.take().ok_or(Error::Malformed)?;
        if m4.len() != FINISH_4 || m4[0] != 4 {
            return Err(Error::Malformed);
        }
        let verdict = shared.keys(b"server finish", &self.said).open(0, &[], &m4[1..])?;
        if verdict[0] != WELCOME {
            return Err(Error::Refused(verdict[0]));
        }
        let id: [u8; SESSION_ID] = verdict[1..].try_into().map_err(|_| Error::Malformed)?;
        self.said.add(m4);
        Ok(Session::new(id, shared.secret(b"client to server", &self.said), shared.secret(b"server to client", &self.said)))
    }
}

/// The server's side. `hello`, then `auth`, then `welcome` or `refuse`.
pub struct ServerHandshake {
    said: Said,
    shared: Shared,
}

impl ServerHandshake {
    /// Takes message 1 and returns message 2.
    pub fn hello(m1: &[u8], me: &Identity, rng: Rng) -> Result<(ServerHandshake, Vec<u8>), Error> {
        if m1.len() != HELLO_1 || m1[0] != 1 || &m1[1..5] != MAGIC {
            return Err(Error::Malformed);
        }
        let mut x = [0u8; 32];
        rng(&mut x);
        let x = StaticSecret::from(x);
        let classic = x25519(&x, &m1[5..5 + X])?;
        let key = Array::try_from(&m1[5 + X..]).map_err(|_| Error::Malformed)?;
        // `new` runs the FIPS 203 check that the key is well formed.
        let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(&key).map_err(|_| Error::Malformed)?;
        let mut m = [0u8; 32];
        rng(&mut m);
        let (ct, pq) = ek.encapsulate_deterministic(&Array::from(m));
        let shared = Shared::new(&pq, &classic);
        let mut said = Said::new();
        said.add(m1);
        let mut m2 = Vec::with_capacity(HELLO_2);
        m2.push(2);
        m2.extend_from_slice(PublicKey::from(&x).as_bytes());
        m2.extend_from_slice(&ct);
        said.add(&m2);
        let proof = prove(me, b"xsh1 server", &said, rng);
        let sealed = shared.keys(b"server hello", &said).seal(0, &[], &proof);
        said.add(&sealed);
        m2.extend_from_slice(&sealed);
        Ok((ServerHandshake { said, shared }, m2))
    }

    /// Takes message 3: who the client proved to be. The caller looks the
    /// fingerprint up and answers with `welcome` or `refuse`.
    pub fn auth(&mut self, m3: &[u8]) -> Result<PublicIdentity, Error> {
        if m3.len() != AUTH_3 || m3[0] != 3 {
            return Err(Error::Malformed);
        }
        let proof = self.shared.keys(b"client auth", &self.said).open(0, &[], &m3[1..])?;
        let client = check(&proof, b"xsh1 client", &self.said)?;
        self.said.add(m3);
        Ok(client)
    }

    fn finish(&self, verdict: u8, id: &[u8; SESSION_ID]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + SESSION_ID);
        body.push(verdict);
        body.extend_from_slice(id);
        let mut m4 = Vec::with_capacity(FINISH_4);
        m4.push(4);
        m4.extend_from_slice(&self.shared.keys(b"server finish", &self.said).seal(0, &[], &body));
        m4
    }

    /// Message 4 and the session. Call only after `auth` succeeded.
    pub fn welcome(mut self, rng: Rng) -> (Vec<u8>, Session) {
        let mut id = [0u8; SESSION_ID];
        rng(&mut id);
        let m4 = self.finish(WELCOME, &id);
        self.said.add(&m4);
        let session = Session::new(id, self.shared.secret(b"server to client", &self.said), self.shared.secret(b"client to server", &self.said));
        (m4, session)
    }

    /// Message 4 turning the client away. `code` must not be `WELCOME`.
    pub fn refuse(self, code: u8) -> Vec<u8> {
        self.finish(if code == WELCOME { REFUSED_UNKNOWN_KEY } else { code }, &[0; SESSION_ID])
    }
}
