//! Grants: signed permission that can be handed on, narrower each time.
//!
//! A grant says "this key may do these things under this path until then". It is a
//! chain of links. The first is signed by a **root** the server trusts. The holder
//! of a grant can add a link that passes part of it to another key: never more
//! rights, never a wider path, never a later end. Every link carries both
//! signatures (Ed25519 and ML-DSA-87) and is bound to the link before it.
//!
//! This is what xsh has in place of agent forwarding and shared accounts: to let
//! someone or something in, hand over a grant for exactly what is needed, for as
//! long as it is needed. Nothing has to be edited on the server and nothing has
//! to be taken back.
use crate::keys::{Fingerprint, Identity, PublicIdentity, PUBLIC_LEN, SIGNATURE_LEN};
use crate::Rng;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha384};

/// What a grant allows. The bits are the same as X9's `Rights` (`sxp-cap`), and
/// the letters the same as in `cap://` tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ops(pub u16);

impl Ops {
    pub const NONE: Ops = Ops(0);
    /// `r`: read files and list folders.
    pub const READ: Ops = Ops(1);
    /// `w`: change existing files.
    pub const WRITE: Ops = Ops(1 << 1);
    /// `s`: open streams.
    pub const STREAM: Ops = Ops(1 << 2);
    /// `x`: run programs: a shell or a command.
    pub const EXEC: Ops = Ops(1 << 3);
    /// `g`: hand part of this grant on.
    pub const DELEGATE: Ops = Ops(1 << 4);
    /// `c`: create files and folders.
    pub const CREATE: Ops = Ops(1 << 5);
    /// `d`: delete and rename.
    pub const DELETE: Ops = Ops(1 << 6);
    const LETTERS: [(char, Ops); 7] = [('r', Ops::READ), ('w', Ops::WRITE), ('c', Ops::CREATE), ('d', Ops::DELETE), ('s', Ops::STREAM), ('x', Ops::EXEC), ('g', Ops::DELEGATE)];

    pub fn contains(self, other: Ops) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn with(self, other: Ops) -> Ops {
        Ops(self.0 | other.0)
    }

    /// From letters such as `rwx`. Unknown letters are an error, not ignored.
    pub fn from_letters(text: &str) -> Option<Ops> {
        text.chars().try_fold(Ops::NONE, |ops, c| Some(ops.with(Ops::LETTERS.iter().find(|(l, _)| *l == c)?.1)))
    }

    pub fn letters(self) -> String {
        Ops::LETTERS.iter().filter(|(_, op)| self.contains(*op)).map(|(l, _)| *l).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The bytes are not a grant.
    Malformed,
    /// A path must start with `/` and have no empty, `.` or `..` parts.
    BadPath,
    /// The first link was not signed by a root the verifier trusts.
    UnknownRoot,
    /// A signature did not verify.
    Signature,
    /// A link was not issued by the key the link before it named.
    BrokenChain,
    /// A link was added by a holder whose grant does not allow handing on.
    MayNotDelegate,
    /// A link asks for more than the link before it gave.
    Widened,
    /// The grant has ended.
    Expired,
    /// The grant is for another key than the one presenting it.
    NotYours,
    /// More links than `MAX_LINKS`.
    TooLong,
}

/// The most links a grant may have.
pub const MAX_LINKS: usize = 8;
const MAX_PATH: usize = 1024;

fn good_path(path: &str) -> bool {
    path == "/" || (path.len() <= MAX_PATH && path.starts_with('/') && path[1..].split('/').all(|part| !part.is_empty() && part != "." && part != ".."))
}

/// True when `path` is `under` or inside it, by whole path parts.
pub fn within(path: &str, under: &str) -> bool {
    under == "/" || path == under || (path.starts_with(under) && path.as_bytes().get(under.len()) == Some(&b'/'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    issuer: PublicIdentity,
    subject: Fingerprint,
    ops: Ops,
    /// Unix seconds after which the link is void. Zero means no end.
    expires: u64,
    path: String,
    signature: Vec<u8>,
}

impl Link {
    fn body(&self) -> Vec<u8> {
        let mut b = self.issuer.encode();
        b.extend_from_slice(&self.subject);
        b.extend_from_slice(&self.ops.0.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        b.extend_from_slice(&(self.path.len() as u16).to_be_bytes());
        b.extend_from_slice(self.path.as_bytes());
        b
    }

    fn encode(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.signature);
        b
    }

    /// What is signed: this link's body, tied to the whole link before it.
    fn signed(&self, before: Option<&Link>) -> Vec<u8> {
        let mut m = b"xsh1 grant".to_vec();
        let tie: [u8; 48] = before.map_or([0; 48], |l| Sha384::digest(l.encode()).into());
        m.extend_from_slice(&tie);
        m.extend_from_slice(&self.body());
        m
    }
}

/// What a verified grant allows its holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    pub ops: Ops,
    pub path: String,
    /// Unix seconds; zero means no end.
    pub expires: u64,
}

impl Allowed {
    /// May the holder do `ops` at `path` at time `now`? Ask at each use: a grant
    /// can end while a session is open.
    pub fn allows(&self, path: &str, ops: Ops, now: u64) -> bool {
        self.ops.contains(ops) && good_path(path) && within(path, &self.path) && (self.expires == 0 || now <= self.expires)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    links: Vec<Link>,
}

impl Grant {
    /// A new grant, signed by `root`, for the key with fingerprint `subject`.
    pub fn issue(root: &Identity, subject: &Fingerprint, ops: Ops, expires: u64, path: &str, rng: Rng) -> Result<Grant, GrantError> {
        if !good_path(path) {
            return Err(GrantError::BadPath);
        }
        let mut link = Link { issuer: root.public().clone(), subject: *subject, ops, expires, path: path.into(), signature: Vec::new() };
        link.signature = root.sign(&link.signed(None), rng);
        Ok(Grant { links: alloc::vec![link] })
    }

    /// Hands part of this grant to another key. `holder` must be the key this
    /// grant is for, and the new link may only narrow it.
    pub fn hand_on(&self, holder: &Identity, subject: &Fingerprint, ops: Ops, expires: u64, path: &str, rng: Rng) -> Result<Grant, GrantError> {
        let last = self.links.last().ok_or(GrantError::Malformed)?;
        if self.links.len() >= MAX_LINKS {
            return Err(GrantError::TooLong);
        }
        let mut link = Link { issuer: holder.public().clone(), subject: *subject, ops, expires, path: path.into(), signature: Vec::new() };
        narrows(last, &link)?;
        link.signature = holder.sign(&link.signed(Some(last)), rng);
        let mut links = self.links.clone();
        links.push(link);
        Ok(Grant { links })
    }

    /// The fingerprint of the key this grant is for.
    pub fn holder(&self) -> Option<&Fingerprint> {
        self.links.last().map(|l| &l.subject)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![self.links.len() as u8];
        for l in &self.links {
            out.extend_from_slice(&l.encode());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Grant, GrantError> {
        let (&count, mut rest) = bytes.split_first().ok_or(GrantError::Malformed)?;
        if count == 0 {
            return Err(GrantError::Malformed);
        }
        if count as usize > MAX_LINKS {
            return Err(GrantError::TooLong);
        }
        let mut take = |n: usize| -> Result<&[u8], GrantError> {
            if rest.len() < n {
                return Err(GrantError::Malformed);
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        let mut links = Vec::new();
        for _ in 0..count {
            let issuer = PublicIdentity::decode(take(PUBLIC_LEN)?).map_err(|_| GrantError::Malformed)?;
            let subject: Fingerprint = take(48)?.try_into().expect("48 bytes");
            let ops = Ops(u16::from_be_bytes(take(2)?.try_into().expect("2 bytes")));
            let expires = u64::from_be_bytes(take(8)?.try_into().expect("8 bytes"));
            let len = u16::from_be_bytes(take(2)?.try_into().expect("2 bytes")) as usize;
            let path = core::str::from_utf8(take(len)?).map_err(|_| GrantError::Malformed)?.into();
            let signature = take(SIGNATURE_LEN)?.to_vec();
            links.push(Link { issuer, subject, ops, expires, path, signature });
        }
        if !rest.is_empty() {
            return Err(GrantError::Malformed);
        }
        Ok(Grant { links })
    }

    /// Checks the whole chain. `roots` are the keys trusted to issue grants,
    /// `presenter` is the key that proved itself in the handshake, `now` is Unix
    /// seconds. Returns what the presenter may do.
    pub fn verify(&self, roots: &[Fingerprint], presenter: &Fingerprint, now: u64) -> Result<Allowed, GrantError> {
        let first = self.links.first().ok_or(GrantError::Malformed)?;
        if self.links.len() > MAX_LINKS {
            return Err(GrantError::TooLong);
        }
        if !roots.contains(&first.issuer.fingerprint()) {
            return Err(GrantError::UnknownRoot);
        }
        let mut before: Option<&Link> = None;
        for link in &self.links {
            if !good_path(&link.path) {
                return Err(GrantError::BadPath);
            }
            if let Some(b) = before {
                if link.issuer.fingerprint() != b.subject {
                    return Err(GrantError::BrokenChain);
                }
                narrows(b, link)?;
            }
            if !link.issuer.verify(&link.signed(before), &link.signature) {
                return Err(GrantError::Signature);
            }
            if link.expires != 0 && now > link.expires {
                return Err(GrantError::Expired);
            }
            before = Some(link);
        }
        let last = before.expect("at least one link");
        if &last.subject != presenter {
            return Err(GrantError::NotYours);
        }
        Ok(Allowed { ops: last.ops, path: last.path.clone(), expires: last.expires })
    }
}

/// `next` may follow `before` only if it gives no more than `before` did.
fn narrows(before: &Link, next: &Link) -> Result<(), GrantError> {
    if !before.ops.contains(Ops::DELEGATE) {
        return Err(GrantError::MayNotDelegate);
    }
    if !good_path(&next.path) {
        return Err(GrantError::BadPath);
    }
    let later = before.expires != 0 && (next.expires == 0 || next.expires > before.expires);
    if !before.ops.contains(next.ops) || !within(&next.path, &before.path) || later {
        return Err(GrantError::Widened);
    }
    Ok(())
}
