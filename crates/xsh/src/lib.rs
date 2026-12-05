//! xsh: the X9 secure shell protocol, without I/O.
//!
//! xsh is not SSH. It is a new protocol for systems that want a remote shell built on
//! today's cryptography from the first byte (see `docs/XSH.md`):
//!
//! * Key agreement is always hybrid: ML-KEM-1024 and X25519 together. A recorded
//!   session stays private unless both are broken.
//! * Both sides prove who they are with two signatures, Ed25519 and ML-DSA-87. Both
//!   must verify.
//! * Records are AES-256-GCM, named by a session id and not by an address, so a
//!   session carries on when the client changes network or reconnects.
//! * Inside the records run typed streams: terminals, commands, RPC and X9, with
//!   structured terminal marks and capability hand-over in place of agent forwarding.
//!
//! This crate only turns bytes into bytes. A caller owns the sockets, the clock and
//! the random numbers, which is what lets the same code run on Linux, macOS, Windows
//! and SexOS.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod datagram;
pub mod frame;
pub mod grant;
pub mod handshake;
pub mod keys;
pub mod record;

pub use frame::{Frame, Kind, Mark};
pub use handshake::{ClientHandshake, ServerHandshake};
pub use keys::{Fingerprint, Identity, PublicIdentity};
pub use record::{Opened, Session};

/// A source of random bytes. It must be a cryptographic generator.
pub type Rng<'a> = &'a mut dyn FnMut(&mut [u8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message is too short, too long or not laid out as the protocol says.
    Malformed,
    /// A sealed part did not open: wrong keys, or the bytes were changed on the way.
    Sealed,
    /// A signature did not verify, or a public key is not valid.
    Signature,
    /// The server is not the one the client asked for.
    WrongServer,
    /// The server turned the client away, with its reason code.
    Refused(u8),
    /// A record that was already taken, or one too old to tell.
    Replay,
    /// A record from a key epoch this side cannot reach.
    Epoch,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Malformed => f.write_str("malformed xsh message"),
            Error::Sealed => f.write_str("xsh message did not open"),
            Error::Signature => f.write_str("xsh signature did not verify"),
            Error::WrongServer => f.write_str("the server's identity is not the expected one"),
            Error::Refused(code) => write!(f, "the server refused the session (code {code})"),
            Error::Replay => f.write_str("replayed xsh record"),
            Error::Epoch => f.write_str("xsh record from an unreachable key epoch"),
        }
    }
}

#[cfg(test)]
mod tests;
