//! Records: what carries everything once the handshake is over.
//!
//! A record is `session id (16) | epoch (4) | number (8) | AES-256-GCM(payload) | tag
//! (16)`. The header is authenticated. Nothing in a record depends on the address it
//! came from or on the records before it, so records may arrive out of order, over a
//! new connection or from a new network: the session carries on (roaming). A sliding
//! window refuses anything seen before.
use crate::Error;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use alloc::vec::Vec;
use hkdf::Hkdf;
use sha2::Sha384;

pub const SESSION_ID: usize = 16;
pub const HEADER: usize = SESSION_ID + 4 + 8;
pub const TAG: usize = 16;
/// Bytes a record adds to its payload.
pub const OVERHEAD: usize = HEADER + TAG;
/// A sender moves to the next key epoch after this many records.
pub const RECORDS_PER_EPOCH: u64 = 1 << 32;
/// The largest payload one record carries.
pub const MAX_PAYLOAD: usize = 1 << 20;

/// One direction's keys.
pub(crate) struct Keys {
    secret: [u8; 48],
    cipher: Aes256Gcm,
    iv: [u8; 12],
}

impl Keys {
    pub(crate) fn new(secret: [u8; 48]) -> Keys {
        let hk = Hkdf::<Sha384>::from_prk(&secret).expect("48 bytes is a SHA-384 key");
        let (mut key, mut iv) = ([0u8; 32], [0u8; 12]);
        hk.expand(b"xsh1 key", &mut key).expect("32 bytes fit");
        hk.expand(b"xsh1 iv", &mut iv).expect("12 bytes fit");
        Keys { secret, cipher: Aes256Gcm::new(&key.into()), iv }
    }

    /// The next epoch's keys. The step cannot be run backwards.
    fn next(&self) -> Keys {
        let hk = Hkdf::<Sha384>::from_prk(&self.secret).expect("48 bytes is a SHA-384 key");
        let mut secret = [0u8; 48];
        hk.expand(b"xsh1 next", &mut secret).expect("48 bytes fit");
        Keys::new(secret)
    }

    fn nonce(&self, number: u64) -> Nonce<aes_gcm::aead::consts::U12> {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(number.to_be_bytes()) {
            *a ^= b;
        }
        n.into()
    }

    pub(crate) fn seal(&self, number: u64, aad: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = payload.to_vec();
        let tag = self.cipher.encrypt_in_place_detached(&self.nonce(number), aad, &mut out).expect("payload within AES-GCM limits");
        out.extend_from_slice(&tag);
        out
    }

    pub(crate) fn open(&self, number: u64, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        if sealed.len() < TAG {
            return Err(Error::Malformed);
        }
        let (body, tag) = sealed.split_at(sealed.len() - TAG);
        let mut out = body.to_vec();
        self.cipher.decrypt_in_place_detached(&self.nonce(number), aad, &mut out, Tag::from_slice(tag)).map_err(|_| Error::Sealed)?;
        Ok(out)
    }
}

/// Which record numbers were taken already: the newest, and the 64 before it.
#[derive(Default)]
struct Window {
    newest: Option<u64>,
    seen: u64,
}

impl Window {
    fn fresh(&self, number: u64) -> bool {
        match self.newest {
            None => true,
            Some(top) if number > top => true,
            Some(top) => top - number < 64 && self.seen & (1 << (top - number)) == 0,
        }
    }

    /// Marks `number` taken. True when it is the newest so far.
    fn take(&mut self, number: u64) -> bool {
        match self.newest {
            Some(top) if number <= top => {
                self.seen |= 1 << (top - number);
                false
            }
            Some(top) => {
                let step = number - top;
                self.seen = if step >= 64 { 1 } else { (self.seen << step) | 1 };
                self.newest = Some(number);
                true
            }
            None => {
                self.seen = 1;
                self.newest = Some(number);
                true
            }
        }
    }
}

/// A record that opened.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    pub payload: Vec<u8>,
    /// True when this is the newest record so far. A server that follows a roaming
    /// client moves its return path only on such a record, so a replayed old packet
    /// cannot pull the session to another address.
    pub newest: bool,
}

/// An established session: seals what this side sends, opens what the other sent.
pub struct Session {
    id: [u8; SESSION_ID],
    send: Keys,
    send_epoch: u32,
    send_number: u64,
    recv: Keys,
    recv_epoch: u32,
    window: Window,
}

impl Session {
    pub(crate) fn new(id: [u8; SESSION_ID], send: [u8; 48], recv: [u8; 48]) -> Session {
        Session { id, send: Keys::new(send), send_epoch: 0, send_number: 0, recv: Keys::new(recv), recv_epoch: 0, window: Window::default() }
    }

    pub fn id(&self) -> &[u8; SESSION_ID] {
        &self.id
    }

    /// The session a record claims to belong to, for finding the session when a
    /// record arrives from an address or connection not seen before. It proves
    /// nothing until `open` succeeds.
    pub fn id_of(record: &[u8]) -> Option<[u8; SESSION_ID]> {
        record.get(..SESSION_ID)?.try_into().ok()
    }

    /// Moves this side's sending to the next key epoch now. It also happens by
    /// itself every `RECORDS_PER_EPOCH` records. The other side follows on the first
    /// record it opens from the new epoch.
    pub fn rekey(&mut self) {
        self.send = self.send.next();
        self.send_epoch = self.send_epoch.checked_add(1).expect("2^32 key epochs");
        self.send_number = 0;
    }

    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= MAX_PAYLOAD, "xsh record payload too large");
        if self.send_number >= RECORDS_PER_EPOCH {
            self.rekey();
        }
        let mut record = Vec::with_capacity(payload.len() + OVERHEAD);
        record.extend_from_slice(&self.id);
        record.extend_from_slice(&self.send_epoch.to_be_bytes());
        record.extend_from_slice(&self.send_number.to_be_bytes());
        let sealed = self.send.seal(self.send_number, &record, payload);
        record.extend_from_slice(&sealed);
        self.send_number += 1;
        record
    }

    pub fn open(&mut self, record: &[u8]) -> Result<Opened, Error> {
        if record.len() < OVERHEAD || record.len() > MAX_PAYLOAD + OVERHEAD {
            return Err(Error::Malformed);
        }
        let (header, sealed) = record.split_at(HEADER);
        if header[..SESSION_ID] != self.id {
            return Err(Error::Sealed);
        }
        let epoch = u32::from_be_bytes(header[SESSION_ID..SESSION_ID + 4].try_into().expect("4 bytes"));
        let number = u64::from_be_bytes(header[SESSION_ID + 4..].try_into().expect("8 bytes"));
        if epoch == self.recv_epoch {
            if !self.window.fresh(number) {
                return Err(Error::Replay);
            }
            let payload = self.recv.open(number, header, sealed)?;
            let newest = self.window.take(number);
            Ok(Opened { payload, newest })
        } else if self.recv_epoch.checked_add(1) == Some(epoch) {
            // Only a record that opens under the next keys moves this side forward,
            // so a forged header cannot push the receiver out of step.
            let next = self.recv.next();
            let payload = next.open(number, header, sealed)?;
            self.recv = next;
            self.recv_epoch = epoch;
            self.window = Window::default();
            self.window.take(number);
            Ok(Opened { payload, newest: true })
        } else {
            Err(Error::Epoch)
        }
    }
}
