//! xsh over datagrams (UDP): what a stream transport gives for free, done here.
//!
//! Two things are needed. Handshake messages are larger than a datagram, so they
//! travel in **pieces**. And records can be lost, repeated or arrive out of order,
//! so `Reliable` numbers what it sends, sends it again until the other side has it,
//! and hands frames up in order, once.
//!
//! Every datagram starts with one byte: 0 for a handshake piece, 1 for a record.
//! Because a record names its session and not its sender's address, a client that
//! moves to another network just keeps sending; see `Received::newest`.
use crate::record::Session;
use crate::Error;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

const PIECE: u8 = 0;
const RECORD: u8 = 1;
/// The most handshake bytes in one piece. With headers this stays under the 1,280
/// byte packet every IPv6 path carries.
pub const PIECE_BYTES: usize = 1200;
/// The most pieces a message may have: enough for the largest handshake message.
pub const MAX_PIECES: usize = 16;

/// Cuts handshake message number `message` (1 to 4) into datagrams.
/// A datagram that carries nothing. A client sends some with message 1 so that it
/// has sent at least a third of what the server will answer with: a server that
/// answers only then cannot be used to flood someone else's address.
pub fn padding() -> Vec<u8> {
    let mut d = alloc::vec![0u8; 4 + PIECE_BYTES];
    d[3] = 1;
    d
}

/// What a server must have received from an address before it sends message 2.
pub const BYTES_BEFORE_ANSWER: usize = 3200;

pub fn pieces(message: u8, bytes: &[u8]) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = bytes.chunks(PIECE_BYTES).collect();
    assert!(!parts.is_empty() && parts.len() <= MAX_PIECES, "not an xsh handshake message");
    parts.iter().enumerate().map(|(i, part)| {
        let mut d = Vec::with_capacity(4 + part.len());
        d.extend_from_slice(&[PIECE, message, i as u8, parts.len() as u8]);
        d.extend_from_slice(part);
        d
    }).collect()
}

/// A record as a datagram.
pub fn record_datagram(record: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + record.len());
    d.push(RECORD);
    d.extend_from_slice(record);
    d
}

/// The record inside a datagram, if it is one.
pub fn as_record(datagram: &[u8]) -> Option<&[u8]> {
    match datagram.split_first() {
        Some((&RECORD, record)) => Some(record),
        _ => None,
    }
}

/// Puts one handshake message back together. It holds at most `MAX_PIECES` pieces
/// of `PIECE_BYTES`, so a stranger cannot make it hold more than about 19 KB.
pub struct Assembler {
    message: u8,
    count: usize,
    parts: Vec<Option<Vec<u8>>>,
}

impl Assembler {
    /// For handshake message number `message`.
    pub fn new(message: u8) -> Assembler {
        Assembler { message, count: 0, parts: Vec::new() }
    }

    /// Takes a datagram. Returns the whole message once every piece is here.
    /// Datagrams that are not pieces of this message are ignored.
    pub fn add(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let [PIECE, message, index, count, part @ ..] = datagram else { return None };
        let (index, count) = (*index as usize, *count as usize);
        if *message != self.message || count == 0 || count > MAX_PIECES || index >= count || part.is_empty() || part.len() > PIECE_BYTES {
            return None;
        }
        if self.count == 0 {
            self.count = count;
            self.parts = alloc::vec![None; count];
        }
        if count != self.count {
            return None;
        }
        self.parts[index].get_or_insert_with(|| part.to_vec());
        if self.parts.iter().any(Option::is_none) {
            return None;
        }
        Some(self.parts.iter().flatten().flatten().copied().collect())
    }
}

/// How many sent payloads may wait for the other side at once.
pub const SEND_WINDOW: usize = 256;
/// How far ahead of the next expected payload one may arrive and be kept.
pub const EARLY_WINDOW: u64 = 1024;
const FIRST_WAIT_MS: u64 = 250;
const LONGEST_WAIT_MS: u64 = 8000;

struct Waiting {
    number: u64,
    more: bool,
    payload: Vec<u8>,
    sent_ms: u64,
    tries: u32,
}

/// What one datagram brought.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// Frame payloads, in the order they were sent, each exactly once.
    pub payloads: Vec<Vec<u8>>,
    /// True when the record was the newest so far from the other side. A server
    /// answers to the address of the last such datagram: that is roaming.
    pub newest: bool,
}

/// A session made dependable over datagrams.
pub struct Reliable {
    session: Session,
    next_send: u64,
    waiting: VecDeque<Waiting>,
    next_receive: u64,
    early: BTreeMap<u64, (bool, Vec<u8>)>,
    /// Parts of a large payload received so far.
    partial: Vec<u8>,
    owe_ack: bool,
}

impl Reliable {
    pub fn new(session: Session) -> Reliable {
        Reliable { session, next_send: 0, waiting: VecDeque::new(), next_receive: 0, early: BTreeMap::new(), partial: Vec::new(), owe_ack: false }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// True while there is room to send more.
    pub fn can_send(&self) -> bool {
        self.waiting.len() < SEND_WINDOW
    }

    /// True when the other side has everything sent so far.
    pub fn settled(&self) -> bool {
        self.waiting.is_empty()
    }

    /// How long the oldest payload has gone unanswered. A caller decides from this
    /// when a silent peer is gone; a roaming client may be away for a long time.
    pub fn silent_for(&self, now_ms: u64) -> u64 {
        self.waiting.front().map_or(0, |w| now_ms.saturating_sub(w.sent_ms))
    }

    fn seal(&mut self, data: Option<(u64, bool, &[u8])>) -> Vec<u8> {
        let mut p = Vec::with_capacity(17 + data.map_or(0, |d| d.2.len()));
        p.push(data.map_or(0, |d| 1 + d.1 as u8));
        p.extend_from_slice(&self.next_receive.to_be_bytes());
        if let Some((number, _, payload)) = data {
            p.extend_from_slice(&number.to_be_bytes());
            p.extend_from_slice(payload);
        }
        self.owe_ack = false;
        record_datagram(&self.session.seal(&p))
    }

    /// Queues a frame payload and returns the datagram to send now, or `None`
    /// when the window is full (`can_send`).
    pub fn send(&mut self, payload: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        if !self.can_send() {
            return None;
        }
        Some(self.send_now(payload, now_ms))
    }

    /// Like `send` but never refused. For small control frames from the code that
    /// also reads the network: if it waited for room it would never see the
    /// acknowledgements that make room.
    pub fn send_now(&mut self, payload: &[u8], now_ms: u64) -> Vec<u8> {
        self.send_part(payload, false, now_ms)
    }

    /// One part of a payload too large for a datagram. Send the parts in order,
    /// `more` true on all but the last; the other side receives them as one.
    pub fn send_part(&mut self, payload: &[u8], more: bool, now_ms: u64) -> Vec<u8> {
        let number = self.next_send;
        self.next_send += 1;
        self.waiting.push_back(Waiting { number, more, payload: payload.to_vec(), sent_ms: now_ms, tries: 1 });
        self.seal(Some((number, more, payload)))
    }

    /// Takes a datagram from the network.
    pub fn receive(&mut self, datagram: &[u8]) -> Result<Received, Error> {
        let opened = self.session.open(as_record(datagram).ok_or(Error::Malformed)?)?;
        let p = &opened.payload;
        if p.len() < 9 || p[0] > 2 {
            return Err(Error::Malformed);
        }
        let acked = u64::from_be_bytes(p[1..9].try_into().expect("8 bytes"));
        if acked > self.next_send {
            return Err(Error::Malformed);
        }
        while self.waiting.front().is_some_and(|w| w.number < acked) {
            self.waiting.pop_front();
        }
        let mut got = Received { payloads: Vec::new(), newest: opened.newest };
        if p[0] != 0 {
            if p.len() < 17 {
                return Err(Error::Malformed);
            }
            let number = u64::from_be_bytes(p[9..17].try_into().expect("8 bytes"));
            self.owe_ack = true;
            if number == self.next_receive {
                self.take(p[0] == 2, &p[17..], &mut got.payloads);
                while let Some((more, next)) = self.early.remove(&self.next_receive) {
                    self.take(more, &next, &mut got.payloads);
                }
            } else if number > self.next_receive && number - self.next_receive < EARLY_WINDOW {
                self.early.entry(number).or_insert_with(|| (p[0] == 2, p[17..].to_vec()));
            }
        }
        Ok(got)
    }

    /// The next payload in order: whole, or a part to join to those before it.
    fn take(&mut self, more: bool, bytes: &[u8], out: &mut Vec<Vec<u8>>) {
        self.next_receive += 1;
        // A payload larger than a record may carry is dropped rather than stored.
        if self.partial.len() + bytes.len() <= crate::record::MAX_PAYLOAD {
            self.partial.extend_from_slice(bytes);
        }
        if !more {
            out.push(core::mem::take(&mut self.partial));
        }
    }

    /// Datagrams that are due: payloads not answered in time, sent again, and an
    /// acknowledgement if one is owed. Call it after `receive` and on a timer.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for i in 0..self.waiting.len() {
            let w = &self.waiting[i];
            let wait = (FIRST_WAIT_MS << (w.tries - 1).min(5)).min(LONGEST_WAIT_MS);
            if now_ms.saturating_sub(w.sent_ms) >= wait {
                let (number, more, payload) = (w.number, w.more, w.payload.clone());
                out.push(self.seal(Some((number, more, &payload))));
                let w = &mut self.waiting[i];
                w.sent_ms = now_ms;
                w.tries += 1;
            }
        }
        if self.owe_ack {
            out.push(self.seal(None));
        }
        out
    }
}
