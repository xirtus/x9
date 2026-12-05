//! Frames: what travels inside records.
//!
//! A record's payload is a run of frames, each `type (1) | stream (4) | length (4) |
//! body`. Streams are numbered by whoever opens them: the client uses odd numbers,
//! the server even ones. A frame type this side does not know is skipped, so new
//! types can be added without breaking old peers.
use crate::Error;
use alloc::string::String;
use alloc::vec::Vec;

/// What a stream is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An interactive shell on a terminal of `cols` by `rows`; `arg` names the
    /// terminal type.
    Terminal,
    /// One command, given in `arg`, with no terminal.
    Command,
    /// Request and reply messages to the service named in `arg`.
    Rpc,
    /// An X9 (SXP) session: files, blobs and namespaces under the session's caps.
    X9,
    /// A kind this side does not know. It answers with `Refuse`.
    Other(u8),
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Terminal => 1,
            Kind::Command => 2,
            Kind::Rpc => 3,
            Kind::X9 => 4,
            Kind::Other(n) => n,
        }
    }

    fn from(code: u8) -> Kind {
        match code {
            1 => Kind::Terminal,
            2 => Kind::Command,
            3 => Kind::Rpc,
            4 => Kind::X9,
            n => Kind::Other(n),
        }
    }
}

/// What a shell tells the far terminal about its own state, as data and not as
/// escape codes hidden in the output. A terminal can then fold a command's output,
/// jump between prompts, show failures and follow the folder without guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// A prompt begins.
    Prompt,
    /// The user's command starts running; the text is the command.
    Run,
    /// The command ended; the text is its exit status.
    Done,
    /// The working folder changed; the text is the folder.
    Folder,
    /// The window title; the text is the title.
    Title,
    Other(u8),
}

impl Mark {
    fn code(self) -> u8 {
        match self {
            Mark::Prompt => 1,
            Mark::Run => 2,
            Mark::Done => 3,
            Mark::Folder => 4,
            Mark::Title => 5,
            Mark::Other(n) => n,
        }
    }

    fn from(code: u8) -> Mark {
        match code {
            1 => Mark::Prompt,
            2 => Mark::Run,
            3 => Mark::Done,
            4 => Mark::Folder,
            5 => Mark::Title,
            n => Mark::Other(n),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// Asks for a new stream.
    Open { stream: u32, kind: Kind, arg: String, cols: u16, rows: u16 },
    /// The stream is open.
    Accept { stream: u32 },
    /// The stream was not opened, and why.
    Refuse { stream: u32, reason: String },
    /// Bytes on a stream. `lane` 0 is input and output, 1 is error output.
    Data { stream: u32, lane: u8, bytes: Vec<u8> },
    /// The sender may be sent `credit` more data bytes on this stream.
    Credit { stream: u32, credit: u32 },
    /// The terminal changed size.
    Resize { stream: u32, cols: u16, rows: u16 },
    /// Deliver a signal by name, such as `INT` or `TERM`.
    Signal { stream: u32, name: String },
    /// No more data will come from the sender on this stream.
    End { stream: u32 },
    /// The program ended with this status. The stream is over.
    Exit { stream: u32, status: i32 },
    /// A structured note about the shell's state.
    Mark { stream: u32, mark: Mark, text: String },
    /// Hands the far side a capability token to use on this stream's behalf. The
    /// token must be an attenuated one: narrower and shorter-lived than the
    /// sender's own. This is what xsh has in place of agent forwarding.
    Delegate { stream: u32, token: Vec<u8> },
    /// Asks for a `Pong` with the same number. Also what a roaming client sends
    /// first from a new address.
    Ping { number: u64 },
    Pong { number: u64 },
    /// The session is over, and why.
    Bye { reason: String },
}

const OPEN: u8 = 1;
const ACCEPT: u8 = 2;
const REFUSE: u8 = 3;
const DATA: u8 = 4;
const CREDIT: u8 = 5;
const RESIZE: u8 = 6;
const SIGNAL: u8 = 7;
const END: u8 = 8;
const EXIT: u8 = 9;
const MARK: u8 = 10;
const DELEGATE: u8 = 11;
const PING: u8 = 12;
const PONG: u8 = 13;
const BYE: u8 = 14;

const HEAD: usize = 9;

fn text(bytes: &[u8]) -> Result<String, Error> {
    core::str::from_utf8(bytes).map(String::from).map_err(|_| Error::Malformed)
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(b.get(at..at + 2).ok_or(Error::Malformed)?.try_into().expect("2 bytes")))
}

impl Frame {
    /// Appends this frame to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (kind, stream, body): (u8, u32, Vec<u8>) = match self {
            Frame::Open { stream, kind, arg, cols, rows } => {
                let mut b = alloc::vec![kind.code()];
                b.extend_from_slice(&cols.to_be_bytes());
                b.extend_from_slice(&rows.to_be_bytes());
                b.extend_from_slice(arg.as_bytes());
                (OPEN, *stream, b)
            }
            Frame::Accept { stream } => (ACCEPT, *stream, Vec::new()),
            Frame::Refuse { stream, reason } => (REFUSE, *stream, reason.as_bytes().to_vec()),
            Frame::Data { stream, lane, bytes } => {
                let mut b = Vec::with_capacity(1 + bytes.len());
                b.push(*lane);
                b.extend_from_slice(bytes);
                (DATA, *stream, b)
            }
            Frame::Credit { stream, credit } => (CREDIT, *stream, credit.to_be_bytes().to_vec()),
            Frame::Resize { stream, cols, rows } => {
                let mut b = cols.to_be_bytes().to_vec();
                b.extend_from_slice(&rows.to_be_bytes());
                (RESIZE, *stream, b)
            }
            Frame::Signal { stream, name } => (SIGNAL, *stream, name.as_bytes().to_vec()),
            Frame::End { stream } => (END, *stream, Vec::new()),
            Frame::Exit { stream, status } => (EXIT, *stream, status.to_be_bytes().to_vec()),
            Frame::Mark { stream, mark, text } => {
                let mut b = alloc::vec![mark.code()];
                b.extend_from_slice(text.as_bytes());
                (MARK, *stream, b)
            }
            Frame::Delegate { stream, token } => (DELEGATE, *stream, token.clone()),
            Frame::Ping { number } => (PING, 0, number.to_be_bytes().to_vec()),
            Frame::Pong { number } => (PONG, 0, number.to_be_bytes().to_vec()),
            Frame::Bye { reason } => (BYE, 0, reason.as_bytes().to_vec()),
        };
        out.push(kind);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
    }

    /// One record payload holding these frames.
    pub fn encode_all(frames: &[Frame]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in frames {
            f.encode(&mut out);
        }
        out
    }

    /// Every frame in a record payload. Unknown types are left out; a frame that is
    /// cut short or laid out wrongly fails the whole payload.
    pub fn decode_all(mut payload: &[u8]) -> Result<Vec<Frame>, Error> {
        let mut frames = Vec::new();
        while !payload.is_empty() {
            if payload.len() < HEAD {
                return Err(Error::Malformed);
            }
            let kind = payload[0];
            let stream = u32::from_be_bytes(payload[1..5].try_into().expect("4 bytes"));
            let len = u32::from_be_bytes(payload[5..9].try_into().expect("4 bytes")) as usize;
            let b = payload.get(HEAD..HEAD + len).ok_or(Error::Malformed)?;
            payload = &payload[HEAD + len..];
            let eight = || -> Result<[u8; 8], Error> { b.try_into().map_err(|_| Error::Malformed) };
            let four = || -> Result<[u8; 4], Error> { b.try_into().map_err(|_| Error::Malformed) };
            let empty = || if b.is_empty() { Ok(()) } else { Err(Error::Malformed) };
            frames.push(match kind {
                OPEN => {
                    let code = *b.first().ok_or(Error::Malformed)?;
                    Frame::Open { stream, kind: Kind::from(code), cols: u16_at(b, 1)?, rows: u16_at(b, 3)?, arg: text(&b[5..])? }
                }
                ACCEPT => {
                    empty()?;
                    Frame::Accept { stream }
                }
                REFUSE => Frame::Refuse { stream, reason: text(b)? },
                DATA => Frame::Data { stream, lane: *b.first().ok_or(Error::Malformed)?, bytes: b[1..].to_vec() },
                CREDIT => Frame::Credit { stream, credit: u32::from_be_bytes(four()?) },
                RESIZE => {
                    if b.len() != 4 {
                        return Err(Error::Malformed);
                    }
                    Frame::Resize { stream, cols: u16_at(b, 0)?, rows: u16_at(b, 2)? }
                }
                SIGNAL => Frame::Signal { stream, name: text(b)? },
                END => {
                    empty()?;
                    Frame::End { stream }
                }
                EXIT => Frame::Exit { stream, status: i32::from_be_bytes(four()?) },
                MARK => Frame::Mark { stream, mark: Mark::from(*b.first().ok_or(Error::Malformed)?), text: text(&b[1..])? },
                DELEGATE => Frame::Delegate { stream, token: b.to_vec() },
                PING => Frame::Ping { number: u64::from_be_bytes(eight()?) },
                PONG => Frame::Pong { number: u64::from_be_bytes(eight()?) },
                BYE => Frame::Bye { reason: text(b)? },
                _ => continue,
            });
        }
        Ok(frames)
    }
}
