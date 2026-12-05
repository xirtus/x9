//! `xsh ls`, `get`, `put`, `rm`, `mkdir` and `mv`: files on a server, as X9
//! operations on a stream of the xsh session. See docs/XSH.md.
use crate::common::{fail, Link};
use crate::{goodbye, next_frames, open_session, Options, Wire};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use sxp_wire::payload::{node_kind, rename_flags, stage_flags, CreateReq, DirEntry, ListReq, RenameReq, StageOpenReq, StageOpenResp, UnlinkReq};
use sxp_wire::{FrameView, FrameWriter, NodeStat, Opcode, Status};
use xsh::{Frame, Kind};

const STREAM: u32 = 1;
/// File bytes in one request or response.
const PIECE: usize = 64 * 1024;

type Op = (Opcode, u32, Vec<u8>);
type Answer = (Status, Vec<u8>);

fn why(status: Status) -> &'static str {
    match status {
        Status::NotFound => "there is no such file or folder",
        Status::PermissionDenied => "you are not allowed to do that there",
        Status::CapExpired => "your grant has ended",
        Status::Exists => "that name is already taken",
        Status::NotEmpty => "the folder is not empty",
        Status::Busy => "the server is busy; try again",
        Status::HashMismatch => "the file arrived damaged and was not kept",
        Status::Unsupported => "the server cannot do that",
        _ => "the server could not do that",
    }
}

/// `HOST:PATH`, with an IPv6 address in square brackets.
fn target(text: &str) -> (String, Vec<String>) {
    let split = match text.strip_prefix('[') {
        Some(rest) => rest.split_once("]:"),
        None => text.split_once(':'),
    };
    let Some((host, path)) = split.filter(|(host, _)| !host.is_empty()) else { fail(format!("xsh: `{text}` should be HOST:PATH, such as server:photos/cat.jpg")) };
    (host.to_string(), parts(path))
}

/// The names in a path. `..` is refused rather than guessed at.
fn parts(path: &str) -> Vec<String> {
    let names: Vec<String> = path.split('/').filter(|p| !p.is_empty() && *p != ".").map(str::to_string).collect();
    if names.iter().any(|p| p == "..") {
        fail("xsh: a path on the server cannot contain `..`");
    }
    names
}

fn shown(parts: &[String]) -> String {
    format!("/{}", parts.join("/"))
}

fn encoded(len: usize, fill: impl FnOnce(&mut [u8]) -> Result<usize, sxp_wire::WireError>) -> Vec<u8> {
    let mut body = vec![0u8; len];
    let n = fill(&mut body).unwrap_or_else(|_| fail("xsh: that name is too long"));
    body.truncate(n);
    body
}

/// A session with an open stream of X9 file operations.
struct Remote {
    wire: Wire,
    link: Arc<Link>,
    name: String,
    pinged: Instant,
    have: Vec<u8>,
    seq: u64,
    fid: u32,
}

impl Remote {
    fn open(host: &str, options: &Options) -> Remote {
        let (wire, link, name) = open_session(host, options);
        let mut remote = Remote { wire, link, name, pinged: Instant::now(), have: Vec::new(), seq: 0, fid: 0 };
        if let Some(token) = &options.grant {
            remote.link.send_now(&[Frame::Delegate { stream: STREAM, token: token.clone() }]).unwrap_or_else(|e| remote.lost(e));
        }
        remote.link.send_now(&[Frame::Open { stream: STREAM, kind: Kind::X9, arg: String::new(), cols: 0, rows: 0 }]).unwrap_or_else(|e| remote.lost(e));
        loop {
            for frame in remote.frames() {
                match frame {
                    Frame::Accept { .. } => return remote,
                    other => remote.other(other),
                }
            }
        }
    }

    fn lost(&self, e: std::io::Error) -> ! {
        fail(format!("xsh: the connection to {} was lost: {e}", self.name))
    }

    fn frames(&mut self) -> Vec<Frame> {
        match next_frames(&mut self.wire, &self.link, &mut self.pinged) {
            Ok(frames) => frames,
            Err(e) => self.lost(e),
        }
    }

    /// Frames that are not an answer.
    fn other(&mut self, frame: Frame) {
        match frame {
            Frame::Data { lane: 1, bytes, .. } => drop(std::io::stderr().write_all(&bytes)),
            Frame::Data { bytes, .. } => self.have.extend_from_slice(&bytes),
            Frame::Refuse { reason, .. } => fail(format!("xsh: {} refused: {reason}", self.name)),
            Frame::Exit { .. } => fail(format!("xsh: {} closed the file stream", self.name)),
            Frame::Bye { reason } => fail(format!("xsh: {} closed the session: {reason}", self.name)),
            Frame::Ping { number } => drop(self.link.send_now(&[Frame::Pong { number }])),
            _ => {}
        }
    }

    /// Sends one request of several operations and waits for its answers.
    fn call(&mut self, ops: &[Op]) -> Vec<Answer> {
        let room = 64 + ops.iter().map(|(_, _, body)| body.len() + 32).sum::<usize>();
        let mut request = vec![0u8; 4 + room];
        self.seq += 1;
        let mut writer = FrameWriter::new(&mut request[4..], 1, self.seq, 0, 0).expect("room for the header");
        for (op, fid, body) in ops {
            writer.push_op(*op, *fid, Status::Ok, body).expect("room for the operation");
        }
        let n = writer.finish().expect("at least one operation");
        request.truncate(4 + n);
        request[..4].copy_from_slice(&(n as u32).to_be_bytes());
        let link = self.link.clone();
        // The request is sent from a second thread: over UDP a large one only
        // gets through while this thread goes on hearing the server.
        std::thread::scope(|scope| {
            let sending = scope.spawn(move || link.send_data(STREAM, 0, &request));
            let answers = loop {
                if self.have.len() >= 4 {
                    let len = u32::from_be_bytes([self.have[0], self.have[1], self.have[2], self.have[3]]) as usize;
                    if self.have.len() >= 4 + len {
                        let view = FrameView::parse_and_validate(&self.have[4..4 + len]).unwrap_or_else(|_| fail(format!("xsh: {} sent an answer that makes no sense", self.name)));
                        let answers: Vec<Answer> = view.ops().map(|o| (Status::from_u16(o.header.status), o.body[..o.header.body_len as usize].to_vec())).collect();
                        self.have.drain(..4 + len);
                        break answers;
                    }
                }
                for frame in self.frames() {
                    self.other(frame);
                }
            };
            if let Ok(Err(e)) = sending.join() {
                self.lost(e);
            }
            if answers.len() != ops.len() {
                fail(format!("xsh: {} sent an answer that makes no sense", self.name));
            }
            answers
        })
    }

    fn one(&mut self, op: Opcode, fid: u32, body: Vec<u8>) -> Answer {
        self.call(&[(op, fid, body)]).remove(0)
    }

    /// A handle on the file or folder at `parts`, inside the share.
    fn walk(&mut self, parts: &[String]) -> Result<u32, Status> {
        self.fid += 1;
        let mut body = self.fid.to_le_bytes().to_vec();
        body.extend_from_slice(b"share");
        for part in parts {
            body.push(b'/');
            body.extend_from_slice(part.as_bytes());
        }
        match self.one(Opcode::Walk, 0, body).0 {
            Status::Ok => Ok(self.fid),
            status => Err(status),
        }
    }

    /// The folder that holds `parts`, and the last name.
    fn parent<'a>(&mut self, parts: &'a [String], doing: &str) -> (u32, &'a str) {
        let Some((name, folder)) = parts.split_last() else { fail(format!("xsh: cannot {doing} the shared folder itself")) };
        match self.walk(folder) {
            Ok(fid) => (fid, name),
            Err(status) => fail(format!("xsh: cannot {doing} {}: {} ({})", shown(parts), why(status), shown(folder))),
        }
    }

    /// Ends the stream and the session, then the program.
    fn finish(mut self) -> ! {
        let _ = self.link.send(&[Frame::End { stream: STREAM }]);
        'wait: loop {
            for frame in self.frames() {
                if matches!(frame, Frame::Exit { .. }) {
                    break 'wait;
                }
            }
        }
        goodbye(&self.wire, &self.link);
        std::process::exit(0);
    }
}

fn list(remote: &mut Remote, parts: &[String]) {
    let fid = remote.walk(parts).unwrap_or_else(|s| fail(format!("xsh: cannot list {}: {}", shown(parts), why(s))));
    let mut start = 0u32;
    let mut out = std::io::stdout().lock();
    loop {
        let body = encoded(ListReq::ENCODED_LEN, |b| ListReq { start, max_entries: u32::MAX }.encode(b));
        let (status, page) = remote.one(Opcode::List, fid, body);
        if status != Status::Ok || page.len() < 4 {
            fail(format!("xsh: cannot list {}: {}", shown(parts), if status == Status::PermissionDenied { "it is not a folder, or you are not allowed to read it" } else { why(status) }));
        }
        let mut at = 4;
        while at < page.len() {
            let Ok((entry, used)) = DirEntry::decode(&page[at..]) else { break };
            let folder = entry.kind == node_kind::DIR;
            let _ = writeln!(out, "{:>14}  {}{}", if folder { "-".to_string() } else { entry.size.to_string() }, entry.name, if folder { "/" } else { "" });
            at += used;
        }
        start = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
        if start == 0 {
            break;
        }
    }
}

fn get(remote: &mut Remote, parts: &[String], local: Option<&str>) {
    let cannot = |s: Status| -> ! { fail(format!("xsh: cannot get {}: {}", shown(parts), why(s))) };
    let Some(name) = parts.last() else { fail("xsh: name a file to get") };
    let fid = remote.walk(parts).unwrap_or_else(|s| cannot(s));
    let (status, stat) = remote.one(Opcode::Stat, fid, Vec::new());
    let size = match (status, NodeStat::decode(&stat)) {
        (Status::Ok, Ok(stat)) => stat.size,
        (status, _) => cannot(status),
    };
    if size > u32::MAX as u64 {
        fail(format!("xsh: {} is larger than 4 GiB, which xsh get cannot fetch yet", shown(parts)));
    }
    let local = local.unwrap_or(name);
    let to_stdout = local == "-";
    // The file appears under its name only when it is whole.
    let partial = format!("{local}.xsh-part");
    let mut out: Box<dyn Write> = if to_stdout { Box::new(std::io::stdout().lock()) } else { Box::new(std::fs::File::create(&partial).unwrap_or_else(|e| fail(format!("xsh: cannot write {partial}: {e}")))) };
    let mut at = 0u64;
    while at < size {
        let mut body = (at as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&(PIECE as u32).to_le_bytes());
        let (status, bytes) = remote.one(Opcode::Read, fid, body);
        if status != Status::Ok {
            cannot(status);
        }
        if bytes.is_empty() {
            fail(format!("xsh: {} got shorter while it was fetched", shown(parts)));
        }
        out.write_all(&bytes).unwrap_or_else(|e| fail(format!("xsh: cannot write {local}: {e}")));
        at += bytes.len() as u64;
    }
    out.flush().unwrap_or_else(|e| fail(format!("xsh: cannot write {local}: {e}")));
    drop(out);
    if !to_stdout {
        std::fs::rename(&partial, local).unwrap_or_else(|e| fail(format!("xsh: cannot write {local}: {e}")));
    }
}

fn put(remote: &mut Remote, local: &str, mut parts: Vec<String>, folder: bool, replace: bool) {
    let cannot = |e: std::io::Error| -> ! { fail(format!("xsh: cannot read {local}: {e}")) };
    let mut file = std::fs::File::open(local).unwrap_or_else(|e| cannot(e));
    if !file.metadata().unwrap_or_else(|e| cannot(e)).is_file() {
        fail(format!("xsh: {local} is not a file. xsh put sends one file at a time."));
    }
    // `put file server:folder/` and `put file server:` keep the file's own name.
    if folder || parts.is_empty() || remote.walk(&parts).is_ok_and(|fid| is_folder(remote, fid)) {
        let name = Path::new(local).file_name().and_then(|n| n.to_str()).unwrap_or_else(|| fail(format!("xsh: {local} has no usable name")));
        parts.push(name.to_string());
    }
    let refused = |s: Status| -> ! { fail(format!("xsh: cannot put {}: {}", shown(&parts), why(s))) };
    let (dir, name) = remote.parent(&parts, "put");
    if !replace && remote.walk(&parts).is_ok() {
        fail(format!("xsh: {} is already there. Add --replace to put the new file in its place.", shown(&parts)));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; PIECE];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).unwrap_or_else(|e| cannot(e));
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    let open = StageOpenReq { digest: *hasher.finalize().as_bytes(), size, flags: if replace { stage_flags::REPLACE } else { 0 }, name };
    let (status, body) = remote.one(Opcode::StageOpen, dir, encoded(open.encoded_len(), |b| open.encode(b)));
    let stage = match (status, StageOpenResp::decode(&body)) {
        (Status::Ok, Ok(stage)) => stage,
        (status, _) => refused(status),
    };
    // The server may hold the start of this file from a try that was cut off.
    let mut at = stage.have.min(size);
    file.seek(SeekFrom::Start(at)).unwrap_or_else(|e| cannot(e));
    while at < size {
        let n = file.read(&mut buf).unwrap_or_else(|e| cannot(e));
        if n == 0 {
            fail(format!("xsh: {local} changed while it was sent"));
        }
        let mut chunk = at.to_le_bytes().to_vec();
        chunk.extend_from_slice(&buf[..n]);
        let (status, _) = remote.one(Opcode::StageChunk, stage.stage_id, chunk);
        if status != Status::Ok {
            refused(status);
        }
        at += n as u64;
    }
    match remote.one(Opcode::CommitPath, stage.stage_id, Vec::new()).0 {
        Status::Ok => {}
        Status::HashMismatch | Status::WrongOffset => fail(format!("xsh: {local} changed while it was sent, so nothing was kept. Send it again.")),
        status => refused(status),
    }
}

/// Only a folder can be listed.
fn is_folder(remote: &mut Remote, fid: u32) -> bool {
    let body = encoded(ListReq::ENCODED_LEN, |b| ListReq { start: 0, max_entries: 1 }.encode(b));
    remote.one(Opcode::List, fid, body).0 == Status::Ok
}

const USAGE: &str = "  xsh ls HOST:FOLDER
  xsh get HOST:FILE [LOCAL]      LOCAL may be - for the terminal
  xsh put LOCAL HOST:PATH [--replace]
  xsh mkdir HOST:FOLDER
  xsh rm HOST:PATH               a file, or a folder that is empty
  xsh mv HOST:FROM TO [--replace]";

pub fn run(command: &str, args: &[String], options: &Options) -> ! {
    let replace = args.iter().any(|a| a == "--replace");
    let args: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--replace").collect();
    let usage = || -> ! { fail(format!("xsh {command} is used like this:\n{USAGE}")) };
    match (command, args.as_slice()) {
        ("ls", [at]) => {
            let (host, parts) = target(at);
            let mut remote = Remote::open(&host, options);
            list(&mut remote, &parts);
            remote.finish()
        }
        ("get", [at]) | ("get", [at, _]) => {
            let (host, parts) = target(at);
            let mut remote = Remote::open(&host, options);
            get(&mut remote, &parts, args.get(1).copied());
            remote.finish()
        }
        ("put", [local, at]) => {
            let (host, parts) = target(at);
            let mut remote = Remote::open(&host, options);
            put(&mut remote, local, parts, at.ends_with('/'), replace);
            remote.finish()
        }
        ("mkdir", [at]) => {
            let (host, parts) = target(at);
            let mut remote = Remote::open(&host, options);
            let (dir, name) = remote.parent(&parts, "make");
            let make = CreateReq { kind: node_kind::DIR, name };
            match remote.one(Opcode::Create, dir, encoded(make.encoded_len(), |b| make.encode(b))).0 {
                Status::Ok => remote.finish(),
                status => fail(format!("xsh: cannot make {}: {}", shown(&parts), why(status))),
            }
        }
        ("rm", [at]) => {
            let (host, parts) = target(at);
            let mut remote = Remote::open(&host, options);
            let (dir, name) = remote.parent(&parts, "remove");
            let gone = UnlinkReq { name };
            match remote.one(Opcode::Unlink, dir, encoded(gone.encoded_len(), |b| gone.encode(b))).0 {
                Status::Ok => remote.finish(),
                status => fail(format!("xsh: cannot remove {}: {}", shown(&parts), why(status))),
            }
        }
        ("mv", [from, to]) => {
            let (host, from) = target(from);
            // The new place is on the same server; `HOST:` in front of it is allowed.
            let to = match to.split_once(':') {
                Some((again, path)) if again == host => parts(path),
                _ => parts(to),
            };
            let mut remote = Remote::open(&host, options);
            let (from_dir, from_name) = remote.parent(&from, "move");
            let (to_dir, to_name) = remote.parent(&to, "move to");
            let moved = RenameReq { to_dir_fid: to_dir, flags: if replace { rename_flags::REPLACE } else { 0 }, from: from_name, to: to_name };
            match remote.one(Opcode::Rename, from_dir, encoded(moved.encoded_len(), |b| moved.encode(b))).0 {
                Status::Ok => remote.finish(),
                Status::Exists => fail(format!("xsh: {} is already there. Add --replace to put this in its place.", shown(&to))),
                status => fail(format!("xsh: cannot move {} to {}: {}", shown(&from), shown(&to), why(status))),
            }
        }
        _ => usage(),
    }
}
