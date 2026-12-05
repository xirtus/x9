//! X9 file streams on the server: SXP requests arrive on an xsh stream and are
//! answered from a shared folder, held to what the client's key or grant allows.
//!
//! On the stream, each SXP frame travels with its length in front (4 bytes, big
//! endian). One request gets one response, in order.
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use sxp_cap::{CapToken, NodeId, Rights, MAX_PREFIX_LEN};
use sxp_share::{ShareDir, MOUNT};
use sxp_wire::{FrameView, Opcode};
use xsh::grant::{within, Allowed};

/// The longest request one stream may send.
pub const MAX_REQUEST: usize = 512 * 1024;
/// The longest response.
const MAX_RESPONSE: usize = 1024 * 1024;
/// Bytes a client may have waiting before its stream is closed.
const MAX_WAITING: usize = 4 * MAX_REQUEST;

/// The rights that mean something for files.
const FILE_RIGHTS: Rights = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::CREATE.0 | Rights::DELETE.0);

/// What a key the server lists may do: everything, anywhere in the share.
pub fn cap_for_listed() -> CapToken {
    CapToken::mint(NodeId::ANY, NodeId::ANY, FILE_RIGHTS, 0, 0, MOUNT).expect("the mount is a good prefix")
}

/// What a grant allows in the share: its file rights, its end, and its folder.
/// A grant for a folder outside the share, or with no file rights, allows nothing.
pub fn cap_for_grant(grant: &Allowed, now: u64) -> Result<CapToken, String> {
    if grant.expires != 0 && now > grant.expires {
        return Err("your grant has ended".to_string());
    }
    let rights = Rights(grant.ops.0 & FILE_RIGHTS.0);
    if rights.0 == 0 {
        return Err("your grant gives no rights to files (r, w, c or d)".to_string());
    }
    let prefix = if within(MOUNT, &grant.path) {
        MOUNT
    } else if within(&grant.path, MOUNT) {
        grant.path.as_str()
    } else {
        return Err(format!("your grant is for {}, which is not in the shared folder", grant.path));
    };
    if prefix.len() > MAX_PREFIX_LEN {
        return Err(format!("your grant's folder name is longer than {MAX_PREFIX_LEN} bytes"));
    }
    CapToken::mint(NodeId::ANY, NodeId::ANY, rights, 0, grant.expires, prefix).map_err(|_| "your grant's folder is not a usable path".to_string())
}

/// Only file operations are served. In particular a client cannot swap the
/// stream's rights for a token of its own (`Attach`) or mint tokens (`CapGrant`).
fn offered(op: Opcode) -> bool {
    use Opcode::*;
    matches!(op, Walk | Read | Stat | Clunk | Create | Unlink | Rename | StageOpen | StageChunk | CommitPath | List)
}

fn check(request: &[u8]) -> Result<(), &'static str> {
    let view = FrameView::parse_and_validate(request).map_err(|_| "that is not an X9 request")?;
    for op in view.ops() {
        match op.header.opcode_enum() {
            Ok(code) if offered(code) => {}
            _ => return Err("this stream serves file operations only"),
        }
    }
    Ok(())
}

/// One stream's X9 session.
pub struct Files {
    session: sxp_ns::Session<ShareDir>,
    response: Vec<u8>,
}

impl Files {
    pub fn new(share: ShareDir, cap: CapToken) -> Files {
        Files { session: sxp_ns::Session::new(cap, share), response: vec![0u8; MAX_RESPONSE] }
    }

    /// Answers one request.
    pub fn answer(&mut self, request: &[u8], now: u64) -> Result<&[u8], &'static str> {
        check(request)?;
        let n = self.session.dispatch(request, &mut self.response, now).map_err(|_| "that request could not be answered: it asks for too much at once")?;
        Ok(&self.response[..n])
    }
}

/// The stream's input: bytes from the network, handed to the thread that answers.
pub struct Input {
    to: Option<mpsc::Sender<Vec<u8>>>,
    waiting: Arc<AtomicUsize>,
    flooded: Arc<AtomicBool>,
}

impl Write for Input {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.waiting.fetch_add(bytes.len(), Ordering::Relaxed) + bytes.len() > MAX_WAITING {
            // A client that does not wait for answers is cut off.
            self.flooded.store(true, Ordering::Relaxed);
            self.to = None;
        }
        match &self.to {
            Some(to) if to.send(bytes.to_vec()).is_ok() => Ok(bytes.len()),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts the thread that serves one stream. `send` carries bytes back (lane 0
/// answers, lane 1 a message for the person) and `exit` ends the stream.
pub fn serve(mut files: Files, send: impl Fn(u8, &[u8]) -> io::Result<()> + Send + 'static, exit: impl FnOnce(i32) + Send + 'static, clock: fn() -> u64) -> Input {
    let (to, from) = mpsc::channel::<Vec<u8>>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let flooded = Arc::new(AtomicBool::new(false));
    let (counted, cut) = (waiting.clone(), flooded.clone());
    std::thread::spawn(move || {
        let mut have: Vec<u8> = Vec::new();
        let status = 'stream: loop {
            let Ok(bytes) = from.recv() else {
                break if cut.load(Ordering::Relaxed) || !have.is_empty() { 1 } else { 0 };
            };
            counted.fetch_sub(bytes.len(), Ordering::Relaxed);
            have.extend_from_slice(&bytes);
            while have.len() >= 4 {
                let len = u32::from_be_bytes([have[0], have[1], have[2], have[3]]) as usize;
                if len > MAX_REQUEST {
                    let _ = send(1, b"xshd: that request is too long\n");
                    break 'stream 1;
                }
                if have.len() < 4 + len {
                    break;
                }
                match files.answer(&have[4..4 + len], clock()) {
                    Ok(response) => {
                        let mut out = Vec::with_capacity(4 + response.len());
                        out.extend_from_slice(&(response.len() as u32).to_be_bytes());
                        out.extend_from_slice(response);
                        if send(0, &out).is_err() {
                            break 'stream 1;
                        }
                    }
                    Err(why) => {
                        let _ = send(1, format!("xshd: {why}\n").as_bytes());
                        break 'stream 1;
                    }
                }
                have.drain(..4 + len);
            }
        };
        exit(status);
    });
    Input { to: Some(to), waiting, flooded }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_wire::{FrameWriter, Status};
    use xsh::grant::Ops;

    fn request(ops: &[(Opcode, u32, &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let mut w = FrameWriter::new(&mut buf, 1, 1, 0, 0).unwrap();
        for (op, fid, body) in ops {
            w.push_op(*op, *fid, Status::Ok, body).unwrap();
        }
        let n = w.finish().unwrap();
        buf.truncate(n);
        buf
    }

    fn statuses(response: &[u8]) -> Vec<Status> {
        FrameView::parse_and_validate(response).unwrap().ops().map(|o| Status::from_u16(o.header.status)).collect()
    }

    fn walk(fid: u32, path: &str) -> Vec<u8> {
        let mut b = fid.to_le_bytes().to_vec();
        b.extend_from_slice(path.as_bytes());
        b
    }

    fn folder(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xshd-x9-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("pub")).unwrap();
        std::fs::write(d.join("pub/hello"), b"hello").unwrap();
        std::fs::write(d.join("private"), b"secret").unwrap();
        d
    }

    #[test]
    fn a_client_cannot_swap_its_rights_or_mint_tokens() {
        let d = folder("attach");
        let grant = Allowed { ops: Ops::READ, path: "/share/pub".into(), expires: 0 };
        let mut files = Files::new(ShareDir::new(&d).unwrap(), cap_for_grant(&grant, 5).unwrap());
        // A token the client made for itself, for everything.
        let own = CapToken::mint(NodeId([7; 32]), NodeId::ANY, Rights::ALL, 0, 0, "/").unwrap().to_bytes();
        assert!(files.answer(&request(&[(Opcode::Attach, 0, &own)]), 5).is_err());
        assert!(files.answer(&request(&[(Opcode::Walk, 0, &walk(1, "share/pub")), (Opcode::CapGrant, 1, &[])]), 5).is_err());
        assert!(files.answer(&request(&[(Opcode::Write, 0, b"x")]), 5).is_err());
        assert!(files.answer(b"not a frame", 5).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_grant_holds_the_stream_to_its_folder_rights_and_end() {
        let d = folder("grant");
        let share = ShareDir::new(&d).unwrap();
        let read = (Opcode::Read, 1, &[0u8, 0, 0, 0, 16, 0, 0, 0][..]);
        let grant = Allowed { ops: Ops::READ.with(Ops::EXEC), path: "/share/pub".into(), expires: 100 };
        let mut files = Files::new(share.clone(), cap_for_grant(&grant, 5).unwrap());
        let inside = request(&[(Opcode::Walk, 0, &walk(1, "share/pub/hello")), read]);
        assert_eq!(statuses(files.answer(&inside, 5).unwrap()), [Status::Ok, Status::Ok]);
        let outside = request(&[(Opcode::Walk, 0, &walk(2, "share/private"))]);
        assert_eq!(statuses(files.answer(&outside, 5).unwrap()), [Status::PermissionDenied]);
        let make = sxp_wire::payload::CreateReq { kind: 1, name: "new" };
        let mut body = vec![0u8; 64];
        let n = make.encode(&mut body).unwrap();
        let create = request(&[(Opcode::Walk, 0, &walk(3, "share/pub")), (Opcode::Create, 3, &body[..n])]);
        assert_eq!(statuses(files.answer(&create, 5).unwrap()), [Status::Ok, Status::PermissionDenied]);
        assert!(!d.join("pub/new").exists());
        // The grant ends while the stream is open.
        assert_eq!(statuses(files.answer(&request(&[read]), 101).unwrap()), [Status::CapExpired]);

        // A grant for the whole system reaches the share, and no further.
        let all = Allowed { ops: Ops::READ, path: "/".into(), expires: 0 };
        assert_eq!(cap_for_grant(&all, 5).unwrap().prefix_str(), "/share");
        // No file rights, a folder elsewhere, or a grant that has ended: nothing.
        assert!(cap_for_grant(&Allowed { ops: Ops::EXEC, path: "/".into(), expires: 0 }, 5).is_err());
        assert!(cap_for_grant(&Allowed { ops: Ops::READ, path: "/etc".into(), expires: 0 }, 5).is_err());
        assert!(cap_for_grant(&Allowed { ops: Ops::READ, path: "/shared".into(), expires: 0 }, 5).is_err());
        assert!(cap_for_grant(&Allowed { ops: Ops::READ, path: "/share".into(), expires: 4 }, 5).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
