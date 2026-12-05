//! Writable shares: `Create`, `Unlink`, `Rename`, `List` and BLAKE3-verified staged
//! uploads (`StageOpen` / `StageChunk` / `CommitPath`), checked against the session's
//! capability token before the namespace is touched.
//!
//! Rights: `create` (c) to make a name, `delete` (d) to remove or move one away,
//! `write` (w) to upload, `read` (r) to list. A rename needs `d` on the source and `c`
//! on the target (and `d` on the target too when it replaces). A replacing commit
//! needs `d` on the target as well.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sxp_cap::Rights;
use sxp_wire::payload::{
    node_kind, rename_flags, stage_flags, valid_name, CreateReq, DirEntry, ListReq, RenameReq,
    StageChunkReq, StageOpenReq, StageOpenResp, UnlinkReq,
};
use sxp_wire::{Opcode, Status};

use crate::{join_path, Namespace, NsError, Session};

/// Stages one session may hold open at once.
const MAX_STAGES: usize = 16;
/// Listing bytes per reply (keeps a page well inside one frame).
const LIST_BUDGET: usize = 48 * 1024;
/// Re-hash step when an upload resumes.
const REHASH_STEP: usize = 1 << 20;

pub(crate) struct Stage {
    key: String,
    target: String,
    digest: [u8; 32],
    size: u64,
    have: u64,
    replace: bool,
    hasher: blake3::Hasher,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

type Reply = (Status, Vec<u8>);
fn st(e: NsError) -> Reply {
    (e.to_wire_status(), Vec::new())
}
fn only(s: Status) -> Reply {
    (s, Vec::new())
}

impl<N: Namespace> Session<N> {
    fn allow(&self, path: &str, rights: Rights, pku: u32, now: u64) -> Result<(), NsError> {
        if self.is_token_revoked(&self.cap) {
            return Err(NsError::PermissionDenied);
        }
        self.cap
            .authorize(path, rights, pku, now)
            .map_err(NsError::Cap)
    }

    fn child(&self, dir_fid: u32, name: &str) -> Result<String, Reply> {
        if !valid_name(name) {
            return Err(only(Status::InvalidFrame));
        }
        let dir = self
            .fids
            .get(&dir_fid)
            .ok_or_else(|| only(Status::InvalidFid))?;
        Ok(join_path(dir, name))
    }

    pub(crate) fn mutate(
        &mut self,
        op: Opcode,
        fid: u32,
        body: &[u8],
        pku: u32,
        now: u64,
    ) -> Reply {
        if self.is_token_revoked(&self.cap) {
            return only(Status::Revoked);
        }
        match self.mutate_inner(op, fid, body, pku, now) {
            Ok(r) | Err(r) => r,
        }
    }

    fn mutate_inner(
        &mut self,
        op: Opcode,
        fid: u32,
        body: &[u8],
        pku: u32,
        now: u64,
    ) -> Result<Reply, Reply> {
        let bad = || only(Status::InvalidFrame);
        match op {
            Opcode::Create => {
                let req = CreateReq::decode(body).map_err(|_| bad())?;
                if req.kind != node_kind::FILE && req.kind != node_kind::DIR {
                    return Err(bad());
                }
                let path = self.child(fid, req.name)?;
                self.allow(&path, Rights::CREATE, pku, now).map_err(st)?;
                self.namespace
                    .create(&path, req.kind == node_kind::DIR)
                    .map_err(st)?;
                Ok(only(Status::Ok))
            }
            Opcode::Unlink => {
                let req = UnlinkReq::decode(body).map_err(|_| bad())?;
                let path = self.child(fid, req.name)?;
                self.allow(&path, Rights::DELETE, pku, now).map_err(st)?;
                self.namespace.unlink(&path).map_err(st)?;
                Ok(only(Status::Ok))
            }
            Opcode::Rename => {
                let req = RenameReq::decode(body).map_err(|_| bad())?;
                let from = self.child(fid, req.from)?;
                let to = self.child(req.to_dir_fid, req.to)?;
                let replace = req.flags & rename_flags::REPLACE != 0;
                self.allow(&from, Rights::DELETE, pku, now).map_err(st)?;
                self.allow(&to, Rights::CREATE, pku, now).map_err(st)?;
                if replace && self.namespace.exists(&to) {
                    self.allow(&to, Rights::DELETE, pku, now).map_err(st)?;
                }
                self.namespace.rename(&from, &to, replace).map_err(st)?;
                Ok(only(Status::Ok))
            }
            Opcode::List => {
                let req = if body.is_empty() {
                    ListReq {
                        start: 0,
                        max_entries: u32::MAX,
                    }
                } else {
                    ListReq::decode(body).map_err(|_| bad())?
                };
                let dir = self
                    .fids
                    .get(&fid)
                    .cloned()
                    .ok_or_else(|| only(Status::InvalidFid))?;
                self.allow(&dir, Rights::READ, pku, now).map_err(st)?;
                let entries = self.namespace.list_dir(&dir).map_err(st)?;
                let mut out = alloc::vec![0u8; 4];
                let mut next = 0u32;
                let mut buf = [0u8; DirEntry::HEADER_LEN + sxp_wire::payload::MAX_NAME_LEN];
                for (i, e) in entries.iter().enumerate().skip(req.start as usize) {
                    let sent = i - req.start as usize;
                    let rec = DirEntry {
                        kind: e.kind,
                        size: e.size,
                        mtime: e.mtime,
                        name: &e.name,
                    };
                    if sent as u32 >= req.max_entries.max(1)
                        || out.len() + rec.encoded_len() > LIST_BUDGET
                    {
                        next = i as u32;
                        break;
                    }
                    if !valid_name(&e.name) {
                        continue;
                    }
                    let n = rec.encode(&mut buf).map_err(|_| only(Status::Internal))?;
                    out.extend_from_slice(&buf[..n]);
                }
                out[..4].copy_from_slice(&next.to_le_bytes());
                Ok((Status::Ok, out))
            }
            Opcode::StageOpen => {
                let req = StageOpenReq::decode(body).map_err(|_| bad())?;
                let target = self.child(fid, req.name)?;
                let replace = req.flags & stage_flags::REPLACE != 0;
                self.allow(&target, Rights::WRITE.union(Rights::CREATE), pku, now)
                    .map_err(st)?;
                if replace && self.namespace.exists(&target) {
                    self.allow(&target, Rights::DELETE, pku, now).map_err(st)?;
                }
                // The same file to the same place resumes; a new session finds what an
                // interrupted one left behind.
                let key = format!("{}-{}", hex(&req.digest[..16]), req.size);
                if let Some((&id, s)) = self
                    .stages
                    .iter_mut()
                    .find(|(_, s)| s.key == key && s.target == target)
                {
                    // The latest open says whether to replace (its rights were just checked).
                    s.replace = replace;
                    let resp = StageOpenResp {
                        stage_id: id,
                        have: s.have,
                    };
                    let mut b = [0u8; StageOpenResp::ENCODED_LEN];
                    resp.encode(&mut b).map_err(|_| only(Status::Internal))?;
                    return Ok((Status::Ok, b.to_vec()));
                }
                if self.stages.len() >= MAX_STAGES {
                    return Err(only(Status::Busy));
                }
                let mut have = self.namespace.stage_len(&key).map_err(st)?;
                if have > req.size {
                    self.namespace.stage_abort(&key).map_err(st)?;
                    have = 0;
                }
                let mut hasher = blake3::Hasher::new();
                let mut at = 0u64;
                while at < have {
                    let piece = self
                        .namespace
                        .stage_read(&key, at, REHASH_STEP)
                        .map_err(st)?;
                    if piece.is_empty() {
                        break;
                    }
                    hasher.update(&piece);
                    at += piece.len() as u64;
                }
                if at != have {
                    // The staged bytes could not be read back: start over.
                    self.namespace.stage_abort(&key).map_err(st)?;
                    hasher = blake3::Hasher::new();
                    have = 0;
                }
                let id = self.next_stage;
                self.next_stage = self.next_stage.wrapping_add(1).max(1);
                self.stages.insert(
                    id,
                    Stage {
                        key,
                        target,
                        digest: req.digest,
                        size: req.size,
                        have,
                        replace,
                        hasher,
                    },
                );
                let mut b = [0u8; StageOpenResp::ENCODED_LEN];
                StageOpenResp { stage_id: id, have }
                    .encode(&mut b)
                    .map_err(|_| only(Status::Internal))?;
                Ok((Status::Ok, b.to_vec()))
            }
            Opcode::StageChunk => {
                let req = StageChunkReq::decode(body).map_err(|_| bad())?;
                let s = self
                    .stages
                    .get_mut(&fid)
                    .ok_or_else(|| only(Status::InvalidFid))?;
                if req.offset != s.have {
                    return Err((Status::WrongOffset, s.have.to_le_bytes().to_vec()));
                }
                if s.have + req.data.len() as u64 > s.size {
                    return Err(bad());
                }
                let key = s.key.clone();
                let have = self.namespace.stage_append(&key, req.data).map_err(st)?;
                let s = self
                    .stages
                    .get_mut(&fid)
                    .ok_or_else(|| only(Status::InvalidFid))?;
                if have != s.have + req.data.len() as u64 {
                    return Err(only(Status::Internal));
                }
                s.hasher.update(req.data);
                s.have = have;
                self.stats.bytes_written += req.data.len() as u64;
                Ok((Status::Ok, have.to_le_bytes().to_vec()))
            }
            Opcode::CommitPath => {
                let s = self
                    .stages
                    .get(&fid)
                    .ok_or_else(|| only(Status::InvalidFid))?;
                if s.have != s.size {
                    return Err((Status::WrongOffset, s.have.to_le_bytes().to_vec()));
                }
                // Rights are checked again: the token may have expired mid-upload.
                let (target, replace, key) = (s.target.clone(), s.replace, s.key.clone());
                self.allow(&target, Rights::WRITE.union(Rights::CREATE), pku, now)
                    .map_err(st)?;
                if *s.hasher.finalize().as_bytes() != s.digest {
                    self.stages.remove(&fid);
                    let _ = self.namespace.stage_abort(&key);
                    return Err(only(Status::HashMismatch));
                }
                if replace && self.namespace.exists(&target) {
                    self.allow(&target, Rights::DELETE, pku, now).map_err(st)?;
                }
                self.namespace
                    .stage_commit(&key, &target, replace)
                    .map_err(st)?;
                self.stages.remove(&fid);
                Ok(only(Status::Ok))
            }
            _ => Err(only(Status::Unsupported)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemNamespace;
    use alloc::vec;
    use sxp_cap::{CapToken, NodeId};
    use sxp_wire::{flags, FrameView, FrameWriter};

    /// Sends one op and returns (status, body).
    fn call<N: Namespace>(
        s: &mut Session<N>,
        op: Opcode,
        fid: u32,
        body: &[u8],
        now: u64,
    ) -> (Status, Vec<u8>) {
        let mut req = vec![0u8; 256 * 1024];
        let mut w = FrameWriter::new(&mut req, 1, 1, 0, 0).unwrap();
        w.push_op(op, fid, Status::Ok, body).unwrap();
        let n = w.finish().unwrap();
        let mut resp = vec![0u8; 256 * 1024];
        let m = s.dispatch(&req[..n], &mut resp, now).unwrap();
        let view = FrameView::parse_and_validate(&resp[..m]).unwrap();
        assert!(view.header.flags & flags::RESPONSE != 0);
        let o = view.ops().next().unwrap();
        (
            Status::from_u16(o.header.status),
            o.body[..o.header.body_len as usize].to_vec(),
        )
    }
    fn walk<N: Namespace>(s: &mut Session<N>, new_fid: u32, path: &str) -> Status {
        let mut b = new_fid.to_le_bytes().to_vec();
        b.extend_from_slice(path.as_bytes());
        call(s, Opcode::Walk, 0, &b, 10).0
    }
    fn enc<F: FnOnce(&mut [u8]) -> usize>(f: F) -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        let n = f(&mut b);
        b.truncate(n);
        b
    }
    fn session(ops: &str, prefix: &str, expires: u64) -> Session<MemNamespace> {
        let cap = CapToken::mint(
            NodeId([1; 32]),
            NodeId([2; 32]),
            Rights::from_ops(ops).unwrap(),
            0,
            expires,
            prefix,
        )
        .unwrap();
        let mut ns = MemNamespace::new();
        ns.create("/share", true).unwrap();
        ns.insert("/share/old.txt", b"old".to_vec());
        ns.insert("/private/key", b"secret".to_vec());
        Session::new(cap, ns)
    }
    fn create(kind: u8, name: &str) -> Vec<u8> {
        enc(|b| CreateReq { kind, name }.encode(b).unwrap())
    }
    fn names(body: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = 4;
        while at < body.len() {
            let (e, n) = DirEntry::decode(&body[at..]).unwrap();
            out.push(String::from(e.name));
            at += n;
        }
        out
    }

    #[test]
    fn create_list_rename_unlink_follow_the_rights() {
        let mut s = session("rwcd", "/share", 0);
        assert_eq!(walk(&mut s, 1, "share"), Status::Ok);
        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                1,
                &create(node_kind::DIR, "albums"),
                10
            )
            .0,
            Status::Ok
        );
        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                1,
                &create(node_kind::FILE, "a.txt"),
                10
            )
            .0,
            Status::Ok
        );
        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                1,
                &create(node_kind::FILE, "a.txt"),
                10
            )
            .0,
            Status::Exists
        );
        for bad in ["..", "x/y", "", "."] {
            assert_eq!(
                call(&mut s, Opcode::Create, 1, &create(node_kind::FILE, bad), 10).0,
                Status::InvalidFrame,
                "{bad:?}"
            );
        }
        let (st, body) = call(&mut s, Opcode::List, 1, &[], 10);
        assert_eq!(st, Status::Ok);
        assert_eq!(names(&body), ["a.txt", "albums", "old.txt"]);

        // Paging.
        let (_, body) = call(
            &mut s,
            Opcode::List,
            1,
            &enc(|b| {
                ListReq {
                    start: 1,
                    max_entries: 1,
                }
                .encode(b)
                .unwrap()
            }),
            10,
        );
        assert_eq!(names(&body), ["albums"]);
        assert_eq!(u32::from_le_bytes(body[..4].try_into().unwrap()), 2);

        assert_eq!(walk(&mut s, 2, "share/albums"), Status::Ok);
        let mv = enc(|b| {
            RenameReq {
                to_dir_fid: 2,
                flags: 0,
                from: "a.txt",
                to: "b.txt",
            }
            .encode(b)
            .unwrap()
        });
        assert_eq!(call(&mut s, Opcode::Rename, 1, &mv, 10).0, Status::Ok);
        assert!(s.namespace.exists("/share/albums/b.txt"));
        assert_eq!(
            call(
                &mut s,
                Opcode::Unlink,
                1,
                &enc(|b| UnlinkReq { name: "albums" }.encode(b).unwrap()),
                10
            )
            .0,
            Status::NotEmpty
        );
        assert_eq!(
            call(
                &mut s,
                Opcode::Unlink,
                2,
                &enc(|b| UnlinkReq { name: "b.txt" }.encode(b).unwrap()),
                10
            )
            .0,
            Status::Ok
        );
        assert_eq!(
            call(
                &mut s,
                Opcode::Unlink,
                1,
                &enc(|b| UnlinkReq { name: "albums" }.encode(b).unwrap()),
                10
            )
            .0,
            Status::Ok
        );
    }

    #[test]
    fn missing_rights_and_paths_outside_the_share_are_refused() {
        let mut s = session("rw", "/share", 0);
        assert_eq!(walk(&mut s, 1, "share"), Status::Ok);
        assert_eq!(
            call(&mut s, Opcode::Create, 1, &create(node_kind::FILE, "n"), 10).0,
            Status::PermissionDenied
        );
        assert_eq!(
            call(
                &mut s,
                Opcode::Unlink,
                1,
                &enc(|b| UnlinkReq { name: "old.txt" }.encode(b).unwrap()),
                10
            )
            .0,
            Status::PermissionDenied
        );
        // Create-only can't delete; rename needs d on the source.
        let mut s = session("rc", "/share", 0);
        walk(&mut s, 1, "share");
        let mv = enc(|b| {
            RenameReq {
                to_dir_fid: 1,
                flags: 0,
                from: "old.txt",
                to: "new.txt",
            }
            .encode(b)
            .unwrap()
        });
        assert_eq!(
            call(&mut s, Opcode::Rename, 1, &mv, 10).0,
            Status::PermissionDenied
        );
        // Root fid 0 is "/", outside the /share prefix.
        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                0,
                &create(node_kind::FILE, "evil"),
                10
            )
            .0,
            Status::PermissionDenied
        );
        assert!(!s.namespace.exists("/evil"));
        // Expired token.
        let mut s = session("rwcd", "/share", 100);
        walk(&mut s, 1, "share");
        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                1,
                &create(node_kind::FILE, "late"),
                101
            )
            .0,
            Status::CapExpired
        );
    }

    fn stage_open(
        s: &mut Session<MemNamespace>,
        data: &[u8],
        name: &str,
        flags: u32,
    ) -> (Status, Option<StageOpenResp>) {
        let digest = *blake3::hash(data).as_bytes();
        let (st, body) = call(
            s,
            Opcode::StageOpen,
            1,
            &enc(|b| {
                StageOpenReq {
                    digest,
                    size: data.len() as u64,
                    flags,
                    name,
                }
                .encode(b)
                .unwrap()
            }),
            10,
        );
        (st, StageOpenResp::decode(&body).ok())
    }
    fn chunk(
        s: &mut Session<MemNamespace>,
        id: u32,
        offset: u64,
        data: &[u8],
    ) -> (Status, Vec<u8>) {
        let mut b = offset.to_le_bytes().to_vec();
        b.extend_from_slice(data);
        call(s, Opcode::StageChunk, id, &b, 10)
    }

    #[test]
    fn staged_upload_resumes_verifies_and_commits_atomically() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut s = session("rwcd", "/share", 0);
        walk(&mut s, 1, "share");
        let (st, r) = stage_open(&mut s, &data, "movie.mkv", 0);
        assert_eq!(st, Status::Ok);
        let r = r.unwrap();
        assert_eq!(r.have, 0);
        assert_eq!(chunk(&mut s, r.stage_id, 0, &data[..65536]).0, Status::Ok);
        // Out of order: told where to resume.
        let (st, body) = chunk(&mut s, r.stage_id, 70_000, &data[70_000..80_000]);
        assert_eq!(
            (st, u64::from_le_bytes(body.try_into().unwrap())),
            (Status::WrongOffset, 65536)
        );
        // Commit too early.
        assert_eq!(
            call(&mut s, Opcode::CommitPath, r.stage_id, &[], 10).0,
            Status::WrongOffset
        );
        assert!(
            !s.namespace.exists("/share/movie.mkv"),
            "nothing visible before commit"
        );

        // The connection drops; a new session (same namespace) resumes from 65536.
        let ns = core::mem::take(&mut s.namespace);
        let cap = s.cap;
        let mut s = Session::new(cap, ns);
        walk(&mut s, 1, "share");
        let (_, r) = stage_open(&mut s, &data, "movie.mkv", 0);
        let r = r.unwrap();
        assert_eq!(r.have, 65536);
        let mut at = r.have as usize;
        while at < data.len() {
            let end = (at + 60_000).min(data.len());
            assert_eq!(
                chunk(&mut s, r.stage_id, at as u64, &data[at..end]).0,
                Status::Ok
            );
            at = end;
        }
        assert_eq!(
            call(&mut s, Opcode::CommitPath, r.stage_id, &[], 10).0,
            Status::Ok
        );
        assert_eq!(
            s.namespace.read("/share/movie.mkv", 0, usize::MAX).unwrap(),
            data
        );

        // Replacing needs the flag (and the d right).
        let (_, r) = stage_open(&mut s, b"new", "old.txt", 0);
        let r = r.unwrap();
        chunk(&mut s, r.stage_id, 0, b"new");
        assert_eq!(
            call(&mut s, Opcode::CommitPath, r.stage_id, &[], 10).0,
            Status::Exists
        );
        let (_, r) = stage_open(&mut s, b"new", "old.txt", stage_flags::REPLACE);
        let r = r.unwrap();
        assert_eq!(
            r.have, 3,
            "same content, same target: resumes the open stage"
        );
        assert_eq!(
            call(&mut s, Opcode::CommitPath, r.stage_id, &[], 10).0,
            Status::Ok
        );
        assert_eq!(s.namespace.read("/share/old.txt", 0, 10).unwrap(), b"new");
        // Without the d right, replacing is refused up front.
        let mut s = session("rwc", "/share", 0);
        walk(&mut s, 1, "share");
        assert_eq!(
            stage_open(&mut s, b"x", "old.txt", stage_flags::REPLACE).0,
            Status::PermissionDenied
        );
    }

    #[test]
    fn wrong_content_is_refused_at_commit() {
        let mut s = session("rwc", "/share", 0);
        walk(&mut s, 1, "share");
        let (_, r) = stage_open(&mut s, b"the real bytes", "f", 0);
        let r = r.unwrap();
        assert_eq!(
            chunk(&mut s, r.stage_id, 0, b"the fake bytes").0,
            Status::Ok
        );
        assert_eq!(
            call(&mut s, Opcode::CommitPath, r.stage_id, &[], 10).0,
            Status::HashMismatch
        );
        assert!(!s.namespace.exists("/share/f"));
        // Too many bytes.
        let (_, r) = stage_open(&mut s, b"abc", "g", 0);
        assert_eq!(
            chunk(&mut s, r.unwrap().stage_id, 0, b"abcd").0,
            Status::InvalidFrame
        );
        // Upload needs w and c.
        let mut s = session("rc", "/share", 0);
        walk(&mut s, 1, "share");
        assert_eq!(stage_open(&mut s, b"x", "h", 0).0, Status::PermissionDenied);
    }
}
