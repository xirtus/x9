//! A writable folder on disk mounted at `/share` (`x9d --share-dir PATH`): the X9
//! equivalent of an FTP/SFTP/SMB share.
//!
//! Rules:
//! - Every path is resolved under the canonical root, refusing `..`, NUL, backslashes
//!   and symlinks that lead outside it (checked on the parent before any change).
//! - No in-place writes: uploads go through the staged protocol (`StageOpen` /
//!   `StageChunk` / `CommitPath`) into `<root>/.x9-stage/`, are fsynced, then linked at
//!   the target in one step. A replacing commit is one `rename`; a non-replacing one is
//!   a hard link, which fails if the name appeared meanwhile. Readers see the old file
//!   or the whole new one.
//! - The stage folder is hidden from listings and paths; stages survive restarts, so an
//!   interrupted upload resumes from the last byte on disk.
//! - Rights are the session's job (`sxp-ns`); anonymous sessions never get `c`/`d`.

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use sxp_ns::{DirListing, Namespace, NsError};
use sxp_wire::payload::node_kind;
use sxp_wire::{node_mode, MimeType, NodeStat};

pub const MOUNT: &str = "/share";
const STAGE_DIR: &str = ".x9-stage";

#[derive(Clone)]
pub struct ShareDir {
    root: PathBuf,
}

fn io_err(e: std::io::Error) -> NsError {
    match e.kind() {
        std::io::ErrorKind::NotFound => NsError::NotFound,
        std::io::ErrorKind::AlreadyExists => NsError::Exists,
        std::io::ErrorKind::PermissionDenied => NsError::PermissionDenied,
        std::io::ErrorKind::DirectoryNotEmpty => NsError::NotEmpty,
        _ => NsError::ReadOnly,
    }
}

impl ShareDir {
    pub fn new(root: &Path) -> Result<Self, String> {
        let root =
            fs::canonicalize(root).map_err(|e| format!("share-dir '{}': {e}", root.display()))?;
        if !root.is_dir() {
            return Err(format!("share-dir '{}' is not a directory", root.display()));
        }
        fs::create_dir_all(root.join(STAGE_DIR))
            .map_err(|e| format!("share-dir stage folder: {e}"))?;
        Ok(Self { root })
    }

    pub fn is_share_path(norm: &str) -> bool {
        norm == MOUNT || norm.starts_with("/share/")
    }

    /// The relative components of an X9 path under `/share`, all plain names.
    fn rel(path: &str) -> Result<Vec<String>, NsError> {
        if path.contains('\0') || path.contains('\\') {
            return Err(NsError::PermissionDenied);
        }
        let norm = format!("/{}", path.trim_matches('/'));
        let rest = if norm == MOUNT {
            ""
        } else {
            norm.strip_prefix("/share/").ok_or(NsError::NotFound)?
        };
        let mut out = Vec::new();
        for comp in Path::new(rest).components() {
            match comp {
                Component::Normal(s) => {
                    let s = s.to_str().ok_or(NsError::PermissionDenied)?;
                    if out.is_empty() && s == STAGE_DIR {
                        return Err(NsError::NotFound);
                    }
                    out.push(s.to_string());
                }
                Component::CurDir => {}
                _ => return Err(NsError::PermissionDenied),
            }
        }
        Ok(out)
    }

    /// Disk path for `path`. The parent must exist and resolve inside the root; the
    /// last component itself may be missing (for create) and is never followed.
    fn resolve(&self, path: &str) -> Result<PathBuf, NsError> {
        let parts = Self::rel(path)?;
        let Some((last, parents)) = parts.split_last() else {
            return Ok(self.root.clone());
        };
        let parent = self.root.join(parents.iter().collect::<PathBuf>());
        let canon = fs::canonicalize(&parent).map_err(io_err)?;
        if !canon.starts_with(&self.root) || !canon.is_dir() {
            return Err(NsError::PermissionDenied);
        }
        let full = canon.join(last);
        // A symlink as the last component could point anywhere: refuse to use it.
        if fs::symlink_metadata(&full)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(NsError::PermissionDenied);
        }
        Ok(full)
    }

    fn stage_path(&self, key: &str) -> Result<PathBuf, NsError> {
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-' || b.is_ascii_digit())
        {
            return Err(NsError::InvalidBody);
        }
        Ok(self.root.join(STAGE_DIR).join(key))
    }

    fn sync_dir(dir: &Path) {
        // Durability of the rename itself (POSIX); a no-op error elsewhere.
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

impl Namespace for ShareDir {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let p = self.resolve(path)?;
        let mut f = fs::File::open(&p).map_err(io_err)?;
        if !f.metadata().map_err(io_err)?.is_file() {
            return Err(NsError::NotFound);
        }
        f.seek(SeekFrom::Start(offset as u64)).map_err(io_err)?;
        let mut buf = Vec::new();
        f.take(max_len.min(16 << 20) as u64)
            .read_to_end(&mut buf)
            .map_err(io_err)?;
        Ok(buf)
    }

    fn write(&mut self, _path: &str, _data: &[u8]) -> Result<usize, NsError> {
        // Uploads must be staged and verified; there is no partial in-place write.
        Err(NsError::Unsupported)
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve(path).map(|p| p.exists()).unwrap_or(false)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let base = format!("/{}", prefix.trim_matches('/'));
        self.list_dir(prefix)
            .map(|v| {
                v.into_iter()
                    .map(|e| format!("{}/{}", base.trim_end_matches('/'), e.name))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn stat(&self, path: &str) -> Result<NodeStat, NsError> {
        let p = self.resolve(path)?;
        let m = fs::metadata(&p).map_err(io_err)?;
        let mtime = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        Ok(NodeStat {
            size: if m.is_dir() { 0 } else { m.len() },
            mtime,
            // No ETag: hashing a multi-GB file per stat is too slow; use HashFetch for content.
            etag: [0u8; 32],
            mime: MimeType::OctetStream as u16,
            mode: node_mode::READABLE | node_mode::WRITABLE,
            reserved: [0u8; 12],
        })
    }

    fn create(&mut self, path: &str, dir: bool) -> Result<(), NsError> {
        let p = self.resolve(path)?;
        if p == self.root {
            return Err(NsError::Exists);
        }
        if dir {
            fs::create_dir(&p).map_err(io_err)
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
                .map(|_| ())
                .map_err(io_err)
        }
    }

    fn unlink(&mut self, path: &str) -> Result<(), NsError> {
        let p = self.resolve(path)?;
        if p == self.root {
            return Err(NsError::PermissionDenied);
        }
        let m = fs::symlink_metadata(&p).map_err(io_err)?;
        if m.is_dir() {
            if fs::read_dir(&p).map_err(io_err)?.next().is_some() {
                return Err(NsError::NotEmpty);
            }
            fs::remove_dir(&p).map_err(io_err)
        } else {
            fs::remove_file(&p).map_err(io_err)
        }
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), NsError> {
        let (src, dst) = (self.resolve(from)?, self.resolve(to)?);
        if src == self.root || dst == self.root {
            return Err(NsError::PermissionDenied);
        }
        fs::symlink_metadata(&src).map_err(io_err)?;
        if dst.starts_with(&src) {
            return Err(NsError::PermissionDenied);
        }
        if !replace && fs::symlink_metadata(&dst).is_ok() {
            return Err(NsError::Exists);
        }
        fs::rename(&src, &dst).map_err(io_err)?;
        if let Some(parent) = dst.parent() {
            Self::sync_dir(parent);
        }
        Ok(())
    }

    fn list_dir(&self, path: &str) -> Result<Vec<DirListing>, NsError> {
        let p = self.resolve(path)?;
        let mut out = Vec::new();
        for e in fs::read_dir(&p).map_err(io_err)? {
            let Ok(e) = e else { continue };
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            if p == self.root && name == STAGE_DIR {
                continue;
            }
            let Ok(m) = e.metadata() else { continue };
            if m.file_type().is_symlink() {
                continue;
            }
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            out.push(DirListing {
                name,
                kind: if m.is_dir() {
                    node_kind::DIR
                } else {
                    node_kind::FILE
                },
                size: if m.is_dir() { 0 } else { m.len() },
                mtime,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn stage_len(&self, key: &str) -> Result<u64, NsError> {
        match fs::metadata(self.stage_path(key)?) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(io_err(e)),
        }
    }

    fn stage_append(&mut self, key: &str, data: &[u8]) -> Result<u64, NsError> {
        let p = self.stage_path(key)?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .map_err(io_err)?;
        f.write_all(data).map_err(io_err)?;
        Ok(f.metadata().map_err(io_err)?.len())
    }

    fn stage_read(&self, key: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, NsError> {
        let mut f = fs::File::open(self.stage_path(key)?).map_err(io_err)?;
        f.seek(SeekFrom::Start(offset)).map_err(io_err)?;
        let mut buf = Vec::new();
        f.take(max_len as u64)
            .read_to_end(&mut buf)
            .map_err(io_err)?;
        Ok(buf)
    }

    fn stage_commit(&mut self, key: &str, path: &str, replace: bool) -> Result<(), NsError> {
        let staged = self.stage_path(key)?;
        let target = self.resolve(path)?;
        if target == self.root || target.is_dir() {
            return Err(NsError::Exists);
        }
        fs::File::open(&staged)
            .and_then(|f| f.sync_all())
            .map_err(io_err)?;
        if replace {
            fs::rename(&staged, &target).map_err(io_err)?;
        } else {
            // A hard link fails if the name exists: no window where we could clobber it.
            fs::hard_link(&staged, &target).map_err(io_err)?;
            fs::remove_file(&staged).map_err(io_err)?;
        }
        if let Some(parent) = target.parent() {
            Self::sync_dir(parent);
        }
        Ok(())
    }

    fn stage_abort(&mut self, key: &str) -> Result<(), NsError> {
        match fs::remove_file(self.stage_path(key)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_cap::{CapToken, NodeId, Rights};
    use sxp_ns::Session;
    use sxp_wire::payload::{CreateReq, DirEntry, StageOpenReq, StageOpenResp, UnlinkReq};
    use sxp_wire::{FrameView, FrameWriter, Opcode, Status};

    fn call(s: &mut Session<ShareDir>, op: Opcode, fid: u32, body: &[u8]) -> (Status, Vec<u8>) {
        let mut req = vec![0u8; 256 * 1024];
        let mut w = FrameWriter::new(&mut req, 1, 1, 0, 0).unwrap();
        w.push_op(op, fid, Status::Ok, body).unwrap();
        let n = w.finish().unwrap();
        let mut resp = vec![0u8; 256 * 1024];
        let m = s.dispatch(&req[..n], &mut resp, 10).unwrap();
        let v = FrameView::parse_and_validate(&resp[..m]).unwrap();
        let o = v.ops().next().unwrap();
        (
            Status::from_u16(o.header.status),
            o.body[..o.header.body_len as usize].to_vec(),
        )
    }
    fn enc(f: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        let n = f(&mut b);
        b.truncate(n);
        b
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("x9-share-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn upload_list_rename_delete_on_disk() {
        let root = tmp("ops");
        fs::write(root.join("readme.txt"), b"hi").unwrap();
        let cap = CapToken::mint(
            NodeId([1; 32]),
            NodeId::ANY,
            Rights::from_ops("rwcd").unwrap(),
            0,
            0,
            "/share",
        )
        .unwrap();
        let mut s = Session::new(cap, ShareDir::new(&root).unwrap());
        let mut walk = 1u32.to_le_bytes().to_vec();
        walk.extend_from_slice(b"share");
        assert_eq!(call(&mut s, Opcode::Walk, 0, &walk).0, Status::Ok);

        assert_eq!(
            call(
                &mut s,
                Opcode::Create,
                1,
                &enc(|b| CreateReq {
                    kind: node_kind::DIR,
                    name: "photos"
                }
                .encode(b)
                .unwrap())
            )
            .0,
            Status::Ok
        );
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let digest = *blake3::hash(&data).as_bytes();
        let (st, body) = call(
            &mut s,
            Opcode::StageOpen,
            1,
            &enc(|b| {
                StageOpenReq {
                    digest,
                    size: data.len() as u64,
                    flags: 0,
                    name: "big.bin",
                }
                .encode(b)
                .unwrap()
            }),
        );
        assert_eq!(st, Status::Ok);
        let id = StageOpenResp::decode(&body).unwrap().stage_id;
        for (i, c) in data.chunks(100_000).enumerate() {
            let mut b = ((i * 100_000) as u64).to_le_bytes().to_vec();
            b.extend_from_slice(c);
            assert_eq!(call(&mut s, Opcode::StageChunk, id, &b).0, Status::Ok);
        }
        assert!(!root.join("big.bin").exists(), "invisible until commit");
        assert_eq!(call(&mut s, Opcode::CommitPath, id, &[]).0, Status::Ok);
        assert_eq!(fs::read(root.join("big.bin")).unwrap(), data);
        assert_eq!(
            fs::read_dir(root.join(STAGE_DIR)).unwrap().count(),
            0,
            "stage cleaned up"
        );

        let (st, body) = call(&mut s, Opcode::List, 1, &[]);
        assert_eq!(st, Status::Ok);
        let mut names = Vec::new();
        let mut at = 4;
        while at < body.len() {
            let (e, n) = DirEntry::decode(&body[at..]).unwrap();
            names.push(e.name.to_string());
            at += n;
        }
        assert_eq!(
            names,
            ["big.bin", "photos", "readme.txt"],
            "stage folder hidden"
        );

        let mv = enc(|b| {
            sxp_wire::payload::RenameReq {
                to_dir_fid: 1,
                flags: 0,
                from: "big.bin",
                to: "readme.txt",
            }
            .encode(b)
            .unwrap()
        });
        assert_eq!(call(&mut s, Opcode::Rename, 1, &mv).0, Status::Exists);
        assert_eq!(
            call(
                &mut s,
                Opcode::Unlink,
                1,
                &enc(|b| UnlinkReq { name: "readme.txt" }.encode(b).unwrap())
            )
            .0,
            Status::Ok
        );
        assert_eq!(call(&mut s, Opcode::Rename, 1, &mv).0, Status::Ok);
        assert_eq!(fs::read(root.join("readme.txt")).unwrap().len(), data.len());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn paths_cannot_leave_the_share() {
        let root = tmp("escape");
        let outside = tmp("outside");
        fs::write(outside.join("secret"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let mut d = ShareDir::new(&root).unwrap();
        assert!(d.read("/share/../etc/passwd", 0, 10).is_err());
        assert!(d.read("/share/.x9-stage/anything", 0, 10).is_err());
        assert!(d.create("/share/a\\b", false).is_err());
        assert_eq!(d.write("/share/x", b"y"), Err(NsError::Unsupported));
        #[cfg(unix)]
        {
            assert!(
                d.read("/share/link/secret", 0, 10).is_err(),
                "symlinked parent outside root"
            );
            assert!(
                d.unlink("/share/link").is_err(),
                "symlink itself is never used"
            );
            assert!(d
                .list_dir("/share")
                .unwrap()
                .iter()
                .all(|e| e.name != "link"));
        }
        assert!(d.stage_append("../../evil", b"x").is_err());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }
}
