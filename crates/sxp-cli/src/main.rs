//! `x9` (`sxp`) — Native X9/SXP command-line client (replaces `curl`, `9p`, and `ipfs`).

use std::fs;
use std::io::{self, BufRead, Read as _, Seek as _, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sxp_blob::{format_hash_uri, parse_hash_uri, verify_blob, DiskBlobStore, CHUNK_SIZE};
use sxp_cap::{Blake3Hash, CapToken, NodeId, Rights};
use sxp_ns::{Namespace, NsError, Session};
use sxp_transport::discovery::DEFAULT_MAX_SKEW_SECS;
use sxp_transport::gossip::decode_and_verify_peer_table;
use sxp_transport::nat::query_stun;
use sxp_transport::onion::{send_via_onion, OnionHop};
use sxp_transport::swarm::{PeerEndpoint, SwarmFetcher};
use sxp_transport::{
    encode_hex, fetch_blob_parallel, fetch_blob_resumable, parse_pubkey_hex, Keypair,
    SxpUdpClient, SxpUdpServer,
};
use sxp_ui::{style, UiBuilder, UiKind, NO_NODE};
use sxp_wire::payload::{HashPutReq, ReadReq, StreamSubReq, WalkReq};
use sxp_wire::{
    flags, node_mode, FrameView, FrameWriter, MimeType, NodeStat, Opcode, Status, WireError,
    FRAME_HEADER_LEN,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MAX_DECOMP_BUF: usize = 256 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "x9",
    version,
    about = "X9 (SXP) native CLI — replaces curl, 9p, and ipfs over encrypted UDP+Noise_IK"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a self-contained 2-node encrypted X9 mesh showcase (Noise_IK, 2-hop Onion, Ed25519 STUN, BLAKE3 HashFetch)
    Demo,
    /// Serve a local directory read-only over encrypted UDP+Noise_IK (X9's 1-command file server)
    Serve {
        /// Local directory to serve read-only at /
        dir: PathBuf,
        /// UDP+Noise_IK bind address
        #[arg(long, default_value = "0.0.0.0:7978")]
        udp_bind: String,
        /// Optional read-only HTTP/1.1 -> X9 bridge bind address (e.g. 127.0.0.1:7980)
        #[arg(long)]
        http_bridge: Option<String>,
    },
    /// Measure encrypted UDP+Noise_IK RTT via pipelined Walk(/telemetry/uptime)+Stat+Clunk probes
    Ping {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Number of probes to send
        #[arg(long, default_value_t = 10)]
        count: u32,
    },
    /// Open an interactive Plan 9 / X9 shell over one persistent encrypted Noise_IK UDP session
    Shell {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
    },
    /// List namespace paths on a remote SXP node over encrypted UDP+Noise_IK
    Ls {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
    },
    /// Query a seed node for our observed reflexive public SocketAddr (Ed25519-verified STUN)
    Stun {
        /// Seed node UDP address (e.g. 127.0.0.1:7978)
        seed_addr: String,
    },
    /// Read a synthetic file via a single pipelined Walk+Read+Clunk encrypted datagram
    Cat {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Namespace path (e.g. /telemetry/summary)
        path: String,
        /// Byte offset to start reading from
        #[arg(long, default_value_t = 0)]
        offset: u32,
        /// Maximum number of bytes to read
        #[arg(long, default_value_t = 65536)]
        len: u32,
        /// Optional comma-separated onion relay hops in <addr>:<pubkey_hex> format
        #[arg(long, value_delimiter = ',')]
        hops: Vec<String>,
    },
    /// Inspect synthetic node metadata (size, mime, mode, mtime, BLAKE3 etag) via Walk+Stat+Clunk
    Stat {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Namespace path (e.g. /ui/index or /telemetry/summary)
        path: String,
    },
    /// List discovered and mounted remote peers (/net/peers) on an SXP node
    Peers {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
    },
    /// Read and cryptographically verify a remote node's signed WAN/Headscale peer gossip table (/net/gossip)
    Gossip {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
    },
    /// Store a local file in the BLAKE3 DiskBlobStore and print its hash:// URI
    Put {
        /// File to ingest into the local blob store
        file: PathBuf,
        /// Local Lugosi data directory (stores blobs under <data-dir>/blobs)
        #[arg(long, default_value = ".lugosi")]
        data_dir: PathBuf,
    },
    /// Stream a local file in 64 KiB BLAKE3 chunks via Opcode::HashPut and print its hash:// URI
    Push {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Local file to upload
        file: PathBuf,
    },
    /// Recursively sync a local directory in 64 KiB BLAKE3 HashPut chunks and publish a canonical Directory Manifest
    Sync {
        /// Local directory to sync
        dir: PathBuf,
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
    },
    /// Watch a synthetic file over UDP+Noise_IK and print timestamped live values
    Watch {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Namespace path (e.g. /telemetry/summary or /net/beau-5090/gpu0/temp)
        path: String,
        /// Polling interval in milliseconds
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Number of iterations to run (0 = infinite)
        #[arg(long, default_value_t = 0)]
        count: u64,
    },
    /// Fetch all 64 KiB chunks for a hash://blake3:<hex> URI over UDP+Noise_IK using a parallel sliding window and verify BLAKE3
    Get {
        /// Remote node UDP address (e.g. 127.0.0.1:7978)
        addr: String,
        /// Remote node Noise_IK static public key (64 hex chars)
        pubkey_hex: String,
        /// Content-addressed URI (hash://blake3:<64-hex>)
        hash_uri: String,
        /// Optional output file path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Resume an interrupted download from existing 64 KiB chunks in <out>.sxp.part (or <out>)
        #[arg(long, default_value_t = false)]
        resume: bool,
        /// Concurrent sliding-window size for parallel chunk fetching
        #[arg(long, default_value_t = 8)]
        window: usize,
        /// Optional extra comma-separated peers in <addr>:<pubkey_hex> format
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
    },
    /// Stripe 64 KiB BLAKE3 chunks in parallel across multiple encrypted UDP+Noise_IK peers
    SwarmGet {
        /// Content-addressed URI (hash://blake3:<64-hex>)
        hash_uri: String,
        /// Comma-separated peer endpoints in <addr>=<pubkey_hex> format
        #[arg(long, value_delimiter = ',', required = true)]
        peers: Vec<String>,
        /// Optional output file path (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Concurrent sliding-window size for parallel chunk striping
        #[arg(long, default_value_t = 8)]
        window: usize,
    },
    /// Capability token operations
    Cap {
        #[command(subcommand)]
        action: CapAction,
    },
}

#[derive(Subcommand, Debug)]
enum CapAction {
    /// Mint and Ed25519-sign a CapToken
    Mint {
        /// Namespace path prefix (must start with '/')
        #[arg(long)]
        prefix: String,
        /// Permission letters: r(ead), w(rite), s(tream), e(xec), d(elegate)
        #[arg(long, default_value = "r")]
        rights: String,
        /// SexOS PKU hardware isolation domain (0 = any)
        #[arg(long, default_value_t = 0)]
        pku: u32,
        /// Unix epoch expiration timestamp (0 = session-scoped)
        #[arg(long, default_value_t = 0)]
        expires: u64,
        /// Data directory containing node_ed25519.key (generates ephemeral key if absent)
        #[arg(long, default_value = ".lugosi")]
        data_dir: PathBuf,
    },
}

fn parse_rights(spec: &str) -> Result<Rights, String> {
    let mut rights = Rights::NONE;
    for ch in spec.chars() {
        match ch.to_ascii_lowercase() {
            'r' => rights = rights.union(Rights::READ),
            'w' => rights = rights.union(Rights::WRITE),
            's' => rights = rights.union(Rights::STREAM),
            'e' => rights = rights.union(Rights::EXEC),
            'd' => rights = rights.union(Rights::DELEGATE),
            other => return Err(format!("unknown right flag '{other}' (expected r/w/s/e/d)")),
        }
    }
    Ok(rights)
}

fn parse_peer_endpoint(spec: &str) -> Result<PeerEndpoint, String> {
    let (addr_str, key_str) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid peer '{spec}' (expected <addr>=<pubkey_hex>)"))?;
    let addr: SocketAddr = addr_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid peer address '{addr_str}': {e}"))?;
    let pubkey = parse_pubkey_hex(key_str.trim())
        .map_err(|e| format!("invalid peer pubkey '{key_str}': {e}"))?;
    Ok(PeerEndpoint::new(addr, pubkey))
}

fn parse_get_peer(spec: &str) -> Result<(SocketAddr, [u8; 32]), String> {
    let (addr_str, key_str) = if let Some(pair) = spec.split_once('=') {
        pair
    } else {
        spec.rsplit_once(':')
            .ok_or_else(|| format!("invalid peer '{spec}' (expected <addr>:<pubkey_hex>)"))?
    };
    let addr: SocketAddr = addr_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid peer address '{addr_str}': {e}"))?;
    let pubkey = parse_pubkey_hex(key_str.trim())
        .map_err(|e| format!("invalid peer pubkey '{key_str}': {e}"))?;
    Ok((addr, pubkey))
}

fn wire_err(e: sxp_wire::WireError) -> String {
    format!("wire error: {e:?}")
}

fn maybe_decompress_frame(frame: Vec<u8>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if frame.len() >= FRAME_HEADER_LEN && (frame[5] & flags::COMPRESSED) != 0 {
        let mut out = vec![0u8; MAX_DECOMP_BUF];
        let n = sxp_wire::decompress_frame_payload(&frame, &mut out).map_err(wire_err)?;
        out.truncate(n);
        Ok(out)
    } else {
        Ok(frame)
    }
}

async fn send_frame_decompressed(
    client: &SxpUdpClient,
    req: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let resp = client.send_frame(req).await?;
    maybe_decompress_frame(resp)
}

fn build_walk_read_clunk_frame(
    seq: u64,
    path: &str,
    offset: u32,
    max_len: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut req_buf = vec![0u8; 256 + path.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(wire_err)?;

    let mut walk_buf = vec![0u8; 4 + path.len()];
    let walk_len = WalkReq { new_fid: 1, path }
        .encode(&mut walk_buf)
        .map_err(wire_err)?;

    let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
    ReadReq { offset, max_len }
        .encode(&mut read_buf)
        .map_err(wire_err)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(wire_err)?
        .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
        .map_err(wire_err)?
        .push_op(Opcode::Clunk, 1, Status::Ok, &[])
        .map_err(wire_err)?;
    let req_len = w.finish().map_err(wire_err)?;
    req_buf.truncate(req_len);
    Ok(req_buf)
}

fn parse_walk_read_clunk_response(
    path: &str,
    resp_bytes: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let view = FrameView::parse_and_validate(resp_bytes).map_err(wire_err)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err("incomplete compound response".into());
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(format!("walk '{path}' failed: {walk_status:?}").into());
    }
    let read_status = Status::from_u16(ops[1].header.status);
    if read_status != Status::Ok {
        return Err(format!("read '{path}' failed: {read_status:?}").into());
    }
    Ok(ops[1].body.to_vec())
}

async fn walk_read_clunk_range(
    client: &SxpUdpClient,
    seq: u64,
    path: &str,
    offset: u32,
    max_len: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let req_frame = build_walk_read_clunk_frame(seq, path, offset, max_len)?;
    let resp_bytes = send_frame_decompressed(client, &req_frame).await?;
    parse_walk_read_clunk_response(path, &resp_bytes)
}

async fn walk_read_clunk_range_onion(
    hops: &[OnionHop],
    seq: u64,
    path: &str,
    offset: u32,
    max_len: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let req_frame = build_walk_read_clunk_frame(seq, path, offset, max_len)?;
    let raw_resp = send_via_onion(hops, &req_frame).await?;
    let resp_bytes = maybe_decompress_frame(raw_resp)?;
    parse_walk_read_clunk_response(path, &resp_bytes)
}

async fn walk_read_clunk(
    client: &SxpUdpClient,
    seq: u64,
    path: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    walk_read_clunk_range(client, seq, path, 0, 65536).await
}

fn format_node_mode(mode: u16) -> String {
    let mut out = String::new();
    if mode & node_mode::READABLE != 0 {
        out.push('r');
    }
    if mode & node_mode::WRITABLE != 0 {
        out.push('w');
    }
    if mode & node_mode::STREAMABLE != 0 {
        out.push('s');
    }
    if mode & node_mode::IMMUTABLE != 0 {
        out.push('i');
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

async fn walk_stat_clunk(
    client: &SxpUdpClient,
    seq: u64,
    path: &str,
) -> Result<NodeStat, Box<dyn std::error::Error>> {
    let mut req_buf = vec![0u8; 256 + path.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(wire_err)?;

    let mut walk_buf = vec![0u8; 4 + path.len()];
    let walk_len = WalkReq { new_fid: 1, path }
        .encode(&mut walk_buf)
        .map_err(wire_err)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(wire_err)?
        .push_op(Opcode::Stat, 1, Status::Ok, &[])
        .map_err(wire_err)?
        .push_op(Opcode::Clunk, 1, Status::Ok, &[])
        .map_err(wire_err)?;
    let req_len = w.finish().map_err(wire_err)?;

    let resp_bytes = send_frame_decompressed(client, &req_buf[..req_len]).await?;
    let view = FrameView::parse_and_validate(&resp_bytes).map_err(wire_err)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err("incomplete compound stat response".into());
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(format!("walk '{path}' failed: {walk_status:?}").into());
    }
    let stat_status = Status::from_u16(ops[1].header.status);
    if stat_status != Status::Ok {
        return Err(format!("stat '{path}' failed: {stat_status:?}").into());
    }
    let stat = NodeStat::decode(ops[1].body).map_err(wire_err)?;
    Ok(stat)
}

async fn walk_stream_sub(
    client: &SxpUdpClient,
    seq: u64,
    fid: u32,
    path: &str,
    interval_ms: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut req_buf = vec![0u8; 256 + path.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(wire_err)?;

    let mut walk_buf = vec![0u8; 4 + path.len()];
    let walk_len = WalkReq { new_fid: fid, path }
        .encode(&mut walk_buf)
        .map_err(wire_err)?;

    let mut sub_buf = [0u8; StreamSubReq::ENCODED_LEN];
    StreamSubReq {
        interval_ms,
        flags: 0,
    }
    .encode(&mut sub_buf)
    .map_err(wire_err)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(wire_err)?
        .push_op(Opcode::StreamSub, fid, Status::Ok, &sub_buf)
        .map_err(wire_err)?;
    let req_len = w.finish().map_err(wire_err)?;

    let resp_bytes = send_frame_decompressed(client, &req_buf[..req_len]).await?;
    let view = FrameView::parse_and_validate(&resp_bytes).map_err(wire_err)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err("incomplete compound StreamSub response".into());
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(format!("walk '{path}' failed: {walk_status:?}").into());
    }
    let sub_status = Status::from_u16(ops[1].header.status);
    if sub_status != Status::Ok {
        return Err(format!("StreamSub '{path}' failed: {sub_status:?}").into());
    }
    Ok(())
}

async fn push_blob_chunked(
    client: &SxpUdpClient,
    data: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut seq = 1u64;
    push_blob_chunked_with_seq(client, &mut seq, data).await
}

async fn push_blob_chunked_with_seq(
    client: &SxpUdpClient,
    seq: &mut u64,
    data: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let digest = Blake3Hash::hash_bytes(data).0;

    if data.is_empty() {
        let req = HashPutReq {
            digest,
            chunk_index: 0,
            total_chunks: 0,
            data: &[],
        };
        let mut body = vec![0u8; req.encoded_len()];
        let body_len = req.encode(&mut body).map_err(wire_err)?;
        let mut req_buf = vec![0u8; 256 + body_len];
        let frame_seq = *seq;
        *seq += 1;
        let mut w = FrameWriter::new(&mut req_buf, 1, frame_seq, 0, 0).map_err(wire_err)?;
        w.push_op(Opcode::HashPut, 0, Status::Ok, &body[..body_len])
            .map_err(wire_err)?;
        let req_len = w.finish().map_err(wire_err)?;

        let resp_bytes = send_frame_decompressed(client, &req_buf[..req_len]).await?;
        let view = FrameView::parse_and_validate(&resp_bytes).map_err(wire_err)?;
        let op = view.ops().next().ok_or("empty HashPut response")?;
        let status = Status::from_u16(op.header.status);
        if status != Status::Ok {
            return Err(format!("HashPut empty blob failed: {status:?}").into());
        }
        let completed = op.body.first().copied().unwrap_or(0) == 1;
        if !completed {
            return Err("remote node did not confirm empty blob completion".into());
        }
        return Ok(format_hash_uri(&digest));
    }

    let total_chunks = data.len().div_ceil(CHUNK_SIZE) as u32;
    let mut completed = false;
    for (idx, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
        let req = HashPutReq {
            digest,
            chunk_index: idx as u32,
            total_chunks,
            data: chunk,
        };
        let mut body = vec![0u8; req.encoded_len()];
        let body_len = req.encode(&mut body).map_err(wire_err)?;
        let mut req_buf = vec![0u8; 256 + body_len];
        let frame_seq = *seq;
        *seq += 1;
        let mut w = FrameWriter::new(&mut req_buf, 1, frame_seq, 0, 0).map_err(wire_err)?;
        w.push_op(Opcode::HashPut, 0, Status::Ok, &body[..body_len])
            .map_err(wire_err)?;
        let req_len = w.finish().map_err(wire_err)?;

        let resp_bytes = send_frame_decompressed(client, &req_buf[..req_len]).await?;
        let view = FrameView::parse_and_validate(&resp_bytes).map_err(wire_err)?;
        let op = view.ops().next().ok_or("empty HashPut response")?;
        let status = Status::from_u16(op.header.status);
        if status != Status::Ok {
            return Err(format!("HashPut chunk {idx}/{total_chunks} failed: {status:?}").into());
        }
        completed = op.body.first().copied().unwrap_or(0) == 1;
    }

    if !completed {
        return Err("remote node did not confirm blob completion after final chunk".into());
    }

    Ok(format_hash_uri(&digest))
}

const SYNC_MAX_FILES: usize = 2_000;
const SYNC_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncManifestEntry {
    rel_path: String,
    size: u64,
    blake3_hex: String,
}

fn collect_sync_files(root: &Path) -> Result<Vec<(String, PathBuf)>, Box<dyn std::error::Error>> {
    if !root.is_dir() {
        return Err(format!("sync path '{}' is not a directory", root.display()).into());
    }
    let mut files = Vec::new();
    walk_sync_dir(root, root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn walk_sync_dir(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if SYNC_SKIP_DIRS.contains(&s) {
                    continue;
                }
            }
            walk_sync_dir(root, &path, out)?;
        } else if ft.is_file() {
            if out.len() >= SYNC_MAX_FILES {
                return Err(format!(
                    "directory '{}' exceeds maximum sync limit of {SYNC_MAX_FILES} files",
                    root.display()
                )
                .into());
            }
            let rel = path.strip_prefix(root)?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

fn format_sync_manifest(entries: &[SyncManifestEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut out = String::new();
    for entry in sorted {
        out.push_str(&format!(
            "{}\t{}\t{}\n",
            entry.rel_path, entry.size, entry.blake3_hex
        ));
    }
    out
}

async fn run_sync(
    dir: PathBuf,
    addr: String,
    pubkey_hex: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let files = collect_sync_files(&dir)?;
    let socket_addr: SocketAddr = addr.parse()?;
    let pubkey = parse_pubkey_hex(&pubkey_hex)?;
    let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
    let mut seq = 1u64;

    let mut entries = Vec::with_capacity(files.len());
    let mut total_bytes: u64 = 0;

    for (rel_path, full_path) in files {
        let data = fs::read(&full_path)?;
        let size = data.len() as u64;
        let uri = push_blob_chunked_with_seq(&client, &mut seq, &data).await?;
        let blake3_hex = uri.strip_prefix("hash://blake3:").unwrap_or(&uri).to_string();
        println!("{rel_path} -> {uri}");
        total_bytes += size;
        entries.push(SyncManifestEntry {
            rel_path,
            size,
            blake3_hex,
        });
    }

    let manifest = format_sync_manifest(&entries);
    let manifest_uri = push_blob_chunked_with_seq(&client, &mut seq, manifest.as_bytes()).await?;
    println!(
        "manifest: {manifest_uri} ({} files, {total_bytes} bytes)",
        entries.len()
    );
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_or_ephemeral_signing_key(data_dir: &PathBuf) -> SigningKey {
    let key_path = data_dir.join("node_ed25519.key");
    if let Ok(bytes) = fs::read(&key_path) {
        if bytes.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bytes);
            return SigningKey::from_bytes(&seed);
        }
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn part_path_for(out_path: &Path) -> PathBuf {
    let mut os = out_path.as_os_str().to_os_string();
    os.push(".sxp.part");
    PathBuf::from(os)
}

/// Load already-downloaded 64 KiB chunks from `<out>.sxp.part` (or `<out>` if present).
///
/// If the file on disk already matches the target BLAKE3 `digest`, all chunks (including
/// any final sub-64 KiB chunk) are returned so `fetch_blob_resumable` succeeds with zero
/// network requests. Otherwise, only complete 64 KiB chunks are returned so a truncated
/// trailing chunk never corrupts reassembly.
fn load_existing_chunks(out_path: &Path, digest: &[u8; 32]) -> Vec<(u32, Vec<u8>)> {
    let part_path = part_path_for(out_path);
    let source = if part_path.exists() {
        part_path
    } else if out_path.exists() {
        out_path.to_path_buf()
    } else {
        return Vec::new();
    };

    let Ok(bytes) = fs::read(&source) else {
        return Vec::new();
    };
    if bytes.is_empty() {
        return Vec::new();
    }

    let complete_match = verify_blob(digest, &bytes);
    bytes
        .chunks(CHUNK_SIZE)
        .enumerate()
        .filter(|(_, chunk)| complete_match || chunk.len() == CHUNK_SIZE)
        .map(|(idx, chunk)| (idx as u32, chunk.to_vec()))
        .collect()
}

async fn walk_write_clunk(
    client: &SxpUdpClient,
    seq: u64,
    path: &str,
    data: &[u8],
) -> Result<u32, Box<dyn std::error::Error>> {
    let mut req_buf = vec![0u8; 256 + path.len() + data.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(wire_err)?;

    let mut walk_buf = vec![0u8; 4 + path.len()];
    let walk_len = WalkReq { new_fid: 1, path }
        .encode(&mut walk_buf)
        .map_err(wire_err)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(wire_err)?
        .push_op(Opcode::Write, 1, Status::Ok, data)
        .map_err(wire_err)?
        .push_op(Opcode::Clunk, 1, Status::Ok, &[])
        .map_err(wire_err)?;
    let req_len = w.finish().map_err(wire_err)?;

    let resp_bytes = send_frame_decompressed(client, &req_buf[..req_len]).await?;
    let view = FrameView::parse_and_validate(&resp_bytes).map_err(wire_err)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err("incomplete compound write response".into());
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(format!("walk '{path}' failed: {walk_status:?}").into());
    }
    let write_status = Status::from_u16(ops[1].header.status);
    if write_status != Status::Ok {
        return Err(format!("write '{path}' failed: {write_status:?}").into());
    }
    if ops[1].body.len() == 4 {
        Ok(u32::from_le_bytes([
            ops[1].body[0],
            ops[1].body[1],
            ops[1].body[2],
            ops[1].body[3],
        ]))
    } else {
        Ok(data.len() as u32)
    }
}

fn resolve_shell_path(cwd: &str, arg: &str) -> String {
    let trimmed = arg.trim();
    let combined = if trimmed.is_empty() {
        cwd.to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else if cwd == "/" || cwd.is_empty() {
        format!("/{trimmed}")
    } else {
        format!("{}/{trimmed}", cwd.trim_end_matches('/'))
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            part => stack.push(part),
        }
    }

    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct RttStats {
    min_us: f64,
    p50_us: f64,
    avg_us: f64,
    p99_us: f64,
    max_us: f64,
}

fn compute_rtt_stats(samples_us: &[f64]) -> Option<RttStats> {
    if samples_us.is_empty() {
        return None;
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let sum: f64 = sorted.iter().sum();
    let p50_idx = (n - 1) / 2;
    let p99_idx = (((n as f64) * 0.99).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    Some(RttStats {
        min_us: sorted[0],
        p50_us: sorted[p50_idx],
        avg_us: sum / (n as f64),
        p99_us: sorted[p99_idx],
        max_us: sorted[n - 1],
    })
}

fn print_stat(path: &str, stat: &NodeStat) {
    let mime = MimeType::from_u16(stat.mime).as_str();
    let mode_str = format_node_mode(stat.mode);
    let etag_hex = encode_hex(&stat.etag);
    println!("path:  {path}");
    println!("size:  {}", stat.size);
    println!("mime:  {mime}");
    println!("mode:  {mode_str} (0x{:04x})", stat.mode);
    println!("mtime: {}", stat.mtime);
    println!("etag:  blake3:{etag_hex}");
}

fn print_gossip(bytes: &[u8]) {
    let entries = decode_and_verify_peer_table(bytes, now_unix_secs(), DEFAULT_MAX_SKEW_SECS);
    if entries.is_empty() {
        println!("(no verified gossip peers)");
    } else {
        println!(
            "{:<20} {:<24} {:<64} {}",
            "NAME", "ADDR", "NODE_ID", "NOISE_PUBKEY"
        );
        for entry in entries {
            println!(
                "{:<20} {:<24} {:<64} {}",
                entry.beacon.name,
                entry.addr,
                encode_hex(&entry.beacon.node_id),
                encode_hex(&entry.beacon.noise_pubkey),
            );
        }
    }
}

async fn run_ping(
    client: &SxpUdpClient,
    seq: &mut u64,
    count: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let total = count.max(1);
    let mut samples_us = Vec::with_capacity(total as usize);

    for i in 1..=total {
        let cur_seq = *seq;
        *seq += 1;
        let t0 = Instant::now();
        let stat = walk_stat_clunk(client, cur_seq, "/telemetry/uptime").await?;
        let rtt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        samples_us.push(rtt_us);
        println!(
            "probe {i}/{total}: /telemetry/uptime size={}B rtt={rtt_us:.1} µs",
            stat.size
        );
    }

    if let Some(stats) = compute_rtt_stats(&samples_us) {
        println!(
            "--- x9 ping summary ({total} probes) ---\n\
             rtt min/p50/avg/p99/max = {:.1} / {:.1} / {:.1} / {:.1} / {:.1} µs | SRTT = {:.3} ms",
            stats.min_us,
            stats.p50_us,
            stats.avg_us,
            stats.p99_us,
            stats.max_us,
            client.srtt_ms()
        );
    }

    Ok(())
}

fn print_shell_help() {
    println!("X9 Interactive Shell Commands:");
    println!("  ls [path]             List namespace entries (filtered by path/cwd)");
    println!("  cd <path>             Change working namespace directory");
    println!("  pwd                   Print current namespace directory");
    println!("  cat <path>            Read a synthetic file");
    println!("  stat <path>           Inspect synthetic node metadata");
    println!("  write <path> <text>   Write text to a writable synthetic file");
    println!("  peers                 List mounted remote peers (/net/peers)");
    println!("  gossip                Verify and display signed peer gossip table (/net/gossip)");
    println!("  ping [count]          Send pipelined Noise_IK RTT probes (default: 10)");
    println!("  help                  Show this help");
    println!("  exit | quit           Close the session");
}

async fn run_shell(
    client: &SxpUdpClient,
    addr: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Connected to {addr} via encrypted UDP+Noise_IK. Type 'help' for commands, 'exit' to quit.");
    let mut cwd = "/".to_string();
    let mut seq: u64 = 1;

    let stdin = io::stdin();
    let mut line = String::new();

    loop {
        print!("x9:{cwd} > ");
        io::stdout().flush()?;

        line.clear();
        let n = stdin.lock().read_line(&mut line)?;
        if n == 0 {
            println!();
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (cmd, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((c, r)) => (c, r.trim_start()),
            None => (trimmed, ""),
        };

        match cmd {
            "exit" | "quit" => break,
            "help" | "?" => print_shell_help(),
            "pwd" => println!("{cwd}"),
            "cd" => {
                if rest.is_empty() {
                    cwd = "/".to_string();
                } else {
                    let arg = rest.split_whitespace().next().unwrap_or("/");
                    cwd = resolve_shell_path(&cwd, arg);
                }
            }
            "ls" => {
                let target = if rest.is_empty() {
                    cwd.clone()
                } else {
                    let arg = rest.split_whitespace().next().unwrap_or("");
                    resolve_shell_path(&cwd, arg)
                };
                let cur_seq = seq;
                seq += 1;
                match walk_read_clunk(client, cur_seq, "/_ls").await {
                    Ok(bytes) => {
                        let listing = String::from_utf8_lossy(&bytes);
                        let prefix = if target == "/" {
                            String::new()
                        } else {
                            format!("{target}/")
                        };
                        let mut matched = 0usize;
                        for entry in listing.lines() {
                            let e = entry.trim();
                            if e.is_empty() {
                                continue;
                            }
                            if target == "/" || e == target || e.starts_with(&prefix) {
                                println!("{e}");
                                matched += 1;
                            }
                        }
                        if matched == 0 {
                            println!("(no entries matching {target})");
                        }
                    }
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "cat" => {
                if rest.is_empty() {
                    eprintln!("usage: cat <path>");
                    continue;
                }
                let arg = rest.split_whitespace().next().unwrap_or("");
                let target = resolve_shell_path(&cwd, arg);
                let cur_seq = seq;
                seq += 1;
                match walk_read_clunk(client, cur_seq, &target).await {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        if text.ends_with('\n') {
                            print!("{text}");
                        } else {
                            println!("{text}");
                        }
                    }
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "stat" => {
                let arg = rest.split_whitespace().next().unwrap_or("");
                if arg.is_empty() {
                    eprintln!("usage: stat <path>");
                    continue;
                }
                let target = resolve_shell_path(&cwd, arg);
                let cur_seq = seq;
                seq += 1;
                match walk_stat_clunk(client, cur_seq, &target).await {
                    Ok(stat) => print_stat(&target, &stat),
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "write" => {
                let Some((path_arg, text)) = rest.split_once(char::is_whitespace) else {
                    eprintln!("usage: write <path> <text>");
                    continue;
                };
                let target = resolve_shell_path(&cwd, path_arg);
                let payload = text.trim_start();
                let cur_seq = seq;
                seq += 1;
                match walk_write_clunk(client, cur_seq, &target, payload.as_bytes()).await {
                    Ok(written) => println!("wrote {written} bytes to {target}"),
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "peers" => {
                let cur_seq = seq;
                seq += 1;
                match walk_read_clunk(client, cur_seq, "/net/peers").await {
                    Ok(bytes) => {
                        let listing = String::from_utf8_lossy(&bytes);
                        let trimmed_peers = listing.trim();
                        if trimmed_peers.is_empty() {
                            println!("(no peers mounted)");
                        } else {
                            println!("{trimmed_peers}");
                        }
                    }
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "gossip" => {
                let cur_seq = seq;
                seq += 1;
                match walk_read_clunk(client, cur_seq, "/net/gossip").await {
                    Ok(bytes) => print_gossip(&bytes),
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            "ping" => {
                let count = if rest.is_empty() {
                    10
                } else {
                    match rest.split_whitespace().next().unwrap_or("10").parse::<u32>() {
                        Ok(c) => c,
                        Err(_) => {
                            eprintln!("usage: ping [count]");
                            continue;
                        }
                    }
                };
                if let Err(e) = run_ping(client, &mut seq, count).await {
                    eprintln!("error: {e}");
                }
            }
            other => {
                eprintln!("unknown command '{other}' (type 'help' for available commands)");
            }
        }
    }

    Ok(())
}

async fn run_demo() -> Result<(), Box<dyn std::error::Error>> {
    use x9_sdk::{style, UiKind, X9App, NO_NODE};

    let demo_start = Instant::now();
    let blob_payload: &[u8] =
        b"X9 Protocol: zero-copy Noise_IK + BLAKE3 content-addressed mesh payload (0 HTML, 0 JS).";

    // 1. Spin up an in-process 2-node encrypted mesh on 127.0.0.1:0
    let relay_handle = X9App::new("x9-demo-relay")
        .route_read("/api/role", || b"entry-relay".to_vec())
        .build_server();
    let relay_pubkey = relay_handle.noise_pubkey();
    let relay_node_id = relay_handle.node_id();
    let (relay_addr, relay_task) = relay_handle.spawn_udp("127.0.0.1:0").await?;

    let (exit_app, blob_uri) = X9App::new("x9-demo-exit").blob(blob_payload);
    let exit_handle = exit_app
        .ui("/ui/index", |ui| {
            let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "X9 Live Mesh Demo", "", 0);
            ui.add(root, UiKind::Metric, style::MONO, "Status", "/api/status", 0);
            ui.add(root, UiKind::Text, style::BORDER, "Asset", &blob_uri, 0);
            ui.add(
                root,
                UiKind::Button,
                style::ACCENT,
                "Greet",
                "/actions/greet",
                1,
            );
        })
        .route_read("/api/status", || {
            b"online | Noise_IK + 64-bit ReplayWindow + BufferPool".to_vec()
        })
        .route_action("/actions/greet", |input| {
            let who = String::from_utf8_lossy(input);
            format!("Hello, {}!", who.trim()).into_bytes()
        })
        .build_server();
    let exit_pubkey = exit_handle.noise_pubkey();
    let exit_node_id = exit_handle.node_id();
    let (exit_addr, exit_task) = exit_handle.spawn_udp("127.0.0.1:0").await?;

    println!("========================================================================");
    println!("  X9 Protocol — Live 2-Node Encrypted Mesh Showcase (`x9 demo`)");
    println!("========================================================================");
    println!(
        "  Entry Relay : udp://{relay_addr}  (node={}..)",
        &encode_hex(&relay_node_id.0)[..16]
    );
    println!(
        "  Exit Node   : udp://{exit_addr}  (node={}..)",
        &encode_hex(&exit_node_id.0)[..16]
    );
    println!("------------------------------------------------------------------------");

    // Check 1: 0-Hop Encrypted Noise_IK Ping (+ SXUI & action verification)
    let client = Arc::new(SxpUdpClient::connect(exit_addr, exit_pubkey).await?);
    let t1 = Instant::now();
    let status_bytes = walk_read_clunk(&client, 1, "/api/status").await?;
    let ping_rtt_us = t1.elapsed().as_secs_f64() * 1_000_000.0;
    let ui_bytes = walk_read_clunk(&client, 2, "/ui/index").await?;
    let _ = walk_write_clunk(&client, 3, "/actions/greet", b"X9").await?;
    let greet_out = walk_read_clunk(&client, 4, "/actions/greet/out").await?;
    println!(
        "  [1/4] 0-Hop Encrypted Noise_IK Ping\n        \
         OK  rtt={ping_rtt_us:.1} µs  |  BufferPool + 64-bit ReplayWindow active\n        \
         /api/status -> \"{}\"\n        \
         /ui/index   -> {} B binary SXUI  |  /actions/greet -> \"{}\"",
        String::from_utf8_lossy(&status_bytes),
        ui_bytes.len(),
        String::from_utf8_lossy(&greet_out),
    );

    // Check 2: 2-Hop E2E Encrypted Onion Read (Client -> Relay -> Exit -> Relay -> Client)
    let hops = [
        OnionHop {
            addr: relay_addr,
            noise_pubkey: relay_pubkey,
        },
        OnionHop {
            addr: exit_addr,
            noise_pubkey: exit_pubkey,
        },
    ];
    let t2 = Instant::now();
    let onion_bytes = walk_read_clunk_range_onion(&hops, 1, "/api/status", 0, 4096).await?;
    let onion_rtt_us = t2.elapsed().as_secs_f64() * 1_000_000.0;
    if onion_bytes != status_bytes {
        relay_task.abort();
        exit_task.abort();
        return Err("2-hop onion response did not match direct /api/status payload".into());
    }
    println!(
        "  [2/4] 2-Hop E2E Encrypted Onion Read (Client -> Relay -> Exit -> Relay -> Client)\n        \
         OK  rtt={onion_rtt_us:.1} µs  |  Noise_N forward + Noise_NNpsk0 E2E return verified\n        \
         payload     -> {} B decrypted end-to-end (opaque to Entry Relay)",
        onion_bytes.len(),
    );

    // Check 3: Ed25519-Signed STUN Reflexive Discovery
    let t3 = Instant::now();
    let stun_resp = query_stun(relay_addr).await?;
    let stun_rtt_us = t3.elapsed().as_secs_f64() * 1_000_000.0;
    if stun_resp.responder_node_id != relay_node_id.0 {
        relay_task.abort();
        exit_task.abort();
        return Err("STUN responder_node_id did not match Entry Relay Ed25519 identity".into());
    }
    println!(
        "  [3/4] Ed25519-Signed STUN Reflexive Discovery\n        \
         OK  rtt={stun_rtt_us:.1} µs  |  VerifyingKey::verify_strict passed\n        \
         observed    -> {}  (signed by relay {}..)",
        stun_resp.observed_addr,
        &encode_hex(&stun_resp.responder_node_id)[..16],
    );

    // Check 4: BLAKE3 Content-Addressed HashFetch
    let digest = parse_hash_uri(&blob_uri)
        .ok_or_else(|| format!("invalid demo blob URI: {blob_uri}"))?;
    let t4 = Instant::now();
    let fetched = fetch_blob_parallel(&[Arc::clone(&client)], digest, 4).await?;
    let fetch_rtt_us = t4.elapsed().as_secs_f64() * 1_000_000.0;
    if !verify_blob(&digest, &fetched) || fetched != blob_payload {
        relay_task.abort();
        exit_task.abort();
        return Err("BLAKE3 HashFetch integrity verification failed".into());
    }
    println!(
        "  [4/4] BLAKE3 Content-Addressed HashFetch\n        \
         OK  rtt={fetch_rtt_us:.1} µs  |  {} B fetched & BLAKE3 digest verified\n        \
         uri         -> hash://blake3:{}..",
        fetched.len(),
        &encode_hex(&digest)[..32],
    );

    relay_task.abort();
    exit_task.abort();

    let total_ms = demo_start.elapsed().as_secs_f64() * 1_000.0;
    println!("------------------------------------------------------------------------");
    println!("  All 4 live encrypted mesh checks passed in {total_ms:.2} ms.");
    println!("========================================================================");

    Ok(())
}

const MAX_SERVE_LIST_ENTRIES: usize = 2_000;
const MAX_SERVE_UI_ENTRIES: usize = 200;
const SERVE_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target"];

fn normalize_serve_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn serve_path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn format_serve_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn infer_serve_mime(path: &Path, header: &[u8]) -> MimeType {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "wasm" => return MimeType::Wasm,
            "png" => return MimeType::Png,
            "webp" => return MimeType::Webp,
            "mp4" | "m4v" | "mov" => return MimeType::Mp4,
            "wav" | "mp3" | "ogg" | "flac" | "m4a" | "aac" => return MimeType::Audio,
            "json" | "jsonl" => return MimeType::Json,
            "md" | "markdown" => return MimeType::Markdown,
            "sxui" => return MimeType::Sxui,
            "txt" | "rs" | "ts" | "tsx" | "js" | "jsx" | "html" | "htm" | "css" | "toml"
            | "yaml" | "yml" | "xml" | "svg" | "csv" | "sh" | "py" | "c" | "h" | "cpp"
            | "go" | "log" => return MimeType::Utf8,
            _ => {}
        }
    }

    if header.starts_with(b"SXUI") {
        MimeType::Sxui
    } else if header.starts_with(b"\0asm") {
        MimeType::Wasm
    } else if header.starts_with(b"\x89PNG") {
        MimeType::Png
    } else if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        MimeType::Webp
    } else if header.len() >= 8 && &header[4..8] == b"ftyp" {
        MimeType::Mp4
    } else if header.starts_with(b"ID3")
        || (header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WAVE")
    {
        MimeType::Audio
    } else {
        MimeType::OctetStream
    }
}

/// Read-only filesystem namespace mounted at `/` for `x9 serve <dir>`.
#[derive(Clone)]
struct ServeDirNamespace {
    root: PathBuf,
}

impl ServeDirNamespace {
    fn new(root_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(root_dir).map_err(|e| {
            format!(
                "failed to canonicalize directory '{}': {e}",
                root_dir.display()
            )
        })?;
        if !root.is_dir() {
            return Err(format!("'{}' is not a directory", root.display()));
        }
        Ok(Self { root })
    }

    fn has_traversal(path: &str) -> bool {
        path.contains('\0')
            || path.contains('\\')
            || path.split('/').any(|seg| seg == "..")
    }

    fn resolve_file(&self, raw_path: &str) -> Result<PathBuf, NsError> {
        if Self::has_traversal(raw_path) {
            return Err(NsError::PermissionDenied);
        }
        let norm = normalize_serve_path(raw_path);
        let rel = norm.trim_start_matches('/');
        if rel.is_empty() {
            return Err(NsError::NotFound);
        }
        for comp in Path::new(rel).components() {
            match comp {
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return Err(NsError::PermissionDenied),
                std::path::Component::CurDir | std::path::Component::Normal(_) => {}
            }
        }
        let candidate = self.root.join(rel);
        let canon = match fs::canonicalize(&candidate) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(NsError::NotFound),
            Err(_) => return Err(NsError::PermissionDenied),
        };
        if !canon.starts_with(&self.root) {
            return Err(NsError::PermissionDenied);
        }
        if !canon.is_file() {
            return Err(NsError::NotFound);
        }
        Ok(canon)
    }

    fn walk_files_with_sizes(&self) -> Vec<(String, u64)> {
        let mut results = Vec::new();
        let mut stack = vec![self.root.clone()];

        while let Some(dir) = stack.pop() {
            if results.len() >= MAX_SERVE_LIST_ENTRIES {
                break;
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<_> = read_dir.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());

            for entry in entries {
                if results.len() >= MAX_SERVE_LIST_ENTRIES {
                    break;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let path = entry.path();
                let Ok(canon) = fs::canonicalize(&path) else {
                    continue;
                };
                if !canon.starts_with(&self.root) {
                    continue;
                }
                if canon.is_dir() {
                    if SERVE_SKIP_DIRS.contains(&name_str.as_ref()) {
                        continue;
                    }
                    stack.push(canon);
                } else if canon.is_file() {
                    let Ok(rel) = canon.strip_prefix(&self.root) else {
                        continue;
                    };
                    let rel_unix: String = rel
                        .components()
                        .filter_map(|c| match c {
                            std::path::Component::Normal(s) => {
                                Some(s.to_string_lossy().into_owned())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    if rel_unix.is_empty() {
                        continue;
                    }
                    let size = fs::metadata(&canon).map(|m| m.len()).unwrap_or(0);
                    results.push((rel_unix, size));
                }
            }
        }

        results.sort_by(|a, b| a.0.cmp(&b.0));
        results.dedup_by(|a, b| a.0 == b.0);
        results
    }

    fn build_ui_index(&self) -> Vec<u8> {
        let files = self.walk_files_with_sizes();
        let dir_label = self
            .root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("root");

        let mut ui = UiBuilder::new();
        let root = ui.add(
            NO_NODE,
            UiKind::StackV,
            style::FILL,
            &format!("X9 Serve :: {dir_label}"),
            "",
            0,
        );
        ui.add(
            root,
            UiKind::Text,
            style::MONO,
            &format!("{} file(s) • encrypted UDP+Noise_IK file server", files.len()),
            "",
            0,
        );

        let list = ui.add(
            root,
            UiKind::List,
            style::FILL | style::SCROLL,
            "Files",
            "",
            0,
        );
        for (rel, size) in files.iter().take(MAX_SERVE_UI_ENTRIES) {
            let label = format!("{rel}  ({})", format_serve_human_size(*size));
            let binding = format!("xp://local/{rel}");
            ui.add(
                list,
                UiKind::Link,
                style::BORDER | style::MONO,
                &label,
                &binding,
                0,
            );
        }
        if files.len() > MAX_SERVE_UI_ENTRIES {
            ui.add(
                root,
                UiKind::Text,
                style::MONO,
                &format!(
                    "... and {} more file(s) (see /_ls for complete index)",
                    files.len() - MAX_SERVE_UI_ENTRIES
                ),
                "",
                0,
            );
        }

        ui.encode()
    }

    fn root_mtime(&self) -> u64 {
        fs::metadata(&self.root)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn slice_bytes(bytes: &[u8], offset: usize, max_len: usize) -> Vec<u8> {
        if offset >= bytes.len() {
            return Vec::new();
        }
        let end = offset.saturating_add(max_len).min(bytes.len());
        bytes[offset..end].to_vec()
    }
}

impl Namespace for ServeDirNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        if Self::has_traversal(path) {
            return Err(NsError::PermissionDenied);
        }
        let norm = normalize_serve_path(path);
        if norm == "/ui/index" {
            let ui_bytes = self.build_ui_index();
            return Ok(Self::slice_bytes(&ui_bytes, offset, max_len));
        }
        if norm == "/" || norm == "/_ls" {
            let listing = self.list("/").join("\n");
            return Ok(Self::slice_bytes(listing.as_bytes(), offset, max_len));
        }

        let canon = self.resolve_file(path)?;
        let meta = fs::metadata(&canon).map_err(|_| NsError::NotFound)?;
        let file_len = meta.len();
        if (offset as u64) >= file_len || max_len == 0 {
            return Ok(Vec::new());
        }

        let mut file = fs::File::open(&canon).map_err(|_| NsError::NotFound)?;
        file.seek(SeekFrom::Start(offset as u64))
            .map_err(|_| NsError::NotFound)?;
        let to_read = (max_len as u64).min(file_len - offset as u64);
        let mut buf = Vec::with_capacity((to_read as usize).min(65536));
        file.take(to_read)
            .read_to_end(&mut buf)
            .map_err(|_| NsError::NotFound)?;
        Ok(buf)
    }

    fn write(&mut self, _path: &str, _data: &[u8]) -> Result<usize, NsError> {
        Err(NsError::ReadOnly)
    }

    fn exists(&self, path: &str) -> bool {
        if Self::has_traversal(path) {
            return false;
        }
        let norm = normalize_serve_path(path);
        if norm == "/" || norm == "/ui/index" || norm == "/_ls" {
            return true;
        }
        self.resolve_file(path).is_ok()
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        if Self::has_traversal(prefix) {
            return Vec::new();
        }
        let norm_prefix = normalize_serve_path(prefix);
        let mut paths = Vec::new();
        if serve_path_matches_prefix("/ui/index", &norm_prefix) {
            paths.push("/ui/index".to_string());
        }
        for (rel, _) in self.walk_files_with_sizes() {
            let full = format!("/{rel}");
            if serve_path_matches_prefix(&full, &norm_prefix) {
                paths.push(full);
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    fn stat(&self, path: &str) -> Result<NodeStat, NsError> {
        if Self::has_traversal(path) {
            return Err(NsError::PermissionDenied);
        }
        let norm = normalize_serve_path(path);
        if norm == "/ui/index" {
            let bytes = self.build_ui_index();
            let etag = *blake3::hash(&bytes).as_bytes();
            return Ok(NodeStat {
                size: bytes.len() as u64,
                mtime: self.root_mtime(),
                etag,
                mime: MimeType::Sxui as u16,
                mode: node_mode::READABLE,
                reserved: [0u8; 12],
            });
        }
        if norm == "/" || norm == "/_ls" {
            let bytes = self.list("/").join("\n").into_bytes();
            let etag = *blake3::hash(&bytes).as_bytes();
            return Ok(NodeStat {
                size: bytes.len() as u64,
                mtime: self.root_mtime(),
                etag,
                mime: MimeType::Utf8 as u16,
                mode: node_mode::READABLE,
                reserved: [0u8; 12],
            });
        }

        let canon = self.resolve_file(path)?;
        let meta = fs::metadata(&canon).map_err(|_| NsError::NotFound)?;
        let size = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut file = fs::File::open(&canon).map_err(|_| NsError::NotFound)?;
        let mut hasher = blake3::Hasher::new();
        let mut header = [0u8; 64];
        let mut header_len = 0usize;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|_| NsError::NotFound)?;
            if n == 0 {
                break;
            }
            if header_len < header.len() {
                let take = (header.len() - header_len).min(n);
                header[header_len..header_len + take].copy_from_slice(&buf[..take]);
                header_len += take;
            }
            hasher.update(&buf[..n]);
        }
        let etag = *hasher.finalize().as_bytes();
        let mime = infer_serve_mime(&canon, &header[..header_len]);

        Ok(NodeStat {
            size,
            mtime,
            etag,
            mime: mime as u16,
            mode: node_mode::READABLE,
            reserved: [0u8; 12],
        })
    }
}

fn dispatch_serve_with_compression(
    session: &mut Session<ServeDirNamespace>,
    req: &[u8],
    resp: &mut [u8],
    now_secs: u64,
) -> Result<usize, WireError> {
    let mut decomp_req;
    let effective_req = if req.len() >= FRAME_HEADER_LEN && (req[5] & flags::COMPRESSED) != 0 {
        decomp_req = vec![0u8; MAX_DECOMP_BUF];
        let n = sxp_wire::decompress_frame_payload(req, &mut decomp_req)?;
        &decomp_req[..n]
    } else {
        req
    };

    let mut raw_resp = vec![0u8; resp.len().max(128 * 1024)];
    let raw_len = session.dispatch(effective_req, &mut raw_resp, now_secs)?;
    sxp_wire::compress_frame_payload(&raw_resp[..raw_len], resp)
}

async fn write_serve_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         {extra_headers}\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

async fn handle_serve_http_conn(mut stream: tokio::net::TcpStream, ns: ServeDirNamespace) {
    let mut req_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return,
        };
        req_buf.extend_from_slice(&chunk[..n]);
        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() >= 8192 {
            break;
        }
    }

    let Ok(req_text) = std::str::from_utf8(&req_buf) else {
        write_serve_http_response(&mut stream, "400 Bad Request", "", b"Bad Request").await;
        return;
    };
    let mut lines = req_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return;
    };
    let Some(raw_target) = parts.next() else {
        return;
    };

    if method != "GET" {
        write_serve_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "Allow: GET\r\nContent-Type: text/plain; charset=utf-8\r\n",
            b"Method Not Allowed",
        )
        .await;
        return;
    }

    let mut if_none_match: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("if-none-match") {
                if_none_match = Some(val.trim().to_string());
            }
        }
    }

    let path_only = raw_target.split('?').next().unwrap_or(raw_target);
    let target_path = if path_only == "/" || path_only.is_empty() {
        "/_ls"
    } else {
        path_only
    };

    let stat = match ns.stat(target_path) {
        Ok(s) => s,
        Err(NsError::PermissionDenied) => {
            write_serve_http_response(
                &mut stream,
                "403 Forbidden",
                "Content-Type: text/plain; charset=utf-8\r\n",
                b"Forbidden",
            )
            .await;
            return;
        }
        Err(_) => {
            write_serve_http_response(
                &mut stream,
                "404 Not Found",
                "Content-Type: text/plain; charset=utf-8\r\n",
                b"Not Found",
            )
            .await;
            return;
        }
    };

    let etag_hex = encode_hex(&stat.etag);
    if let Some(inm) = if_none_match.as_deref() {
        let matched = inm.split(',').any(|part| {
            let clean = part.trim().trim_start_matches("W/").trim_matches('"');
            clean.eq_ignore_ascii_case(&etag_hex)
                || clean
                    .strip_prefix("blake3:")
                    .is_some_and(|hex| hex.eq_ignore_ascii_case(&etag_hex))
        });
        if matched {
            let headers = format!("ETag: \"blake3:{etag_hex}\"\r\n");
            write_serve_http_response(&mut stream, "304 Not Modified", &headers, &[]).await;
            return;
        }
    }

    let read_len = (stat.size as usize).clamp(1, 4 * 1024 * 1024);
    let Ok(body) = ns.read(target_path, 0, read_len) else {
        write_serve_http_response(
            &mut stream,
            "404 Not Found",
            "Content-Type: text/plain; charset=utf-8\r\n",
            b"Not Found",
        )
        .await;
        return;
    };

    let content_type = MimeType::from_u16(stat.mime).as_str();
    let headers = format!(
        "Content-Type: {content_type}\r\n\
         ETag: \"blake3:{etag_hex}\"\r\n"
    );
    write_serve_http_response(&mut stream, "200 OK", &headers, &body).await;
}

async fn run_serve(
    dir: PathBuf,
    udp_bind: String,
    http_bridge: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir_ns = ServeDirNamespace::new(&dir)?;
    let files = dir_ns.walk_files_with_sizes();

    let mut sk_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut sk_bytes);
    let signing_key = SigningKey::from_bytes(&sk_bytes);
    let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
    let noise_kp = Keypair::generate()?;
    let pubkey_hex = noise_kp.public_hex();

    let udp_server = SxpUdpServer::bind(&udp_bind, noise_kp)
        .await?
        .with_signing_key(signing_key);
    let udp_addr = udp_server.local_addr()?;

    let http_addr = if let Some(bind_addr) = http_bridge.as_deref() {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let http_ns = dir_ns.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        tokio::spawn(handle_serve_http_conn(stream, http_ns.clone()));
                    }
                    Err(_) => continue,
                }
            }
        });
        Some(local_addr)
    } else {
        None
    };

    let example_addr = if udp_addr.ip().is_unspecified() {
        format!("127.0.0.1:{}", udp_addr.port())
    } else {
        udp_addr.to_string()
    };
    let example_path = files
        .first()
        .map(|(rel, _)| format!("/{rel}"))
        .unwrap_or_else(|| "/ui/index".to_string());

    println!("============================================================");
    println!("  x9 serve :: Encrypted Read-Only X9 File Server");
    println!("  Directory   : {}", dir_ns.root.display());
    println!("  Files       : {} file(s) (+ /ui/index, /_ls)", files.len());
    println!("  NodeId      : {}", encode_hex(&node_id.0));
    println!("  Noise PubKey: {pubkey_hex}");
    println!("  UDP+Noise_IK: {udp_addr} (FLAG_COMPRESSED + STUN + Onion Relay)");
    if let Some(addr) = http_addr {
        println!("  HTTP Bridge : http://{addr}");
    }
    println!("------------------------------------------------------------");
    println!("  Try:");
    println!("    x9 ls   {example_addr} {pubkey_hex}");
    println!("    x9 stat {example_addr} {pubkey_hex} {example_path}");
    println!("    x9 cat  {example_addr} {pubkey_hex} {example_path}");
    println!("============================================================");

    let cap = CapToken::mint(
        node_id,
        NodeId::ANY,
        Rights::READ.union(Rights::STREAM),
        0,
        0,
        "/",
    )
    .map_err(|e| format!("failed to mint read-only root cap: {e:?}"))?;
    let session = Arc::new(Mutex::new(Session::new(cap, dir_ns)));

    udp_server
        .serve(move |req, resp| {
            let mut s = session.lock().expect("serve session lock poisoned");
            dispatch_serve_with_compression(&mut s, req, resp, now_unix_secs())
        })
        .await?;

    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Demo => {
            run_demo().await?;
        }
        Commands::Serve {
            dir,
            udp_bind,
            http_bridge,
        } => {
            run_serve(dir, udp_bind, http_bridge).await?;
        }
        Commands::Ping {
            addr,
            pubkey_hex,
            count,
        } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let mut seq = 1u64;
            run_ping(&client, &mut seq, count).await?;
        }
        Commands::Shell { addr, pubkey_hex } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            run_shell(&client, &addr).await?;
        }
        Commands::Ls { addr, pubkey_hex } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let bytes = walk_read_clunk(&client, 1, "/_ls").await?;
            let listing = String::from_utf8_lossy(&bytes);
            println!("{listing}");
        }
        Commands::Stun { seed_addr } => {
            let addr: SocketAddr = seed_addr.parse()?;
            let resp = query_stun(addr).await?;
            println!("observed_addr:     {}", resp.observed_addr);
            println!("responder_node_id: {}", encode_hex(&resp.responder_node_id));
            println!("verified:          ed25519 OK");
        }
        Commands::Cat {
            addr,
            pubkey_hex,
            path,
            offset,
            len,
            hops,
        } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let mut circuit_hops = Vec::new();
            for spec in &hops {
                let trimmed = spec.trim();
                if !trimmed.is_empty() {
                    let (hop_addr, hop_pub) = parse_get_peer(trimmed)?;
                    circuit_hops.push(OnionHop {
                        addr: hop_addr,
                        noise_pubkey: hop_pub,
                    });
                }
            }
            let bytes = if circuit_hops.is_empty() {
                let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
                walk_read_clunk_range(&client, 1, &path, offset, len).await?
            } else {
                circuit_hops.push(OnionHop {
                    addr: socket_addr,
                    noise_pubkey: pubkey,
                });
                walk_read_clunk_range_onion(&circuit_hops, 1, &path, offset, len).await?
            };
            let mut stdout = io::stdout().lock();
            stdout.write_all(&bytes)?;
            stdout.flush()?;
        }
        Commands::Stat {
            addr,
            pubkey_hex,
            path,
        } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let stat = walk_stat_clunk(&client, 1, &path).await?;
            print_stat(&path, &stat);
        }
        Commands::Peers { addr, pubkey_hex } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let bytes = walk_read_clunk(&client, 1, "/net/peers").await?;
            let listing = String::from_utf8_lossy(&bytes);
            let trimmed = listing.trim();
            if trimmed.is_empty() {
                println!("(no peers mounted)");
            } else {
                println!("{trimmed}");
            }
        }
        Commands::Gossip { addr, pubkey_hex } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let bytes = walk_read_clunk(&client, 1, "/net/gossip").await?;
            print_gossip(&bytes);
        }
        Commands::Put { file, data_dir } => {
            let data = fs::read(&file)?;
            let mut store = DiskBlobStore::open(data_dir.join("blobs"))?;
            let meta = store.put(&data)?;
            println!("{}", format_hash_uri(&meta.root_hash));
        }
        Commands::Push {
            addr,
            pubkey_hex,
            file,
        } => {
            let data = fs::read(&file)?;
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let hash_uri = push_blob_chunked(&client, &data).await?;
            println!("{hash_uri}");
        }
        Commands::Sync {
            dir,
            addr,
            pubkey_hex,
        } => {
            run_sync(dir, addr, pubkey_hex).await?;
        }
        Commands::Watch {
            addr,
            pubkey_hex,
            path,
            interval_ms,
            count,
        } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let client = SxpUdpClient::connect(socket_addr, pubkey).await?;
            let mut push_rx = client.subscribe_pushes();
            let interval_u32 = interval_ms.clamp(1, u32::MAX as u64) as u32;
            walk_stream_sub(&client, 1, 1, &path, interval_u32).await?;

            let mut received: u64 = 0;
            loop {
                match push_rx.recv().await {
                    Ok(raw_frame) => {
                        let frame = match maybe_decompress_frame(raw_frame) {
                            Ok(f) => f,
                            Err(_) => continue,
                        };
                        let Ok(view) = FrameView::parse_and_validate(&frame) else {
                            continue;
                        };
                        for op in view.ops() {
                            if op.header.opcode_enum() == Ok(Opcode::StreamData)
                                && op.header.fid == 1
                                && Status::from_u16(op.header.status) == Status::Ok
                            {
                                let value = String::from_utf8_lossy(op.body);
                                println!("[{}] {}", now_unix_secs(), value.trim_end());
                                received += 1;
                                if count > 0 && received >= count {
                                    return Ok(());
                                }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
        Commands::Get {
            addr,
            pubkey_hex,
            hash_uri,
            out,
            resume,
            window,
            peers,
        } => {
            let socket_addr: SocketAddr = addr.parse()?;
            let pubkey = parse_pubkey_hex(&pubkey_hex)?;
            let digest = parse_hash_uri(&hash_uri)
                .ok_or_else(|| format!("invalid hash URI: {hash_uri}"))?;

            let mut clients = Vec::with_capacity(1 + peers.len());
            clients.push(Arc::new(SxpUdpClient::connect(socket_addr, pubkey).await?));
            for spec in &peers {
                let trimmed = spec.trim();
                if !trimmed.is_empty() {
                    let (peer_addr, peer_pubkey) = parse_get_peer(trimmed)?;
                    clients.push(Arc::new(
                        SxpUdpClient::connect(peer_addr, peer_pubkey).await?,
                    ));
                }
            }

            let existing_chunks = if resume {
                out.as_deref()
                    .map(|p| load_existing_chunks(p, &digest))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let reused_chunks = existing_chunks.len();

            let verified = if resume {
                fetch_blob_resumable(&clients, digest, window, existing_chunks).await?
            } else {
                fetch_blob_parallel(&clients, digest, window).await?
            };
            let total_chunks = if verified.is_empty() {
                0
            } else {
                verified.len().div_ceil(CHUNK_SIZE)
            };
            match out {
                Some(path) => {
                    fs::write(&path, &verified)?;
                    if resume {
                        let part = part_path_for(&path);
                        if part.exists() {
                            let _ = fs::remove_file(&part);
                        }
                    }
                    eprintln!(
                        "Verified {} ({} bytes, {} chunks, reused={}, {} peer(s), window={}) -> {}",
                        hash_uri,
                        verified.len(),
                        total_chunks,
                        reused_chunks,
                        clients.len(),
                        window.clamp(1, 32),
                        path.display()
                    );
                }
                None => {
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(&verified)?;
                    stdout.flush()?;
                }
            }
        }
        Commands::SwarmGet {
            hash_uri,
            peers,
            out,
            window,
        } => {
            let digest = parse_hash_uri(&hash_uri)
                .ok_or_else(|| format!("invalid hash URI: {hash_uri}"))?;
            let mut endpoints = Vec::with_capacity(peers.len());
            for spec in &peers {
                let trimmed = spec.trim();
                if !trimmed.is_empty() {
                    endpoints.push(parse_peer_endpoint(trimmed)?);
                }
            }
            if endpoints.is_empty() {
                return Err("swarm-get requires at least one --peers <addr=pubkey_hex> entry".into());
            }

            let fetcher = SwarmFetcher::new(endpoints, window);
            let (verified, stats) = fetcher.fetch_with_stats(digest).await?;
            match out {
                Some(path) => {
                    fs::write(&path, &verified)?;
                    eprintln!(
                        "Swarm-verified {} ({} bytes, {} chunks, per_peer={:?}, retries={}) -> {}",
                        hash_uri,
                        verified.len(),
                        stats.total_chunks,
                        stats.chunks_per_peer,
                        stats.retries,
                        path.display()
                    );
                }
                None => {
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(&verified)?;
                    stdout.flush()?;
                }
            }
        }
        Commands::Cap { action } => match action {
            CapAction::Mint {
                prefix,
                rights,
                pku,
                expires,
                data_dir,
            } => {
                let parsed_rights = parse_rights(&rights)?;
                let signing_key = load_or_ephemeral_signing_key(&data_dir);
                let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
                let mut token =
                    CapToken::mint(issuer, NodeId::ANY, parsed_rights, pku, expires, &prefix)
                        .map_err(|e| format!("failed to mint CapToken: {e:?}"))?;
                token.sign(&signing_key);
                token
                    .verify_signature()
                    .map_err(|e| format!("signature verification failed: {e:?}"))?;

                let issuer_hex = encode_hex(&issuer.0);
                let token_hex = encode_hex(&token.to_bytes());
                println!("cap://ed25519:{issuer_hex}/{token_hex}");
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rights_flags() {
        assert_eq!(
            parse_rights("rwse").unwrap(),
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::STREAM)
                .union(Rights::EXEC)
        );
        assert_eq!(parse_rights("r").unwrap(), Rights::READ);
        assert!(parse_rights("rz").is_err());
    }

    #[test]
    fn cli_parses_all_subcommands() {
        let _ = Cli::try_parse_from(["sxp", "ls", "127.0.0.1:7978", &"00".repeat(32)]).unwrap();
        let _ = Cli::try_parse_from([
            "sxp",
            "cat",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "/telemetry/summary",
        ])
        .unwrap();
        let stat_cmd = Cli::try_parse_from([
            "sxp",
            "stat",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "/ui/index",
        ])
        .unwrap();
        match stat_cmd.command {
            Commands::Stat {
                addr,
                pubkey_hex,
                path,
            } => {
                assert_eq!(addr, "127.0.0.1:7978");
                assert_eq!(pubkey_hex, "00".repeat(32));
                assert_eq!(path, "/ui/index");
            }
            other => panic!("expected Stat, got {other:?}"),
        }

        let peers_cmd = Cli::try_parse_from([
            "sxp",
            "peers",
            "127.0.0.1:7978",
            &"11".repeat(32),
        ])
        .unwrap();
        match peers_cmd.command {
            Commands::Peers { addr, pubkey_hex } => {
                assert_eq!(addr, "127.0.0.1:7978");
                assert_eq!(pubkey_hex, "11".repeat(32));
            }
            other => panic!("expected Peers, got {other:?}"),
        }

        let _ = Cli::try_parse_from(["sxp", "put", "README.md"]).unwrap();
        let _ = Cli::try_parse_from([
            "sxp",
            "push",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "README.md",
        ])
        .unwrap();
        let watch = Cli::try_parse_from([
            "sxp",
            "watch",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "/net/beau-5090/gpu0/temp",
            "--interval-ms",
            "250",
            "--count",
            "3",
        ])
        .unwrap();
        match watch.command {
            Commands::Watch {
                path,
                interval_ms,
                count,
                ..
            } => {
                assert_eq!(path, "/net/beau-5090/gpu0/temp");
                assert_eq!(interval_ms, 250);
                assert_eq!(count, 3);
            }
            other => panic!("expected Watch, got {other:?}"),
        }
        let _ = Cli::try_parse_from([
            "sxp",
            "get",
            "127.0.0.1:7978",
            &"00".repeat(32),
            &format!("hash://blake3:{}", "aa".repeat(32)),
            "--out",
            "/tmp/out.bin",
        ])
        .unwrap();
        let _ = Cli::try_parse_from([
            "sxp",
            "cap",
            "mint",
            "--prefix",
            "/gpu0",
            "--rights",
            "rwse",
            "--pku",
            "7",
        ])
        .unwrap();

        let peer_arg = format!(
            "127.0.0.1:7978={},127.0.0.1:7988={}",
            "11".repeat(32),
            "22".repeat(32)
        );
        let parsed = Cli::try_parse_from([
            "sxp",
            "swarm-get",
            &format!("hash://blake3:{}", "aa".repeat(32)),
            "--peers",
            &peer_arg,
            "--out",
            "/tmp/swarm.bin",
        ])
        .unwrap();
        match parsed.command {
            Commands::SwarmGet { peers, out, .. } => {
                assert_eq!(peers.len(), 2);
                assert_eq!(out, Some(PathBuf::from("/tmp/swarm.bin")));
                let ep0 = parse_peer_endpoint(&peers[0]).unwrap();
                let ep1 = parse_peer_endpoint(&peers[1]).unwrap();
                assert_eq!(ep0.addr, "127.0.0.1:7978".parse::<SocketAddr>().unwrap());
                assert_eq!(ep0.pubkey, [0x11u8; 32]);
                assert_eq!(ep1.addr, "127.0.0.1:7988".parse::<SocketAddr>().unwrap());
                assert_eq!(ep1.pubkey, [0x22u8; 32]);
            }
            other => panic!("expected SwarmGet, got {other:?}"),
        }
    }

    #[test]
    fn rejects_malformed_peer_endpoints() {
        assert!(parse_peer_endpoint("127.0.0.1:7978").is_err());
        assert!(parse_peer_endpoint("not-an-addr=00").is_err());
        assert!(parse_peer_endpoint("127.0.0.1:7978=deadbeef").is_err());
    }

    #[test]
    fn cli_parses_cat_range_and_get_parallel_flags() {
        let cat_cmd = Cli::try_parse_from([
            "sxp",
            "cat",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "/docs/manifesto/text",
            "--offset",
            "128",
            "--len",
            "4096",
        ])
        .unwrap();
        match cat_cmd.command {
            Commands::Cat {
                path, offset, len, ..
            } => {
                assert_eq!(path, "/docs/manifesto/text");
                assert_eq!(offset, 128);
                assert_eq!(len, 4096);
            }
            other => panic!("expected Cat, got {other:?}"),
        }

        let extra_peers = format!(
            "127.0.0.1:7988:{},[::1]:7989:{}",
            "22".repeat(32),
            "33".repeat(32)
        );
        let get_cmd = Cli::try_parse_from([
            "sxp",
            "get",
            "127.0.0.1:7978",
            &"11".repeat(32),
            &format!("hash://blake3:{}", "aa".repeat(32)),
            "--out",
            "/tmp/parallel.bin",
            "--window",
            "16",
            "--peers",
            &extra_peers,
        ])
        .unwrap();
        match get_cmd.command {
            Commands::Get {
                out, window, peers, ..
            } => {
                assert_eq!(out, Some(PathBuf::from("/tmp/parallel.bin")));
                assert_eq!(window, 16);
                assert_eq!(peers.len(), 2);
                let (addr0, key0) = parse_get_peer(&peers[0]).unwrap();
                let (addr1, key1) = parse_get_peer(&peers[1]).unwrap();
                assert_eq!(addr0, "127.0.0.1:7988".parse::<SocketAddr>().unwrap());
                assert_eq!(key0, [0x22u8; 32]);
                assert_eq!(addr1, "[::1]:7989".parse::<SocketAddr>().unwrap());
                assert_eq!(key1, [0x33u8; 32]);
            }
            other => panic!("expected Get, got {other:?}"),
        }

        // Default values for --offset, --len, --window, --peers
        let cat_def = Cli::try_parse_from([
            "sxp",
            "cat",
            "127.0.0.1:7978",
            &"00".repeat(32),
            "/telemetry/summary",
        ])
        .unwrap();
        match cat_def.command {
            Commands::Cat { offset, len, .. } => {
                assert_eq!(offset, 0);
                assert_eq!(len, 65536);
            }
            other => panic!("expected Cat, got {other:?}"),
        }

        let get_def = Cli::try_parse_from([
            "sxp",
            "get",
            "127.0.0.1:7978",
            &"00".repeat(32),
            &format!("hash://blake3:{}", "aa".repeat(32)),
        ])
        .unwrap();
        match get_def.command {
            Commands::Get { window, peers, .. } => {
                assert_eq!(window, 8);
                assert!(peers.is_empty());
            }
            other => panic!("expected Get, got {other:?}"),
        }
    }

    #[test]
    fn maybe_decompress_frame_handles_compressed_and_uncompressed() {
        let body = "sxp-compressed-cli-frame-payload\n".repeat(24);
        let mut raw = vec![0u8; 2048];
        let mut w = FrameWriter::new(&mut raw, 1, 7, 0, flags::RESPONSE).unwrap();
        w.push_op(Opcode::Read, 1, Status::Ok, body.as_bytes())
            .unwrap();
        let raw_len = w.finish().unwrap();

        let mut compressed = vec![0u8; 2048];
        let comp_len =
            sxp_wire::compress_frame_payload(&raw[..raw_len], &mut compressed).unwrap();
        assert_ne!(compressed[5] & flags::COMPRESSED, 0);

        let restored = maybe_decompress_frame(compressed[..comp_len].to_vec()).unwrap();
        assert_eq!(restored[5] & flags::COMPRESSED, 0);
        let view = FrameView::parse_and_validate(&restored).unwrap();
        let op = view.ops().next().unwrap();
        assert_eq!(op.body, body.as_bytes());
    }

    #[test]
    fn cli_parses_gossip_and_get_resume_flags() {
        let gossip_cmd = Cli::try_parse_from([
            "sxp",
            "gossip",
            "100.64.0.1:7978",
            &"aa".repeat(32),
        ])
        .unwrap();
        match gossip_cmd.command {
            Commands::Gossip { addr, pubkey_hex } => {
                assert_eq!(addr, "100.64.0.1:7978");
                assert_eq!(pubkey_hex, "aa".repeat(32));
            }
            other => panic!("expected Gossip, got {other:?}"),
        }

        let get_resume = Cli::try_parse_from([
            "sxp",
            "get",
            "127.0.0.1:7978",
            &"11".repeat(32),
            &format!("hash://blake3:{}", "bb".repeat(32)),
            "--out",
            "/tmp/resumed.bin",
            "--resume",
            "--window",
            "12",
        ])
        .unwrap();
        match get_resume.command {
            Commands::Get {
                out,
                resume,
                window,
                ..
            } => {
                assert_eq!(out, Some(PathBuf::from("/tmp/resumed.bin")));
                assert!(resume);
                assert_eq!(window, 12);
            }
            other => panic!("expected Get, got {other:?}"),
        }

        let get_default = Cli::try_parse_from([
            "sxp",
            "get",
            "127.0.0.1:7978",
            &"11".repeat(32),
            &format!("hash://blake3:{}", "bb".repeat(32)),
        ])
        .unwrap();
        match get_default.command {
            Commands::Get { resume, .. } => assert!(!resume),
            other => panic!("expected Get, got {other:?}"),
        }
    }

    #[test]
    fn load_existing_chunks_reads_part_file_and_skips_truncated_tail() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "sxp_cli_resume_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let out_path = tmp_dir.join("model.bin");
        let part_path = part_path_for(&out_path);

        // 2 complete 64 KiB chunks + 512 bytes of a truncated 3rd chunk
        let full_payload: Vec<u8> = (0..(2 * CHUNK_SIZE + 20_000))
            .map(|i| (i % 251) as u8)
            .collect();
        let digest = Blake3Hash::hash_bytes(&full_payload).0;

        fs::write(&part_path, &full_payload[..(2 * CHUNK_SIZE + 512)]).unwrap();
        let chunks = load_existing_chunks(&out_path, &digest);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].0, 0);
        assert_eq!(chunks[0].1.len(), CHUNK_SIZE);
        assert_eq!(chunks[1].0, 1);
        assert_eq!(chunks[1].1.len(), CHUNK_SIZE);

        // Complete file matching digest returns all 3 chunks including the final partial chunk
        let _ = fs::remove_file(&part_path);
        fs::write(&out_path, &full_payload).unwrap();
        let all_chunks = load_existing_chunks(&out_path, &digest);
        assert_eq!(all_chunks.len(), 3);
        assert_eq!(all_chunks[2].1.len(), 20_000);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_parses_ping_and_shell_subcommands() {
        let ping_def = Cli::try_parse_from([
            "x9",
            "ping",
            "127.0.0.1:7978",
            &"aa".repeat(32),
        ])
        .unwrap();
        match ping_def.command {
            Commands::Ping {
                addr,
                pubkey_hex,
                count,
            } => {
                assert_eq!(addr, "127.0.0.1:7978");
                assert_eq!(pubkey_hex, "aa".repeat(32));
                assert_eq!(count, 10);
            }
            other => panic!("expected Ping, got {other:?}"),
        }

        let ping_custom = Cli::try_parse_from([
            "sxp",
            "ping",
            "127.0.0.1:7978",
            &"bb".repeat(32),
            "--count",
            "25",
        ])
        .unwrap();
        match ping_custom.command {
            Commands::Ping { count, .. } => assert_eq!(count, 25),
            other => panic!("expected Ping, got {other:?}"),
        }

        let shell_cmd = Cli::try_parse_from([
            "x9",
            "shell",
            "127.0.0.1:7978",
            &"cc".repeat(32),
        ])
        .unwrap();
        match shell_cmd.command {
            Commands::Shell { addr, pubkey_hex } => {
                assert_eq!(addr, "127.0.0.1:7978");
                assert_eq!(pubkey_hex, "cc".repeat(32));
            }
            other => panic!("expected Shell, got {other:?}"),
        }
    }

    #[test]
    fn resolve_shell_path_handles_relative_absolute_and_dot_segments() {
        assert_eq!(resolve_shell_path("/", ""), "/");
        assert_eq!(resolve_shell_path("/", "telemetry"), "/telemetry");
        assert_eq!(resolve_shell_path("/telemetry", "uptime"), "/telemetry/uptime");
        assert_eq!(resolve_shell_path("/telemetry", ".."), "/");
        assert_eq!(resolve_shell_path("/telemetry", "../../.."), "/");
        assert_eq!(resolve_shell_path("/telemetry/gpu", "../uptime"), "/telemetry/uptime");
        assert_eq!(resolve_shell_path("/telemetry", "/ui/index"), "/ui/index");
        assert_eq!(resolve_shell_path("/telemetry/", "./summary/"), "/telemetry/summary");
        assert_eq!(resolve_shell_path("/", "//net//peers/./../gossip//"), "/net/gossip");
    }

    #[test]
    fn compute_rtt_stats_summarizes_percentiles() {
        assert!(compute_rtt_stats(&[]).is_none());
        let stats = compute_rtt_stats(&[50.0, 10.0, 30.0, 20.0, 40.0]).unwrap();
        assert_eq!(stats.min_us, 10.0);
        assert_eq!(stats.p50_us, 30.0);
        assert_eq!(stats.avg_us, 30.0);
        assert_eq!(stats.p99_us, 50.0);
        assert_eq!(stats.max_us, 50.0);
    }

    #[test]
    fn cli_parses_demo_subcommand() {
        let parsed = Cli::try_parse_from(["x9", "demo"]).unwrap();
        assert!(matches!(parsed.command, Commands::Demo));
    }

    #[test]
    fn cli_parses_serve_subcommand_defaults_and_flags() {
        let default_cmd = Cli::try_parse_from(["x9", "serve", "./public"]).unwrap();
        match default_cmd.command {
            Commands::Serve {
                dir,
                udp_bind,
                http_bridge,
            } => {
                assert_eq!(dir, PathBuf::from("./public"));
                assert_eq!(udp_bind, "0.0.0.0:7978");
                assert_eq!(http_bridge, None);
            }
            other => panic!("expected Serve, got {other:?}"),
        }

        let custom_cmd = Cli::try_parse_from([
            "x9",
            "serve",
            "/tmp/site",
            "--udp-bind",
            "127.0.0.1:9978",
            "--http-bridge",
            "127.0.0.1:7980",
        ])
        .unwrap();
        match custom_cmd.command {
            Commands::Serve {
                dir,
                udp_bind,
                http_bridge,
            } => {
                assert_eq!(dir, PathBuf::from("/tmp/site"));
                assert_eq!(udp_bind, "127.0.0.1:9978");
                assert_eq!(http_bridge.as_deref(), Some("127.0.0.1:7980"));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_dir_namespace_serves_stat_ranges_sxui_and_blocks_traversal() {
        use sxp_ui::UiTreeView;

        let base = std::env::temp_dir().join(format!(
            "x9_serve_cli_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("public");
        let outside = base.join("outside.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"OUTSIDE").unwrap();
        fs::write(root.join("hello.txt"), b"Hello from X9 serve!").unwrap();
        fs::write(root.join("clip.mp4"), b"\x00\x00\x00\x18ftypmp42").unwrap();

        let mut ns = ServeDirNamespace::new(&root).unwrap();

        assert_eq!(ns.read("/hello.txt", 6, 4).unwrap(), b"from");
        let st = ns.stat("/hello.txt").unwrap();
        assert_eq!(st.size, 20);
        assert_eq!(st.etag, *blake3::hash(b"Hello from X9 serve!").as_bytes());
        assert_eq!(MimeType::from_u16(st.mime), MimeType::Utf8);
        assert_eq!(
            MimeType::from_u16(ns.stat("/clip.mp4").unwrap().mime),
            MimeType::Mp4
        );
        assert_eq!(ns.write("/hello.txt", b"x"), Err(NsError::ReadOnly));

        let ui = ns.read("/ui/index", 0, 65536).unwrap();
        assert!(ui.starts_with(b"SXUI"));
        let view = UiTreeView::parse(&ui).unwrap();
        assert!(view.node_count() >= 4);

        let ls = String::from_utf8(ns.read("/_ls", 0, 65536).unwrap()).unwrap();
        assert!(ls.contains("/hello.txt"));
        assert!(ls.contains("/ui/index"));

        assert_eq!(
            ns.read("/../outside.txt", 0, 64),
            Err(NsError::PermissionDenied)
        );
        assert_eq!(
            ns.stat("/../outside.txt"),
            Err(NsError::PermissionDenied)
        );
        assert!(!ns.exists("/../outside.txt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_parses_sync_subcommand() {
        let key = "a".repeat(64);
        let parsed = Cli::try_parse_from(["x9", "sync", "./site", "127.0.0.1:7978", &key]).unwrap();
        match parsed.command {
            Commands::Sync {
                dir,
                addr,
                pubkey_hex,
            } => {
                assert_eq!(dir, PathBuf::from("./site"));
                assert_eq!(addr, "127.0.0.1:7978");
                assert_eq!(pubkey_hex, key);
            }
            other => panic!("expected Sync, got {other:?}"),
        }
    }

    #[test]
    fn sync_collect_files_and_manifest_skips_ignored_dirs_and_is_canonical() {
        let base = std::env::temp_dir().join(format!(
            "x9_sync_cli_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::create_dir_all(base.join(".git")).unwrap();
        fs::create_dir_all(base.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(base.join("target/debug")).unwrap();

        fs::write(base.join("z.txt"), b"zeta").unwrap();
        fs::write(base.join("sub/a.txt"), b"alpha").unwrap();
        fs::write(base.join(".git/config"), b"ignored").unwrap();
        fs::write(base.join("node_modules/pkg/index.js"), b"ignored").unwrap();
        fs::write(base.join("target/debug/app"), b"ignored").unwrap();

        let files = collect_sync_files(&base).unwrap();
        let rels: Vec<&str> = files.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(rels, vec!["sub/a.txt", "z.txt"]);

        let entries: Vec<SyncManifestEntry> = files
            .iter()
            .map(|(rel_path, path)| {
                let data = fs::read(path).unwrap();
                let hex = blake3::hash(&data).to_hex().to_string();
                SyncManifestEntry {
                    rel_path: rel_path.clone(),
                    size: data.len() as u64,
                    blake3_hex: hex,
                }
            })
            .collect();

        // Pass reversed entries to confirm format_sync_manifest enforces canonical sort
        let mut reversed = entries.clone();
        reversed.reverse();
        let manifest = format_sync_manifest(&reversed);
        let expected = format!(
            "sub/a.txt\t5\t{}\nz.txt\t4\t{}\n",
            blake3::hash(b"alpha").to_hex(),
            blake3::hash(b"zeta").to_hex()
        );
        assert_eq!(manifest, expected);

        let _ = fs::remove_dir_all(&base);
    }
}
