//! Head-to-head release-mode benchmark suite comparing X9/SXP
//! (Noise_IK encrypted UDP + zero-copy binary framing + BLAKE3) against
//! HTTP/1.1 (localhost TCP keep-alive + text headers + JSON/body).

use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use sxp_blob::MemBlobStore;
use sxp_cap::{CapToken, NodeId, Rights};
use sxp_ns::{BlobProvider, MemNamespace, Session};
use sxp_transport::onion::{send_via_onion, OnionHop};
use sxp_transport::{encode_hex, fetch_blob_parallel, Keypair, SxpUdpClient, SxpUdpServer};
use sxp_ui::{style, UiBuilder, UiKind, NO_NODE};
use sxp_wire::payload::{CondReadReq, ReadReq, WalkReq};
use sxp_wire::{
    compress_frame_payload, decompress_frame_payload, flags, FrameView, FrameWriter, Opcode,
    Status, FRAME_HEADER_LEN,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const TELEMETRY_PATH: &str = "/telemetry/summary";
const TELEMETRY_BODY: &[u8] =
    br#"{"node":"beau-5090","temp_c":63.4,"vram_pct":41,"power_w":285,"fps":120}"#;

/// Noise_IK UDP datagram framing overhead:
/// 17-byte header (`[tag:1][msg_id:4][frag_idx:2][frag_total:2][nonce:8]`) + 16-byte Poly1305 tag.
const NOISE_UDP_OVERHEAD_BYTES: usize = 17 + 16;

/// Size of the Lugosi native Kintsugi WASM shader (`crates/lugosid/src/main.rs`).
const KINTSUGI_SHADER_WASM_BYTES: usize = 511;

struct MemBlobProvider {
    store: Arc<MemBlobStore>,
}

impl BlobProvider for MemBlobProvider {
    fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
        let chunk = self.store.get_chunk(digest, chunk_index).ok()?;
        Some((chunk.total_chunks, chunk.data))
    }
}

/// Build a compound X9 `Walk + Read + Clunk` request frame into `dst`.
fn build_x9_read_frame(dst: &mut [u8], seq: u64, fid: u32, path: &str, max_len: u32) -> usize {
    let mut walk_buf = [0u8; 64];
    let walk_len = WalkReq { new_fid: fid, path }
        .encode(&mut walk_buf)
        .expect("walk encode");
    let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
    ReadReq { offset: 0, max_len }
        .encode(&mut read_buf)
        .expect("read encode");

    let mut w = FrameWriter::new(dst, 0x5839_0001, seq, 0, 0).expect("frame writer");
    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .expect("push walk")
        .push_op(Opcode::Read, fid, Status::Ok, &read_buf)
        .expect("push read")
        .push_op(Opcode::Clunk, fid, Status::Ok, &[])
        .expect("push clunk");
    w.finish().expect("finish frame")
}

/// Build a compound X9 `Walk + CondReadReq(If-None-Match) + Clunk` request frame into `dst`.
fn build_x9_cond_read_frame(
    dst: &mut [u8],
    seq: u64,
    fid: u32,
    path: &str,
    etag: [u8; 32],
) -> usize {
    let mut walk_buf = [0u8; 64];
    let walk_len = WalkReq { new_fid: fid, path }
        .encode(&mut walk_buf)
        .expect("walk encode");
    let mut cond_buf = [0u8; CondReadReq::ENCODED_LEN];
    CondReadReq {
        offset: 0,
        max_len: 4096,
        if_none_match: etag,
    }
    .encode(&mut cond_buf)
    .expect("cond read encode");

    let mut w = FrameWriter::new(dst, 0x5839_0002, seq, 0, 0).expect("frame writer");
    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .expect("push walk")
        .push_op(Opcode::Read, fid, Status::Ok, &cond_buf)
        .expect("push cond read")
        .push_op(Opcode::Clunk, fid, Status::Ok, &[])
        .expect("push clunk");
    w.finish().expect("finish frame")
}

/// Format an HTTP/1.1 GET request for `/telemetry/summary`.
fn format_http_get(path: &str, if_none_match: Option<&str>) -> String {
    match if_none_match {
        Some(etag) => format!(
            "GET {path} HTTP/1.1\r\n\
             Host: beau-5090\r\n\
             User-Agent: sxp-bench/1.0\r\n\
             Accept: application/json\r\n\
             If-None-Match: \"blake3:{etag}\"\r\n\
             Connection: keep-alive\r\n\r\n"
        ),
        None => format!(
            "GET {path} HTTP/1.1\r\n\
             Host: beau-5090\r\n\
             User-Agent: sxp-bench/1.0\r\n\
             Accept: application/json\r\n\
             Connection: keep-alive\r\n\r\n"
        ),
    }
}

/// Format an HTTP/1.1 200 OK response header + body.
fn format_http_200(content_type: &str, etag_hex: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         ETag: \"blake3:{etag_hex}\"\r\n\
         Cache-Control: no-cache\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

/// Format an HTTP/1.1 304 Not Modified response.
fn format_http_304(etag_hex: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 304 Not Modified\r\n\
         ETag: \"blake3:{etag_hex}\"\r\n\
         Cache-Control: no-cache\r\n\
         Content-Length: 0\r\n\
         Connection: keep-alive\r\n\r\n"
    )
    .into_bytes()
}

/// Minimal, fair HTTP/1.1 request parser used in Benchmark 2.
fn parse_http_request(raw: &str) -> Option<(&str, &str, usize)> {
    let mut lines = raw.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (_k, _v) = line.split_once(':')?;
        header_count += 1;
    }
    Some((method, path, header_count))
}

/// Minimal, fair HTTP/1.1 response parser used in Benchmark 2.
fn parse_http_response(raw: &[u8]) -> Option<(u16, usize, &[u8])> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok()?;
            }
        }
    }
    let body = &raw[split + 4..];
    if body.len() < content_len {
        return None;
    }
    Some((status, content_len, &body[..content_len]))
}

/// Persistent HTTP/1.1 keep-alive server on `127.0.0.1:0`.
async fn spawn_http_server(
    telemetry_etag_hex: String,
    blob_4m: Arc<Vec<u8>>,
    blob_etag_hex: String,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http listener");
    let addr = listener.local_addr().expect("http local addr");

    let resp_200_telemetry = Arc::new(format_http_200(
        "application/json",
        &telemetry_etag_hex,
        TELEMETRY_BODY,
    ));
    let resp_304_telemetry = Arc::new(format_http_304(&telemetry_etag_hex));
    let blob_hdr = Arc::new(
        format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n\
             ETag: \"blake3:{blob_etag_hex}\"\r\n\
             Connection: keep-alive\r\n\r\n",
            blob_4m.len()
        )
        .into_bytes(),
    );

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let resp_200 = Arc::clone(&resp_200_telemetry);
            let resp_304 = Arc::clone(&resp_304_telemetry);
            let etag = telemetry_etag_hex.clone();
            let blob = Arc::clone(&blob_4m);
            let blob_h = Arc::clone(&blob_hdr);

            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::with_capacity(8192, read_half);
                let mut line = String::with_capacity(256);

                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let req_line = line.trim_end_matches(&['\r', '\n'][..]);
                    if req_line.is_empty() {
                        continue;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let mut matched_etag = false;

                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("if-none-match") {
                                let clean = v.trim().trim_matches('"');
                                let clean = clean.strip_prefix("blake3:").unwrap_or(clean);
                                if clean.eq_ignore_ascii_case(&etag) {
                                    matched_etag = true;
                                }
                            }
                        }
                    }

                    let write_res = if path == TELEMETRY_PATH {
                        if matched_etag {
                            write_half.write_all(&resp_304).await
                        } else {
                            write_half.write_all(&resp_200).await
                        }
                    } else if path == "/blob/4m" {
                        if write_half.write_all(&blob_h).await.is_ok() {
                            write_half.write_all(&blob).await
                        } else {
                            break;
                        }
                    } else {
                        write_half
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                            .await
                    };

                    if write_res.is_err() || write_half.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, handle)
}

/// Persistent HTTP/1.1 keep-alive client for fair localhost benchmarking.
struct HttpKeepAliveClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    line_buf: String,
}

impl HttpKeepAliveClient {
    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect http");
        let _ = stream.set_nodelay(true);
        let (r, w) = stream.into_split();
        Self {
            reader: BufReader::with_capacity(64 * 1024, r),
            writer: w,
            line_buf: String::with_capacity(256),
        }
    }

    async fn request(&mut self, req_bytes: &[u8], body_out: &mut Vec<u8>) -> u16 {
        self.writer.write_all(req_bytes).await.expect("http write");
        self.writer.flush().await.expect("http flush");

        self.line_buf.clear();
        self.reader
            .read_line(&mut self.line_buf)
            .await
            .expect("http status line");
        let status: u16 = self
            .line_buf
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");

        let mut content_len = 0usize;
        loop {
            self.line_buf.clear();
            self.reader
                .read_line(&mut self.line_buf)
                .await
                .expect("http header line");
            if self.line_buf == "\r\n" || self.line_buf == "\n" {
                break;
            }
            if let Some((k, v)) = self.line_buf.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }

        body_out.resize(content_len, 0);
        if content_len > 0 {
            self.reader
                .read_exact(body_out)
                .await
                .expect("http read body");
        }
        status
    }
}

fn percentile_us(samples: &mut [Duration], pct: f64) -> f64 {
    samples.sort_unstable();
    let idx = (((samples.len() - 1) as f64) * pct).round() as usize;
    samples[idx.min(samples.len() - 1)].as_secs_f64() * 1_000_000.0
}

fn build_rich_sxui_dashboard(shader_hash_hex: &str) -> Vec<u8> {
    let mut b = UiBuilder::new();
    let root = b.add(NO_NODE, UiKind::StackV, style::FILL, "Beau-5090 Fleet Node", "", 0);
    b.add(
        root,
        UiKind::PresenceBar,
        style::BORDER,
        "Mesh Peers",
        "live://beau-5090/metaspace/presence",
        0,
    );
    let metrics = b.add(root, UiKind::Grid, style::BORDER, "Live Telemetry", "", 0);
    b.add(
        metrics,
        UiKind::Metric,
        style::MONO | style::BORDER,
        "GPU Temp",
        "live://beau-5090/telemetry/temp",
        0,
    );
    b.add(
        metrics,
        UiKind::Metric,
        style::MONO | style::BORDER,
        "VRAM Usage",
        "live://beau-5090/gpu0/vram",
        0,
    );
    b.add(
        metrics,
        UiKind::Metric,
        style::MONO | style::BORDER,
        "Power Draw",
        "live://beau-5090/gpu0/power",
        0,
    );
    b.add(
        metrics,
        UiKind::Metric,
        style::MONO | style::BORDER,
        "System Stats",
        "live://beau-5090/sys/stats",
        0,
    );
    let body = b.add(root, UiKind::StackH, style::FILL, "", "", 0);
    b.add(
        body,
        UiKind::FileTree,
        style::SCROLL | style::BORDER,
        "Mounted Drive",
        "live://beau-5090/drive",
        1,
    );
    b.add(
        body,
        UiKind::RichText,
        style::FILL | style::SCROLL,
        "CRDT Notes",
        "live://beau-5090/doc/ops",
        2,
    );
    let shader_uri = format!("hash://blake3:{shader_hash_hex}");
    b.add(
        body,
        UiKind::WasmApp,
        style::BORDER | style::ACCENT,
        "Kintsugi Shader",
        &shader_uri,
        3,
    );
    let actions = b.add(root, UiKind::StackH, style::BORDER, "Controls", "", 0);
    b.add(
        actions,
        UiKind::StreamView,
        style::MONO,
        "Inference Stream",
        "live://beau-5090/gpu0/queue",
        0,
    );
    b.add(
        actions,
        UiKind::Button,
        style::ACCENT,
        "Dispatch Inference",
        "/actions/infer",
        101,
    );
    b.add(
        actions,
        UiKind::Link,
        0,
        "ZimaCube Vault",
        "xp://zimacube/ui/index",
        0,
    );
    b.encode()
}

#[tokio::main]
async fn main() {
    println!("# X9/SXP vs. HTTP/1.1 Head-to-Head Benchmark Suite (Release Mode)\n");

    // -------------------------------------------------------------------------
    // Shared test fixtures (Ed25519 signed CapToken, MemNamespace, 4 MiB Blob)
    // -------------------------------------------------------------------------
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let issuer = NodeId::from_verifying_key(&signing_key.verifying_key());
    let mut cap = CapToken::mint(issuer, NodeId::ANY, Rights::ALL, 0, 0, "/").expect("mint cap");
    cap.sign(&signing_key);

    let telemetry_etag = *blake3::hash(TELEMETRY_BODY).as_bytes();
    let telemetry_etag_hex = encode_hex(&telemetry_etag);

    // Deterministic 4 MiB blob (non-trivial pseudo-random byte pattern)
    let blob_size = 4 * 1024 * 1024;
    let mut blob_4m = vec![0u8; blob_size];
    let mut prng: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in blob_4m.chunks_exact_mut(8) {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        chunk.copy_from_slice(&prng.to_le_bytes());
    }
    let mut blob_store = MemBlobStore::new();
    let blob_meta = blob_store.put(&blob_4m);
    let blob_etag_hex = encode_hex(&blob_meta.root_hash);
    let blob_store = Arc::new(blob_store);

    let mut ns = MemNamespace::new();
    ns.insert(TELEMETRY_PATH, TELEMETRY_BODY.to_vec());

    let session = Session::new(cap, ns).with_blob_provider(Box::new(MemBlobProvider {
        store: Arc::clone(&blob_store),
    }));
    let shared_session = Arc::new(Mutex::new(session));

    // =========================================================================
    // BENCHMARK 1: Wire Header & Request/Response Footprint
    // =========================================================================
    let mut x9_req_buf = [0u8; 256];
    let x9_req_frame_len = build_x9_read_frame(&mut x9_req_buf, 1, 7, TELEMETRY_PATH, 1024);
    let mut x9_resp_buf = [0u8; 512];
    let x9_resp_frame_len = {
        let mut s = shared_session.lock().unwrap();
        s.dispatch(&x9_req_buf[..x9_req_frame_len], &mut x9_resp_buf, 1_700_000_000)
            .expect("x9 dispatch")
    };
    let x9_total_frame_bytes = x9_req_frame_len + x9_resp_frame_len;
    let x9_total_udp_encrypted_bytes =
        x9_total_frame_bytes + 2 * NOISE_UDP_OVERHEAD_BYTES;

    let http_get_req = format_http_get(TELEMETRY_PATH, None);
    let http_200_resp = format_http_200("application/json", &telemetry_etag_hex, TELEMETRY_BODY);
    let http_total_bytes = http_get_req.len() + http_200_resp.len();

    let wire_reduction_raw = (1.0 - (x9_total_frame_bytes as f64 / http_total_bytes as f64)) * 100.0;
    let wire_reduction_enc =
        (1.0 - (x9_total_udp_encrypted_bytes as f64 / http_total_bytes as f64)) * 100.0;

    // =========================================================================
    // BENCHMARK 2: In-Process Zero-Copy Framing Throughput
    // =========================================================================
    const FRAMING_ITERS: usize = 500_000;

    let t0 = Instant::now();
    let mut fbuf = [0u8; 256];
    let mut x9_acc: usize = 0;
    for i in 0..FRAMING_ITERS {
        let len = build_x9_read_frame(&mut fbuf, i as u64, 7, TELEMETRY_PATH, 1024);
        let view = FrameView::parse_and_validate(black_box(&fbuf[..len])).expect("valid frame");
        for op in view.ops() {
            x9_acc = x9_acc.wrapping_add(op.body.len());
        }
    }
    black_box(x9_acc);
    let x9_framing_dur = t0.elapsed();
    let x9_framing_ops = FRAMING_ITERS as f64 / x9_framing_dur.as_secs_f64();
    let x9_framing_ns = x9_framing_dur.as_secs_f64() * 1e9 / FRAMING_ITERS as f64;

    let t1 = Instant::now();
    let mut http_acc: usize = 0;
    for _ in 0..FRAMING_ITERS {
        let req = format_http_get(black_box(TELEMETRY_PATH), None);
        let (_m, _p, hc) = parse_http_request(black_box(&req)).expect("parse http req");
        let resp = format_http_200("application/json", &telemetry_etag_hex, TELEMETRY_BODY);
        let (_st, cl, _body) = parse_http_response(black_box(&resp)).expect("parse http resp");
        http_acc = http_acc.wrapping_add(hc + cl);
    }
    black_box(http_acc);
    let http_framing_dur = t1.elapsed();
    let http_framing_ops = FRAMING_ITERS as f64 / http_framing_dur.as_secs_f64();
    let http_framing_ns = http_framing_dur.as_secs_f64() * 1e9 / FRAMING_ITERS as f64;

    // =========================================================================
    // Spin up live localhost servers for Benchmarks 3, 4, and 5
    // =========================================================================
    let server_kp = Keypair::generate().expect("generate noise keypair");
    let server_pub = server_kp.public;
    let sxp_server = SxpUdpServer::bind("127.0.0.1:0", server_kp)
        .await
        .expect("bind sxp udp server");
    let sxp_addr = sxp_server.local_addr().expect("sxp local addr");

    let srv_session = Arc::clone(&shared_session);
    let sxp_server_task = tokio::spawn(async move {
        let _ = sxp_server
            .serve(move |req, resp| {
                let mut s = srv_session.lock().unwrap();
                s.dispatch(req, resp, 1_700_000_000)
            })
            .await;
    });

    let blob_4m_arc = Arc::new(blob_4m);
    let (http_addr, http_server_task) = spawn_http_server(
        telemetry_etag_hex.clone(),
        Arc::clone(&blob_4m_arc),
        blob_etag_hex,
    )
    .await;

    let sxp_client = Arc::new(
        SxpUdpClient::connect(sxp_addr, server_pub)
            .await
            .expect("connect sxp client"),
    );
    let mut http_client = HttpKeepAliveClient::connect(http_addr).await;

    // Warmup both live transports (50 requests each)
    let mut http_body_buf = Vec::with_capacity(256);
    for i in 0u64..50 {
        let len = build_x9_read_frame(&mut x9_req_buf, 1000 + i, 7, TELEMETRY_PATH, 1024);
        let resp = sxp_client
            .send_frame(&x9_req_buf[..len])
            .await
            .expect("warmup x9");
        let view = FrameView::parse_and_validate(&resp).expect("warmup x9 parse");
        assert_eq!(view.header.op_count, 3);

        let st = http_client
            .request(http_get_req.as_bytes(), &mut http_body_buf)
            .await;
        assert_eq!(st, 200);
    }

    // =========================================================================
    // BENCHMARK 3a: Live Network Latency — 1,000 Sequential Requests
    // =========================================================================
    const SEQ_REQS: usize = 1_000;
    let mut x9_seq_lat = Vec::with_capacity(SEQ_REQS);
    let x9_seq_start = Instant::now();
    for i in 0..SEQ_REQS {
        let len = build_x9_read_frame(&mut x9_req_buf, 10_000 + i as u64, 7, TELEMETRY_PATH, 1024);
        let req_t = Instant::now();
        let resp = sxp_client
            .send_frame(&x9_req_buf[..len])
            .await
            .expect("x9 seq send");
        let view = FrameView::parse_and_validate(&resp).expect("x9 seq parse");
        let read_op = view.ops().nth(1).expect("read op");
        assert_eq!(read_op.body, TELEMETRY_BODY);
        x9_seq_lat.push(req_t.elapsed());
    }
    let x9_seq_total = x9_seq_start.elapsed();
    let x9_seq_rps = SEQ_REQS as f64 / x9_seq_total.as_secs_f64();
    let x9_seq_p50 = percentile_us(&mut x9_seq_lat, 0.50);
    let x9_seq_p99 = percentile_us(&mut x9_seq_lat, 0.99);

    let mut http_seq_lat = Vec::with_capacity(SEQ_REQS);
    let http_seq_start = Instant::now();
    for _ in 0..SEQ_REQS {
        let req_t = Instant::now();
        let st = http_client
            .request(http_get_req.as_bytes(), &mut http_body_buf)
            .await;
        assert_eq!(st, 200);
        assert_eq!(http_body_buf.as_slice(), TELEMETRY_BODY);
        http_seq_lat.push(req_t.elapsed());
    }
    let http_seq_total = http_seq_start.elapsed();
    let http_seq_rps = SEQ_REQS as f64 / http_seq_total.as_secs_f64();
    let http_seq_p50 = percentile_us(&mut http_seq_lat, 0.50);
    let http_seq_p99 = percentile_us(&mut http_seq_lat, 0.99);

    // =========================================================================
    // BENCHMARK 3b: Live Concurrency — 16 Concurrent Clients (1,600 Requests)
    // =========================================================================
    const CONC_CLIENTS: usize = 16;
    const REQS_PER_CLIENT: usize = 100;
    const TOTAL_CONC_REQS: usize = CONC_CLIENTS * REQS_PER_CLIENT;

    // X9: 16 concurrent tasks multiplexed over ONE Noise_IK UDP SxpUdpClient!
    let next_seq = Arc::new(AtomicU64::new(50_000));
    let mut x9_join = JoinSet::new();
    let x9_conc_start = Instant::now();
    for worker in 0..CONC_CLIENTS {
        let client = Arc::clone(&sxp_client);
        let seq_gen = Arc::clone(&next_seq);
        x9_join.spawn(async move {
            let mut lats = Vec::with_capacity(REQS_PER_CLIENT);
            let mut req_buf = [0u8; 256];
            let fid = 100 + worker as u32;
            for _ in 0..REQS_PER_CLIENT {
                let seq = seq_gen.fetch_add(1, Ordering::Relaxed);
                let len = build_x9_read_frame(&mut req_buf, seq, fid, TELEMETRY_PATH, 1024);
                let rt = Instant::now();
                let resp = client
                    .send_frame(&req_buf[..len])
                    .await
                    .expect("x9 conc send");
                let view = FrameView::parse_and_validate(&resp).expect("x9 conc parse");
                let read_op = view.ops().nth(1).expect("read op");
                assert_eq!(read_op.body, TELEMETRY_BODY);
                lats.push(rt.elapsed());
            }
            lats
        });
    }
    let mut x9_conc_lat = Vec::with_capacity(TOTAL_CONC_REQS);
    while let Some(res) = x9_join.join_next().await {
        x9_conc_lat.extend(res.expect("x9 worker"));
    }
    let x9_conc_total = x9_conc_start.elapsed();
    let x9_conc_rps = TOTAL_CONC_REQS as f64 / x9_conc_total.as_secs_f64();
    let x9_conc_p50 = percentile_us(&mut x9_conc_lat, 0.50);
    let x9_conc_p99 = percentile_us(&mut x9_conc_lat, 0.99);

    // HTTP/1.1: 16 concurrent keep-alive TCP connections (connection pool)
    let mut http_clients = Vec::with_capacity(CONC_CLIENTS);
    for _ in 0..CONC_CLIENTS {
        http_clients.push(HttpKeepAliveClient::connect(http_addr).await);
    }
    let mut http_join = JoinSet::new();
    let http_req_bytes = Arc::new(http_get_req.as_bytes().to_vec());
    let http_conc_start = Instant::now();
    for mut client in http_clients {
        let req_bytes = Arc::clone(&http_req_bytes);
        http_join.spawn(async move {
            let mut lats = Vec::with_capacity(REQS_PER_CLIENT);
            let mut body_buf = Vec::with_capacity(256);
            for _ in 0..REQS_PER_CLIENT {
                let rt = Instant::now();
                let st = client.request(&req_bytes, &mut body_buf).await;
                assert_eq!(st, 200);
                assert_eq!(body_buf.as_slice(), TELEMETRY_BODY);
                lats.push(rt.elapsed());
            }
            lats
        });
    }
    let mut http_conc_lat = Vec::with_capacity(TOTAL_CONC_REQS);
    while let Some(res) = http_join.join_next().await {
        http_conc_lat.extend(res.expect("http worker"));
    }
    let http_conc_total = http_conc_start.elapsed();
    let http_conc_rps = TOTAL_CONC_REQS as f64 / http_conc_total.as_secs_f64();
    let http_conc_p50 = percentile_us(&mut http_conc_lat, 0.50);
    let http_conc_p99 = percentile_us(&mut http_conc_lat, 0.99);

    // =========================================================================
    // BENCHMARK 4: Conditional Cache Hit (If-None-Match -> NotModified)
    // =========================================================================
    const CACHE_REQS: usize = 500;
    let x9_cond_req_len =
        build_x9_cond_read_frame(&mut x9_req_buf, 80_000, 7, TELEMETRY_PATH, telemetry_etag);
    let x9_cond_resp_sample = sxp_client
        .send_frame(&x9_req_buf[..x9_cond_req_len])
        .await
        .expect("x9 cond sample");
    let x9_cond_resp_len = x9_cond_resp_sample.len();
    {
        let view = FrameView::parse_and_validate(&x9_cond_resp_sample).expect("cond parse");
        let op = view.ops().nth(1).expect("cond read op");
        assert_eq!(Status::from_u16(op.header.status), Status::NotModified);
        assert!(op.body.is_empty());
    }
    let x9_cond_total_frame_bytes = x9_cond_req_len + x9_cond_resp_len;
    let x9_cond_total_enc_bytes = x9_cond_total_frame_bytes + 2 * NOISE_UDP_OVERHEAD_BYTES;

    let mut x9_cache_lat = Vec::with_capacity(CACHE_REQS);
    for i in 0..CACHE_REQS {
        let len = build_x9_cond_read_frame(
            &mut x9_req_buf,
            81_000 + i as u64,
            7,
            TELEMETRY_PATH,
            telemetry_etag,
        );
        let rt = Instant::now();
        let resp = sxp_client
            .send_frame(&x9_req_buf[..len])
            .await
            .expect("x9 cond send");
        let view = FrameView::parse_and_validate(&resp).expect("cond parse");
        let op = view.ops().nth(1).expect("cond op");
        assert_eq!(Status::from_u16(op.header.status), Status::NotModified);
        x9_cache_lat.push(rt.elapsed());
    }
    let x9_cache_p50 = percentile_us(&mut x9_cache_lat, 0.50);
    let x9_cache_p99 = percentile_us(&mut x9_cache_lat, 0.99);

    let http_cond_req = format_http_get(TELEMETRY_PATH, Some(&telemetry_etag_hex));
    let http_304_resp = format_http_304(&telemetry_etag_hex);
    let http_cond_total_bytes = http_cond_req.len() + http_304_resp.len();

    let mut http_cache_lat = Vec::with_capacity(CACHE_REQS);
    for _ in 0..CACHE_REQS {
        let rt = Instant::now();
        let st = http_client
            .request(http_cond_req.as_bytes(), &mut http_body_buf)
            .await;
        assert_eq!(st, 304);
        assert!(http_body_buf.is_empty());
        http_cache_lat.push(rt.elapsed());
    }
    let http_cache_p50 = percentile_us(&mut http_cache_lat, 0.50);
    let http_cache_p99 = percentile_us(&mut http_cache_lat, 0.99);

    // =========================================================================
    // BENCHMARK 5: 4 MiB Verified Blob Transfer
    // =========================================================================
    const BLOB_RUNS: usize = 5;
    let blob_clients = [Arc::clone(&sxp_client)];

    // Warmup 1 run each
    let warm_x9 = fetch_blob_parallel(&blob_clients, blob_meta.root_hash, 8)
        .await
        .expect("x9 blob warmup");
    assert_eq!(warm_x9.len(), blob_size);

    let http_blob_req = format_http_get("/blob/4m", None);
    let mut http_blob_buf = Vec::with_capacity(blob_size);
    let warm_st = http_client
        .request(http_blob_req.as_bytes(), &mut http_blob_buf)
        .await;
    assert_eq!(warm_st, 200);
    assert_eq!(*blake3::hash(&http_blob_buf).as_bytes(), blob_meta.root_hash);

    let x9_blob_start = Instant::now();
    for _ in 0..BLOB_RUNS {
        let data = fetch_blob_parallel(&blob_clients, blob_meta.root_hash, 8)
            .await
            .expect("x9 blob fetch");
        assert_eq!(data.len(), blob_size);
        black_box(&data);
    }
    let x9_blob_avg = x9_blob_start.elapsed() / BLOB_RUNS as u32;
    let x9_blob_mbs = (blob_size as f64 / (1024.0 * 1024.0)) / x9_blob_avg.as_secs_f64();

    let http_blob_start = Instant::now();
    for _ in 0..BLOB_RUNS {
        let st = http_client
            .request(http_blob_req.as_bytes(), &mut http_blob_buf)
            .await;
        assert_eq!(st, 200);
        assert_eq!(
            *blake3::hash(&http_blob_buf).as_bytes(),
            blob_meta.root_hash
        );
        black_box(&http_blob_buf);
    }
    let http_blob_avg = http_blob_start.elapsed() / BLOB_RUNS as u32;
    let http_blob_mbs = (blob_size as f64 / (1024.0 * 1024.0)) / http_blob_avg.as_secs_f64();

    // =========================================================================
    // BENCHMARK 6: Compression & UI Footprint
    // =========================================================================
    // 6a. Realistic ~4 KiB telemetry/UI payload compressed with no_std LZ block codec
    let mut telemetry_batch = Vec::with_capacity(4096);
    for i in 0..56 {
        let entry = format!(
            "{{\"node\":\"beau-5090\",\"slot\":{i:02},\"temp_c\":63.{},\"vram_pct\":41,\"power_w\":285,\"status\":\"ok\"}}\n",
            i % 10
        );
        telemetry_batch.extend_from_slice(entry.as_bytes());
    }
    let mut raw_frame = vec![0u8; FRAME_HEADER_LEN + 16 + telemetry_batch.len() + 16];
    let mut fw = FrameWriter::new(&mut raw_frame, 0x5839_0006, 1, 0, flags::RESPONSE)
        .expect("comp frame writer");
    fw.push_op(Opcode::Read, 7, Status::Ok, &telemetry_batch)
        .expect("push telemetry batch");
    let raw_frame_len = fw.finish().expect("finish comp frame");
    let raw_frame = &raw_frame[..raw_frame_len];

    let mut comp_buf = vec![0u8; raw_frame_len + 256];
    let comp_len = compress_frame_payload(raw_frame, &mut comp_buf).expect("compress frame");
    assert_ne!(comp_buf[5] & flags::COMPRESSED, 0, "expected COMPRESSED flag");
    let mut decomp_buf = vec![0u8; raw_frame_len + 256];
    let decomp_len =
        decompress_frame_payload(&comp_buf[..comp_len], &mut decomp_buf).expect("decompress frame");
    assert_eq!(&decomp_buf[..decomp_len], raw_frame);

    const COMP_ITERS: usize = 20_000;
    let ct0 = Instant::now();
    for _ in 0..COMP_ITERS {
        let n = compress_frame_payload(black_box(raw_frame), &mut comp_buf).expect("comp");
        black_box(n);
    }
    let comp_dur = ct0.elapsed();
    let comp_mbs =
        (raw_frame_len * COMP_ITERS) as f64 / (1024.0 * 1024.0) / comp_dur.as_secs_f64();

    let dt0 = Instant::now();
    for _ in 0..COMP_ITERS {
        let n = decompress_frame_payload(black_box(&comp_buf[..comp_len]), &mut decomp_buf)
            .expect("decomp");
        black_box(n);
    }
    let decomp_dur = dt0.elapsed();
    let decomp_mbs =
        (raw_frame_len * COMP_ITERS) as f64 / (1024.0 * 1024.0) / decomp_dur.as_secs_f64();

    let comp_ratio = raw_frame_len as f64 / comp_len as f64;
    let comp_savings_pct = (1.0 - (comp_len as f64 / raw_frame_len as f64)) * 100.0;

    // 6b. Binary SXUI /ui/index + 511-byte WASM shader vs. minimal SPA
    let sxui_bytes = build_rich_sxui_dashboard(&telemetry_etag_hex);
    let mut sxui_frame = vec![0u8; FRAME_HEADER_LEN + 16 + sxui_bytes.len() + 16];
    let mut sw = FrameWriter::new(&mut sxui_frame, 0x5839_0007, 1, 0, flags::RESPONSE)
        .expect("sxui frame writer");
    sw.push_op(Opcode::Read, 1, Status::Ok, &sxui_bytes)
        .expect("push sxui");
    let sxui_frame_len = sw.finish().expect("finish sxui");
    let mut sxui_comp = vec![0u8; sxui_frame_len + 128];
    let sxui_comp_len =
        compress_frame_payload(&sxui_frame[..sxui_frame_len], &mut sxui_comp).expect("comp sxui");
    let x9_ui_plus_wasm = sxui_bytes.len() + KINTSUGI_SHADER_WASM_BYTES;
    // Reference minimal React/Vite/Tailwind SPA (~180 KiB gzipped / ~540 KiB raw)
    let typical_minimal_spa_gzip_bytes: usize = 180 * 1024;
    let ui_footprint_factor = typical_minimal_spa_gzip_bytes as f64 / x9_ui_plus_wasm as f64;

    // =========================================================================
    // BENCHMARK 7: 2-Hop Encrypted Onion Circuit Latency (Live Localhost UDP)
    // =========================================================================
    const ONION_REQS: usize = 200;
    let relay_kp = Keypair::generate().expect("generate relay keypair");
    let relay_pub = relay_kp.public;
    let relay_server = SxpUdpServer::bind("127.0.0.1:0", relay_kp)
        .await
        .expect("bind relay udp server");
    let relay_addr = relay_server.local_addr().expect("relay local addr");
    let relay_server_task = tokio::spawn(async move {
        let _ = relay_server
            .serve(|_req, _resp| Err(sxp_wire::WireError::BufferTooSmall))
            .await;
    });

    let onion_hops = [
        OnionHop {
            addr: relay_addr,
            noise_pubkey: relay_pub,
        },
        OnionHop {
            addr: sxp_addr,
            noise_pubkey: server_pub,
        },
    ];

    // Warmup 20 requests
    for i in 0u64..20 {
        let len = build_x9_read_frame(&mut x9_req_buf, 90_000 + i, 7, TELEMETRY_PATH, 1024);
        let resp = send_via_onion(&onion_hops, &x9_req_buf[..len])
            .await
            .expect("onion warmup");
        let view = FrameView::parse_and_validate(&resp).expect("onion warmup parse");
        assert_eq!(view.ops().nth(1).expect("read op").body, TELEMETRY_BODY);
    }

    let mut onion_lat = Vec::with_capacity(ONION_REQS);
    let onion_start = Instant::now();
    for i in 0..ONION_REQS {
        let len = build_x9_read_frame(
            &mut x9_req_buf,
            91_000 + i as u64,
            7,
            TELEMETRY_PATH,
            1024,
        );
        let rt = Instant::now();
        let resp = send_via_onion(&onion_hops, &x9_req_buf[..len])
            .await
            .expect("onion send");
        let view = FrameView::parse_and_validate(&resp).expect("onion parse");
        let read_op = view.ops().nth(1).expect("onion read op");
        assert_eq!(read_op.body, TELEMETRY_BODY);
        onion_lat.push(rt.elapsed());
    }
    let onion_total = onion_start.elapsed();
    let onion_rps = ONION_REQS as f64 / onion_total.as_secs_f64();
    let onion_p50 = percentile_us(&mut onion_lat, 0.50);
    let onion_p99 = percentile_us(&mut onion_lat, 0.99);

    // Clean up background servers
    relay_server_task.abort();
    sxp_server_task.abort();
    http_server_task.abort();

    // =========================================================================
    // Print clean Markdown summary table
    // =========================================================================
    println!("| # | Benchmark | X9/SXP (Noise_IK UDP + Binary) | HTTP/1.1 (Plaintext TCP Keep-Alive) | Delta / Notes |");
    println!("| :- | :--- | :--- | :--- | :--- |");
    println!(
        "| 1 | **Wire Footprint** (`Walk+Read+Clunk` vs `GET /telemetry/summary`) | **{} B** raw frame ({} B req + {} B resp)<br>**{} B** encrypted UDP | **{} B** plaintext ({} B req + {} B resp) | **{:.1}% smaller** raw ({:.1}% smaller incl. AEAD encryption) |",
        x9_total_frame_bytes,
        x9_req_frame_len,
        x9_resp_frame_len,
        x9_total_udp_encrypted_bytes,
        http_total_bytes,
        http_get_req.len(),
        http_200_resp.len(),
        wire_reduction_raw,
        wire_reduction_enc,
    );
    println!(
        "| 2 | **In-Process Framing** ({FRAMING_ITERS} ops, zero-alloc vs text) | **{:.2}M ops/s** ({:.1} ns/op) | **{:.2}M ops/s** ({:.1} ns/op) | **{:.2}x faster** (zero heap allocations) |",
        x9_framing_ops / 1e6,
        x9_framing_ns,
        http_framing_ops / 1e6,
        http_framing_ns,
        x9_framing_ops / http_framing_ops,
    );
    println!(
        "| 3a | **Live Sequential** ({SEQ_REQS} reqs, localhost) | **{:.0} req/s** · p50 **{:.1} µs** · p99 **{:.1} µs** | **{:.0} req/s** · p50 **{:.1} µs** · p99 **{:.1} µs** | X9 is ChaCha20-Poly1305 encrypted + ReplayWindow; HTTP is plaintext |",
        x9_seq_rps,
        x9_seq_p50,
        x9_seq_p99,
        http_seq_rps,
        http_seq_p50,
        http_seq_p99,
    );
    println!(
        "| 3b | **Live Concurrent** (16 clients × 100 = 1,600 reqs) | **{:.0} req/s** · p50 **{:.1} µs** · p99 **{:.1} µs** (1 UDP socket) | **{:.0} req/s** · p50 **{:.1} µs** · p99 **{:.1} µs** (16 TCP sockets) | X9 multiplexes 16 streams on 1 encrypted UDP socket |",
        x9_conc_rps,
        x9_conc_p50,
        x9_conc_p99,
        http_conc_rps,
        http_conc_p50,
        http_conc_p99,
    );
    println!(
        "| 4 | **Conditional Cache Hit** (`If-None-Match` → `NotModified`/`304`) | **{} B** raw (**{} B** enc) · p50 **{:.1} µs** · p99 **{:.1} µs** | **{} B** plaintext · p50 **{:.1} µs** · p99 **{:.1} µs** | **{:.1}% fewer bytes** raw ({:.1}% fewer incl. AEAD) |",
        x9_cond_total_frame_bytes,
        x9_cond_total_enc_bytes,
        x9_cache_p50,
        x9_cache_p99,
        http_cond_total_bytes,
        http_cache_p50,
        http_cache_p99,
        (1.0 - (x9_cond_total_frame_bytes as f64 / http_cond_total_bytes as f64)) * 100.0,
        (1.0 - (x9_cond_total_enc_bytes as f64 / http_cond_total_bytes as f64)) * 100.0,
    );
    println!(
        "| 5 | **4 MiB Verified Blob** (BLAKE3-verified, avg of {BLOB_RUNS} runs) | **{:.1} MB/s** ({:.2} ms, `window=8`, encrypted UDP) | **{:.1} MB/s** ({:.2} ms, plaintext TCP + BLAKE3) | X9 adds ChaCha20-Poly1305 + UDP frag/reassembly + per-chunk BLAKE3 |",
        x9_blob_mbs,
        x9_blob_avg.as_secs_f64() * 1000.0,
        http_blob_mbs,
        http_blob_avg.as_secs_f64() * 1000.0,
    );
    println!(
        "| 6a | **`#![no_std]` LZ Compression** ({} B telemetry frame) | **{} B → {} B** ({:.2}x / -{:.1}%) · comp **{:.0} MB/s** · decomp **{:.0} MB/s** | N/A (external gzip/brotli) | Zero-alloc `[u16; 1024]` stack hash table |",
        raw_frame_len,
        raw_frame_len,
        comp_len,
        comp_ratio,
        comp_savings_pct,
        comp_mbs,
        decomp_mbs,
    );
    println!(
        "| 6b | **UI + Applet Footprint** (`/ui/index` + Kintsugi WASM) | **{} B** SXUI ({} B LZ frame) + **{} B** WASM = **{} B** | ~**180 KiB** gzipped minimal SPA (~540 KiB raw) | **{:.0}x smaller** than a minimal gzipped SPA |",
        sxui_bytes.len(),
        sxui_comp_len,
        KINTSUGI_SHADER_WASM_BYTES,
        x9_ui_plus_wasm,
        ui_footprint_factor,
    );
    println!(
        "| 7 | **2-Hop Onion Circuit** ({ONION_REQS} reqs, `Client → Relay → Exit → Relay → Client`) | **{:.0} req/s** · p50 **{:.1} µs** · p99 **{:.1} µs** | N/A (requires external Tor/I2P overlay) | Opt-in 2× `Noise_N` X25519 + ChaCha20-Poly1305 layers on same UDP socket |",
        onion_rps,
        onion_p50,
        onion_p99,
    );
}
