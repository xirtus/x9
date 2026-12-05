//! `lugosid` — Lugosi SXP Node Daemon + Binary WebSocket Gateway.
//!
//! Exports a live Plan 9 synthetic namespace over both:
//! 1. Encrypted UDP + `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`--udp-bind`)
//! 2. Raw binary SXP WebSocket gateway (`--ws-bind`) with 1 Hz `FLAG_STREAM_PUSH`

mod share_dir;
use share_dir::ShareDir;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use sxp_blob::{format_hash_uri, parse_hash_uri, verify_blob, BlobAssembler, Chunk, DiskBlobStore};
use sxp_cap::{CapToken, NodeId, Rights};
use sxp_crdt::{CrdtDelta, CursorPresence, PresenceState, TextCrdt};
use sxp_drive::{format_cap_uri, mint_share_cap, DriveMount};
use sxp_ns::{
    BlobProvider, BlobWriter, CapSigner, MemNamespace, Namespace, NsError, RevocationChecker,
    Session, SessionStats,
};
use sxp_transport::discovery::{spawn_discovery, PeerBeacon, DEFAULT_MAX_SKEW_SECS};
use sxp_transport::gossip::{decode_and_verify_peer_table, encode_peer_table, PeerEntry};
use sxp_transport::ratelimit::RateLimiter;
use sxp_transport::{
    encode_hex, parse_pubkey_hex, Keypair, PushHandle, SxpUdpClient, SxpUdpServer,
};
use sxp_ui::{style, UiBuilder, UiKind, NO_NODE};
use sxp_wasm::{run_edge_wasm, WasmError, DEFAULT_EDGE_FUEL_LIMIT};
use sxp_wire::payload::{ReadReq, WalkReq};
use sxp_wire::{
    flags, node_mode, FrameView, FrameWriter, MimeType, NodeStat, Opcode, Status, WireError,
    FRAME_HEADER_LEN,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const MAX_RESP_BUF: usize = 128 * 1024;

const NEBULA_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 320">
  <defs>
    <radialGradient id="g" cx="50%" cy="45%" r="60%">
      <stop offset="0%" stop-color="#a855f7"/>
      <stop offset="55%" stop-color="#1d4ed8"/>
      <stop offset="100%" stop-color="#090d16"/>
    </radialGradient>
  </defs>
  <rect width="640" height="320" fill="url(#g)"/>
  <circle cx="180" cy="120" r="46" fill="#38bdf8" fill-opacity="0.35"/>
  <circle cx="440" cy="190" r="64" fill="#f472b6" fill-opacity="0.28"/>
  <text x="32" y="284" fill="#e2e8f0" font-family="monospace" font-size="18">SXP // LUGOSI NEBULA</text>
</svg>
"##;

const MANIFESTO_TEXT: &str = "# SXP / SexOS Manifesto\n\n\
The web does not need HTML, CSS, or megabytes of JavaScript bundles.\n\
Every Lugosi node exports a live Plan 9 synthetic namespace over encrypted UDP+Noise_IK:\n\
- Declarative binary SXP-UI trees (\"SXUI\")\n\
- Content-addressed BLAKE3 blobs (hash://blake3:...)\n\
- Ed25519-signed attenuated capabilities (cap://...)\n\
- Conflict-free real-time CRDT documents (\"SXCR\")\n";

fn push_uleb128(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb128(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn push_wasm_str(out: &mut Vec<u8>, s: &str) {
    push_uleb128(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_wasm_section(module: &mut Vec<u8>, id: u8, payload: &[u8]) {
    module.push(id);
    push_uleb128(module, payload.len() as u32);
    module.extend_from_slice(payload);
}

/// Emit a 100% spec-compliant WebAssembly 1.0 binary implementing an interactive
/// RGBA Kintsugi interference-wave pixel-buffer shader.
///
/// Imports:
/// - `(import "sxp_host" "read_metric" (func (result i32)))` (func 0)
/// - `(import "sxp_host" "emit_action" (func (param i32)))`  (func 1)
///
/// Exports:
/// - `(memory (export "memory") 4)` (256 KiB linear memory for up to 240x140+ RGBA)
/// - `(func (export "render_frame") (param $w i32) (param $h i32) (param $tick i32) (param $mx i32) (param $my i32) (result i32))`
/// - `(func (export "trigger_ping") (param $code i32))`
fn build_kintsugi_shader_wasm() -> Vec<u8> {
    const I32: u8 = 0x7f;

    let mut wasm = Vec::with_capacity(512);
    // Magic & WebAssembly 1.0 version
    wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");

    // Section 1: Type section (3 function signatures)
    let mut type_sec = Vec::new();
    push_uleb128(&mut type_sec, 3);
    // Type 0: () -> (i32)
    type_sec.extend_from_slice(&[0x60, 0x00, 0x01, I32]);
    // Type 1: (i32) -> ()
    type_sec.extend_from_slice(&[0x60, 0x01, I32, 0x00]);
    // Type 2: (i32, i32, i32, i32, i32) -> (i32)
    type_sec.extend_from_slice(&[0x60, 0x05, I32, I32, I32, I32, I32, 0x01, I32]);
    push_wasm_section(&mut wasm, 1, &type_sec);

    // Section 2: Import section (2 host functions -> func indices 0, 1)
    let mut import_sec = Vec::new();
    push_uleb128(&mut import_sec, 2);
    push_wasm_str(&mut import_sec, "sxp_host");
    push_wasm_str(&mut import_sec, "read_metric");
    import_sec.push(0x00); // func import
    push_uleb128(&mut import_sec, 0); // type 0
    push_wasm_str(&mut import_sec, "sxp_host");
    push_wasm_str(&mut import_sec, "emit_action");
    import_sec.push(0x00); // func import
    push_uleb128(&mut import_sec, 1); // type 1
    push_wasm_section(&mut wasm, 2, &import_sec);

    // Section 3: Function section (func index 2 = render_frame, func index 3 = trigger_ping)
    let mut func_sec = Vec::new();
    push_uleb128(&mut func_sec, 2);
    push_uleb128(&mut func_sec, 2); // render_frame -> type 2
    push_uleb128(&mut func_sec, 1); // trigger_ping -> type 1
    push_wasm_section(&mut wasm, 3, &func_sec);

    // Section 5: Memory section (1 memory, min 4 pages = 256 KiB)
    let mut mem_sec = Vec::new();
    push_uleb128(&mut mem_sec, 1);
    mem_sec.push(0x00); // limits: min only
    push_uleb128(&mut mem_sec, 4);
    push_wasm_section(&mut wasm, 5, &mem_sec);

    // Section 7: Export section (memory, render_frame, trigger_ping)
    let mut export_sec = Vec::new();
    push_uleb128(&mut export_sec, 3);
    push_wasm_str(&mut export_sec, "memory");
    export_sec.push(0x02); // memory export
    push_uleb128(&mut export_sec, 0);
    push_wasm_str(&mut export_sec, "render_frame");
    export_sec.push(0x00); // func export
    push_uleb128(&mut export_sec, 2);
    push_wasm_str(&mut export_sec, "trigger_ping");
    export_sec.push(0x00); // func export
    push_uleb128(&mut export_sec, 3);
    push_wasm_section(&mut wasm, 7, &export_sec);

    // Helpers for emitting WASM instructions cleanly
    let emit_i32_const = |b: &mut Vec<u8>, v: i32| {
        b.push(0x41);
        push_sleb128(b, v);
    };
    let emit_local_get = |b: &mut Vec<u8>, idx: u32| {
        b.push(0x20);
        push_uleb128(b, idx);
    };
    let emit_local_set = |b: &mut Vec<u8>, idx: u32| {
        b.push(0x21);
        push_uleb128(b, idx);
    };
    // Smooth periodic triangle wave in [0, 255] from top-of-stack i32, using local 16 ($tmp).
    let emit_tri255 = |b: &mut Vec<u8>| {
        emit_i32_const(b, 511);
        b.push(0x71); // i32.and
        emit_local_set(b, 16);
        emit_i32_const(b, 511);
        emit_local_get(b, 16);
        b.push(0x6b); // val1 = 511 - tmp
        emit_local_get(b, 16); // val2 = tmp
        emit_local_get(b, 16);
        emit_i32_const(b, 255);
        b.push(0x4b); // cond = tmp >_u 255
        b.push(0x1b); // select
    };
    // Clamp non-negative top-of-stack i32 to <= 255, using local 16 ($tmp).
    let emit_clamp255 = |b: &mut Vec<u8>| {
        emit_local_set(b, 16);
        emit_i32_const(b, 255); // val1 = 255
        emit_local_get(b, 16); // val2 = tmp
        emit_local_get(b, 16);
        emit_i32_const(b, 255);
        b.push(0x4b); // cond = tmp >_u 255
        b.push(0x1b); // select
    };

    // Body 0: render_frame(w=0, h=1, tick=2, mx=3, my=4) -> i32
    // Locals: m=5, y=6, x=7, dx=8, dy=9, w1=10, w2=11, seam=12, r=13, g=14, b=15, tmp=16
    let mut render_body = Vec::with_capacity(256);
    push_uleb128(&mut render_body, 1); // 1 local declaration group
    push_uleb128(&mut render_body, 12); // 12 i32 locals (indices 5..=16)
    render_body.push(I32);

    // m = sxp_host.read_metric()
    render_body.push(0x10); // call
    push_uleb128(&mut render_body, 0);
    emit_local_set(&mut render_body, 5);

    // y = 0
    emit_i32_const(&mut render_body, 0);
    emit_local_set(&mut render_body, 6);

    // Outer loop over y in 0..h
    render_body.extend_from_slice(&[0x02, 0x40]); // block $outer_break
    render_body.extend_from_slice(&[0x03, 0x40]); // loop $y_loop
    emit_local_get(&mut render_body, 6); // y
    emit_local_get(&mut render_body, 1); // h
    render_body.push(0x4e); // i32.ge_s
    render_body.extend_from_slice(&[0x0d, 0x01]); // br_if $outer_break

    // x = 0
    emit_i32_const(&mut render_body, 0);
    emit_local_set(&mut render_body, 7);

    // Inner loop over x in 0..w
    render_body.extend_from_slice(&[0x02, 0x40]); // block $inner_break
    render_body.extend_from_slice(&[0x03, 0x40]); // loop $x_loop
    emit_local_get(&mut render_body, 7); // x
    emit_local_get(&mut render_body, 0); // w
    render_body.push(0x4e); // i32.ge_s
    render_body.extend_from_slice(&[0x0d, 0x01]); // br_if $inner_break

    // dx = x - mx; dy = y - my
    emit_local_get(&mut render_body, 7);
    emit_local_get(&mut render_body, 3);
    render_body.push(0x6b); // sub
    emit_local_set(&mut render_body, 8);

    emit_local_get(&mut render_body, 6);
    emit_local_get(&mut render_body, 4);
    render_body.push(0x6b); // sub
    emit_local_set(&mut render_body, 9);

    // w1 = tri255(x * 3 + y * 2 + tick * 4 + m)
    emit_local_get(&mut render_body, 7);
    emit_i32_const(&mut render_body, 3);
    render_body.push(0x6c); // mul
    emit_local_get(&mut render_body, 6);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x6c); // mul
    render_body.push(0x6a); // add
    emit_local_get(&mut render_body, 2);
    emit_i32_const(&mut render_body, 4);
    render_body.push(0x6c); // mul
    render_body.push(0x6a); // add
    emit_local_get(&mut render_body, 5);
    render_body.push(0x6a); // add
    emit_tri255(&mut render_body);
    emit_local_set(&mut render_body, 10);

    // w2 = tri255(((dx*dx + dy*dy) >> 4) - tick * 5 + (x * 2 - y * 3) + m * 2)
    emit_local_get(&mut render_body, 8);
    emit_local_get(&mut render_body, 8);
    render_body.push(0x6c); // dx*dx
    emit_local_get(&mut render_body, 9);
    emit_local_get(&mut render_body, 9);
    render_body.push(0x6c); // dy*dy
    render_body.push(0x6a); // +
    emit_i32_const(&mut render_body, 4);
    render_body.push(0x76); // shr_u 4
    emit_local_get(&mut render_body, 2);
    emit_i32_const(&mut render_body, 5);
    render_body.push(0x6c); // tick * 5
    render_body.push(0x6b); // -
    emit_local_get(&mut render_body, 7);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x6c); // x * 2
    emit_local_get(&mut render_body, 6);
    emit_i32_const(&mut render_body, 3);
    render_body.push(0x6c); // y * 3
    render_body.push(0x6b); // x*2 - y*3
    render_body.push(0x6a); // +
    emit_local_get(&mut render_body, 5);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x6c); // m * 2
    render_body.push(0x6a); // +
    emit_tri255(&mut render_body);
    emit_local_set(&mut render_body, 11);

    // abs_diff = |w1 - w2|
    emit_local_get(&mut render_body, 10);
    emit_local_get(&mut render_body, 11);
    render_body.push(0x6b); // w1 - w2
    emit_local_set(&mut render_body, 16);
    emit_i32_const(&mut render_body, 0);
    emit_local_get(&mut render_body, 16);
    render_body.push(0x6b); // val1 = -tmp
    emit_local_get(&mut render_body, 16); // val2 = tmp
    emit_local_get(&mut render_body, 16);
    emit_i32_const(&mut render_body, 0);
    render_body.push(0x48); // i32.lt_s
    render_body.push(0x1b); // select -> abs_diff

    // seam = if abs_diff < 28 { (28 - abs_diff) * 9 } else { 0 }
    emit_local_set(&mut render_body, 16);
    emit_i32_const(&mut render_body, 28);
    emit_local_get(&mut render_body, 16);
    render_body.push(0x6b); // 28 - abs_diff
    emit_i32_const(&mut render_body, 9);
    render_body.push(0x6c); // val1 = (28 - abs_diff) * 9
    emit_i32_const(&mut render_body, 0); // val2 = 0
    emit_local_get(&mut render_body, 16);
    emit_i32_const(&mut render_body, 28);
    render_body.push(0x49); // i32.lt_u
    render_body.push(0x1b); // select
    emit_local_set(&mut render_body, 12);

    // r = clamp255(10 + (w1 >> 4) + (w2 >> 5) + seam)
    emit_i32_const(&mut render_body, 10);
    emit_local_get(&mut render_body, 10);
    emit_i32_const(&mut render_body, 4);
    render_body.push(0x76); // w1 >> 4
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 11);
    emit_i32_const(&mut render_body, 5);
    render_body.push(0x76); // w2 >> 5
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 12); // + seam
    render_body.push(0x6a);
    emit_clamp255(&mut render_body);
    emit_local_set(&mut render_body, 13);

    // g = clamp255(16 + (w1 >> 3) + (w2 >> 3) + ((seam * 3) >> 2))
    emit_i32_const(&mut render_body, 16);
    emit_local_get(&mut render_body, 10);
    emit_i32_const(&mut render_body, 3);
    render_body.push(0x76); // w1 >> 3
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 11);
    emit_i32_const(&mut render_body, 3);
    render_body.push(0x76); // w2 >> 3
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 12);
    emit_i32_const(&mut render_body, 3);
    render_body.push(0x6c); // seam * 3
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x76); // >> 2
    render_body.push(0x6a);
    emit_clamp255(&mut render_body);
    emit_local_set(&mut render_body, 14);

    // b = clamp255(34 + (w1 >> 2) + (w2 >> 2) + (seam >> 2))
    emit_i32_const(&mut render_body, 34);
    emit_local_get(&mut render_body, 10);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x76); // w1 >> 2
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 11);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x76); // w2 >> 2
    render_body.push(0x6a);
    emit_local_get(&mut render_body, 12);
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x76); // seam >> 2
    render_body.push(0x6a);
    emit_clamp255(&mut render_body);
    emit_local_set(&mut render_body, 15);

    // mem[((y * w) + x) << 2] = r | (g << 8) | (b << 16) | (255 << 24)
    emit_local_get(&mut render_body, 6); // y
    emit_local_get(&mut render_body, 0); // w
    render_body.push(0x6c); // y * w
    emit_local_get(&mut render_body, 7); // x
    render_body.push(0x6a); // y * w + x
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x74); // << 2

    emit_local_get(&mut render_body, 13); // r
    emit_local_get(&mut render_body, 14); // g
    emit_i32_const(&mut render_body, 8);
    render_body.push(0x74); // g << 8
    render_body.push(0x72); // |
    emit_local_get(&mut render_body, 15); // b
    emit_i32_const(&mut render_body, 16);
    render_body.push(0x74); // b << 16
    render_body.push(0x72); // |
    emit_i32_const(&mut render_body, 255);
    emit_i32_const(&mut render_body, 24);
    render_body.push(0x74); // 255 << 24
    render_body.push(0x72); // |
    render_body.extend_from_slice(&[0x36, 0x02, 0x00]); // i32.store align=4 offset=0

    // x += 1; continue $x_loop
    emit_local_get(&mut render_body, 7);
    emit_i32_const(&mut render_body, 1);
    render_body.push(0x6a);
    emit_local_set(&mut render_body, 7);
    render_body.extend_from_slice(&[0x0c, 0x00]); // br $x_loop
    render_body.push(0x0b); // end $x_loop
    render_body.push(0x0b); // end $inner_break

    // y += 1; continue $y_loop
    emit_local_get(&mut render_body, 6);
    emit_i32_const(&mut render_body, 1);
    render_body.push(0x6a);
    emit_local_set(&mut render_body, 6);
    render_body.extend_from_slice(&[0x0c, 0x00]); // br $y_loop
    render_body.push(0x0b); // end $y_loop
    render_body.push(0x0b); // end $outer_break

    // return w * h * 4
    emit_local_get(&mut render_body, 0);
    emit_local_get(&mut render_body, 1);
    render_body.push(0x6c); // w * h
    emit_i32_const(&mut render_body, 2);
    render_body.push(0x74); // << 2
    render_body.push(0x0b); // end render_frame

    // Body 1: trigger_ping(code=0) -> ()
    let mut ping_body = Vec::new();
    push_uleb128(&mut ping_body, 0); // 0 local declarations
    emit_local_get(&mut ping_body, 0);
    ping_body.push(0x10); // call
    push_uleb128(&mut ping_body, 1); // sxp_host.emit_action
    ping_body.push(0x0b); // end trigger_ping

    // Section 10: Code section
    let mut code_sec = Vec::new();
    push_uleb128(&mut code_sec, 2); // 2 function bodies
    push_uleb128(&mut code_sec, render_body.len() as u32);
    code_sec.extend_from_slice(&render_body);
    push_uleb128(&mut code_sec, ping_body.len() as u32);
    code_sec.extend_from_slice(&ping_body);
    push_wasm_section(&mut wasm, 10, &code_sec);

    wasm
}

fn make_ambient_wav() -> Vec<u8> {
    const SAMPLE_COUNT: usize = 256;
    const DATA_LEN: u32 = SAMPLE_COUNT as u32;
    const RIFF_LEN: u32 = 36 + DATA_LEN;

    let mut wav = Vec::with_capacity(44 + SAMPLE_COUNT);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&RIFF_LEN.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // 1 channel
    wav.extend_from_slice(&8000u32.to_le_bytes()); // 8 kHz sample rate
    wav.extend_from_slice(&8000u32.to_le_bytes()); // byte rate
    wav.extend_from_slice(&1u16.to_le_bytes()); // block align
    wav.extend_from_slice(&8u16.to_le_bytes()); // 8-bit unsigned PCM
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&DATA_LEN.to_le_bytes());
    for i in 0..SAMPLE_COUNT {
        let phase = (i as f64) * 0.25;
        let sample = (128.0 + 40.0 * phase.sin()) as u8;
        wav.push(sample);
    }
    wav
}

/// Content-addressed `hash://blake3:...` URIs for seeded flagship blobs.
#[derive(Debug, Clone)]
struct SeededBlobs {
    image_uri: String,
    audio_uri: String,
    wasm_uri: String,
}

impl SeededBlobs {
    fn seed_disk_store(store: &mut DiskBlobStore) -> Result<Self, Box<dyn std::error::Error>> {
        let img_meta = store.put(NEBULA_SVG.as_bytes())?;
        let wav_bytes = make_ambient_wav();
        let aud_meta = store.put(&wav_bytes)?;
        let wasm_bytes = build_kintsugi_shader_wasm();
        let wasm_meta = store.put(&wasm_bytes)?;
        Ok(Self {
            image_uri: format_hash_uri(&img_meta.root_hash),
            audio_uri: format_hash_uri(&aud_meta.root_hash),
            wasm_uri: format_hash_uri(&wasm_meta.root_hash),
        })
    }

    #[cfg(test)]
    fn from_hashes() -> Self {
        let img_hash = *blake3::hash(NEBULA_SVG.as_bytes()).as_bytes();
        let aud_hash = *blake3::hash(&make_ambient_wav()).as_bytes();
        let wasm_hash = *blake3::hash(&build_kintsugi_shader_wasm()).as_bytes();
        Self {
            image_uri: format_hash_uri(&img_hash),
            audio_uri: format_hash_uri(&aud_hash),
            wasm_uri: format_hash_uri(&wasm_hash),
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lugosid",
    version,
    about = "Lugosi SXP Node Daemon (UDP+Noise_IK & Binary WebSocket Gateway)"
)]
struct Cli {
    /// Human-readable node name (defaults to system hostname or "local")
    #[arg(long)]
    name: Option<String>,

    /// UDP+Noise_IK bind address
    #[arg(long, default_value = "127.0.0.1:7978")]
    udp_bind: String,

    /// Binary WebSocket gateway bind address
    #[arg(long, default_value = "127.0.0.1:7979")]
    ws_bind: String,

    /// Persistent data directory for keys and BLAKE3 blobs
    #[arg(long, default_value = ".lugosi")]
    data_dir: PathBuf,

    /// Mount a remote lugosid node under /net/<name> (repeatable: <name>=<addr>:<pubkey_hex>)
    #[arg(long = "mount", value_name = "NAME=ADDR:PUBKEY_HEX")]
    mounts: Vec<String>,

    /// UDP port for Ed25519-signed LAN peer discovery beacons
    #[arg(long, default_value_t = 7977)]
    discover_port: u16,

    /// Disable automatic LAN peer discovery and auto-mounting
    #[arg(long, default_value_t = false)]
    no_discover: bool,

    /// Restrict new sessions to READ|STREAM until Attach presents a validly signed CapToken
    #[arg(long, default_value_t = false)]
    strict_caps: bool,

    /// Run as a hardened public seed node (enables strict read-only caps + 200 pkt/s per-IP UDP rate limit)
    #[arg(long, default_value_t = false)]
    public_seed: bool,

    /// Optional read-only HTTP/1.1 -> X9 bridge bind address (e.g. 127.0.0.1:7980)
    #[arg(long, value_name = "ADDR")]
    http_bridge: Option<String>,

    /// WAN / Headscale gossip seed peer (repeatable: <addr>:<pubkey_hex>)
    #[arg(long = "seed", value_name = "ADDR:PUBKEY_HEX")]
    seeds: Vec<String>,

    /// Optional Ollama HTTP API base URL for /actions/infer (defaults to http://127.0.0.1:11434 when reachable)
    #[arg(long, value_name = "URL")]
    ollama_url: Option<String>,

    /// Serve a local directory read-only under /site (with auto-generated SXUI /site/ui/index)
    #[arg(long, value_name = "PATH")]
    serve_dir: Option<PathBuf>,

    /// Share a local directory read/write under /share: list, create, rename, delete and
    /// atomic BLAKE3-verified uploads, for sessions whose cap token grants `ops=rwcd`.
    #[arg(long, value_name = "PATH")]
    share_dir: Option<PathBuf>,
}

/// Parsed `--mount <name>=<addr>:<pubkey_hex>` remote peer specification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountSpec {
    name: String,
    addr: SocketAddr,
    pubkey: [u8; 32],
}

/// Parsed `--seed <addr>:<pubkey_hex>` WAN / Headscale gossip seed specification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeedSpec {
    addr: SocketAddr,
    pubkey: [u8; 32],
}

fn parse_seed_spec(spec: &str) -> Result<SeedSpec, String> {
    let (addr_str, key_str) = spec
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid --seed '{spec}' (expected <addr>:<pubkey_hex>)"))?;
    let addr: SocketAddr = addr_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid seed address '{addr_str}': {e}"))?;
    let pubkey = parse_pubkey_hex(key_str.trim())
        .map_err(|e| format!("invalid seed pubkey '{key_str}': {e}"))?;
    Ok(SeedSpec { addr, pubkey })
}

fn parse_mount_spec(spec: &str) -> Result<MountSpec, String> {
    let (raw_name, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid --mount '{spec}' (expected <name>=<addr>:<pubkey_hex>)"))?;
    let name = raw_name.trim();
    if name.is_empty() || name.contains('/') || name == "peers" || name == "gossip" {
        return Err(format!(
            "invalid mount name '{name}' (must be non-empty, without '/', and not 'peers' or 'gossip')"
        ));
    }
    let (addr_str, key_str) = rest
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid --mount '{spec}' (expected <name>=<addr>:<pubkey_hex>)"))?;
    let addr: SocketAddr = addr_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid mount address '{addr_str}': {e}"))?;
    let pubkey = parse_pubkey_hex(key_str.trim())
        .map_err(|e| format!("invalid mount pubkey '{key_str}': {e}"))?;
    Ok(MountSpec {
        name: name.to_string(),
        addr,
        pubkey,
    })
}

fn format_blobs_list(store: &DiskBlobStore) -> String {
    store
        .list()
        .into_iter()
        .map(|m| {
            format!(
                "{} {}B ({} chunks)",
                format_hash_uri(&m.root_hash),
                m.total_len,
                m.chunk_count
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_blobs_have(store: &DiskBlobStore) -> String {
    store
        .list()
        .into_iter()
        .map(|m| {
            format!(
                "{} {} {}",
                encode_hex(&m.root_hash),
                m.total_len,
                m.chunk_count
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Shared capability revocation list consulted on every session operation.
#[derive(Clone, Default)]
struct SharedRevocationList {
    revoked: Arc<RwLock<BTreeSet<[u8; 64]>>>,
}

impl SharedRevocationList {
    fn new() -> Self {
        Self {
            revoked: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }

    fn revoke(&self, sig: [u8; 64]) -> bool {
        self.revoked
            .write()
            .map(|mut set| set.insert(sig))
            .unwrap_or(false)
    }

    fn len(&self) -> usize {
        self.revoked.read().map(|set| set.len()).unwrap_or(0)
    }
}

impl RevocationChecker for SharedRevocationList {
    fn is_revoked(&self, token: &CapToken) -> bool {
        self.revoked
            .read()
            .map(|set| set.contains(&token.signature))
            .unwrap_or(false)
    }
}

fn parse_revocation_signature(data: &[u8]) -> Option<[u8; 64]> {
    if data.len() == 64 {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(data);
        return Some(sig);
    }
    let hex = std::str::from_utf8(data).ok()?.trim();
    if hex.len() != 128 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut sig = [0u8; 64];
    for i in 0..64 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        sig[i] = (hi << 4) | lo;
    }
    Some(sig)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Shared mutable node state backing the live Plan 9 namespace.
struct NodeState {
    node_name: String,
    mem: MemNamespace,
    drive: DriveMount,
    doc: TextCrdt,
    presence: PresenceState,
    signing_key: SigningKey,
    noise_pubkey: [u8; 32],
    udp_addr: SocketAddr,
    ws_port: u16,
    gossip_peers: BTreeMap<[u8; 32], PeerEntry>,
    ollama_url: Option<String>,
    owner_drive_cap: CapToken,
    blobs: Option<Arc<RwLock<DiskBlobStore>>>,
    revocations: SharedRevocationList,
    mounted_peers: Vec<String>,
    ping_count: u64,
    infer_count: u64,
    stream_lines: Vec<String>,
}

impl NodeState {
    fn new(
        node_name: &str,
        blobs_list: String,
        signing_key: SigningKey,
        seeded: &SeededBlobs,
        blobs: Option<Arc<RwLock<DiskBlobStore>>>,
        revocations: SharedRevocationList,
        mounted_peers: Vec<String>,
    ) -> Self {
        let now = now_unix_secs();
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        let owner_drive_cap = CapToken::mint(node_id, node_id, Rights::ALL, 0, 0, "/drive")
            .expect("owner drive cap must be valid");

        // Pre-seed P2P Drive with sample files
        let mut drive = DriveMount::new();
        drive.put_file(
            "/README.md",
            format!(
                "# Lugosi P2P Drive ({node_name})\n\n\
                 Every file in `/drive` is content-addressed in 64 KiB BLAKE3 chunks.\n\
                 Read `/drive/_root` for the canonical folder hash and `/drive/_manifest` for the SXDR manifest.\n"
            )
            .as_bytes(),
            "text/markdown",
            now,
        );
        drive.put_file(
            "/specs/sxp-v1.md",
            b"# SXP v1 Wire Specification\n\n\
              - Transport: UDP + Noise_IK_25519_ChaChaPoly_BLAKE2s\n\
              - Framing: Compound Walk+Read+Clunk datagrams\n\
              - Capabilities: 208-byte Ed25519-signed attenuated CapTokens\n\
              - Blobs: 64 KiB BLAKE3-verified chunks (HashFetch/HashChunk)\n",
            "text/markdown",
            now,
        );
        drive.put_file(
            "/photos/nebula.svg",
            NEBULA_SVG.as_bytes(),
            "image/svg+xml",
            now,
        );

        // Pre-seed Live Collaborative Docs CRDT & presence
        let mut doc = TextCrdt::new(1);
        doc.insert_str_at(0, MANIFESTO_TEXT);

        let mut presence = PresenceState::new();
        presence.update(CursorPresence {
            replica: 1,
            name: node_name.to_string(),
            cursor: 0,
            selection_end: 0,
            color_rgb: 0x38bdf8,
            updated_at: now,
        });
        presence.update(CursorPresence {
            replica: 2,
            name: "xirtus".to_string(),
            cursor: 42,
            selection_end: 42,
            color_rgb: 0xa855f7,
            updated_at: now,
        });

        let blobs_have = blobs
            .as_ref()
            .and_then(|lock| lock.read().ok().map(|s| format_blobs_have(&s)))
            .unwrap_or_default();

        let mut mem = MemNamespace::new();
        // Existing core node dashboard & telemetry
        mem.insert("/ui/index", build_dashboard_ui(node_name));
        mem.insert("/telemetry/summary", b"initializing...".to_vec());
        mem.insert("/telemetry/cpu", b"0.0%".to_vec());
        mem.insert("/telemetry/mem", b"0 MiB".to_vec());
        mem.insert("/telemetry/uptime", b"0s".to_vec());
        mem.insert(
            "/telemetry/stream",
            format!("[boot] lugosid node '{node_name}' online").into_bytes(),
        );
        mem.insert("/gpu0/temp", b"42.0C".to_vec());
        mem.insert(
            "/gpu0/metrics",
            b"gpu=initializing backend=probing".to_vec(),
        );
        mem.insert("/gpu0/info", b"gpu=initializing backend=probing".to_vec());
        mem.insert("/gpu0/queue", b"idle (0 jobs)".to_vec());
        mem.insert("/actions/ping", b"ready".to_vec());
        mem.insert("/actions/benchmark", b"ready".to_vec());
        mem.insert("/actions/infer", b"".to_vec());
        mem.insert("/actions/infer/out", b"ready".to_vec());
        mem.insert("/actions/wasm", b"".to_vec());
        mem.insert("/actions/wasm/out", b"ready".to_vec());
        mem.insert("/blobs/list", blobs_list.into_bytes());
        mem.insert("/blobs/have", blobs_have.into_bytes());
        mem.insert("/blobs/put", b"ready".to_vec());
        mem.insert("/blobs/last_put", Vec::new());
        mem.insert("/blobs/kintsugi_shader.wasm", build_kintsugi_shader_wasm());
        mem.insert("/net/peers", mounted_peers.join("\n").into_bytes());
        mem.insert("/net/gossip", Vec::new());
        mem.insert("/sys/revoke", b"0 revoked".to_vec());
        mem.insert(
            "/sys/stats",
            format_sys_stats(SessionStats::default(), 0, mounted_peers.len()).into_bytes(),
        );
        mem.insert("/_ls", Vec::new());

        // Flagship App 1: Metaspace (xp://local/metaspace/xirtus)
        mem.insert(
            "/metaspace/xirtus/ui/index",
            build_metaspace_ui(node_name, seeded),
        );
        mem.insert(
            "/metaspace/xirtus/presence",
            format!(
                "xirtus@origin (#a855f7) | {node_name}@gateway (#38bdf8) | gpu0@mesh (#22c55e)"
            )
            .into_bytes(),
        );
        mem.insert(
            "/metaspace/xirtus/scene",
            b"scene=xirtus-lobby entities=4 camera=(0,2.4,6.0) shader=webgpu-pbr fps=120".to_vec(),
        );

        // Flagship App 2: P2P Drive (xp://local/drive)
        mem.insert("/drive/ui/index", build_drive_ui(node_name));
        mem.insert("/actions/drive_share", b"ready".to_vec());
        mem.insert("/actions/drive_share/out", b"ready".to_vec());

        // Flagship App 3: Live Collaborative Docs (xp://local/docs/manifesto)
        mem.insert("/docs/manifesto/ui/index", build_docs_ui(node_name));
        mem.insert("/docs/manifesto/ops", Vec::new());
        mem.insert("/actions/doc_snapshot", b"ready".to_vec());
        mem.insert("/actions/doc_snapshot/out", b"ready".to_vec());

        // Flagship App 4: First-Class hash:// WASM Applet (xp://local/apps/wasm)
        mem.insert("/apps/wasm/ui/index", build_wasm_applet_ui(seeded));

        let mut state = Self {
            node_name: node_name.to_string(),
            mem,
            drive,
            doc,
            presence,
            signing_key,
            noise_pubkey: [0u8; 32],
            udp_addr: SocketAddr::from(([127, 0, 0, 1], 7978)),
            ws_port: 7979,
            gossip_peers: BTreeMap::new(),
            ollama_url: None,
            owner_drive_cap,
            blobs,
            revocations,
            mounted_peers,
            ping_count: 0,
            infer_count: 0,
            stream_lines: vec![format!("[boot] lugosid node '{node_name}' online")],
        };
        state.sync_doc_views();
        state.refresh_ls();
        state
    }

    fn encode_gossip_table(&self) -> Vec<u8> {
        let now = now_unix_secs();
        let self_beacon = PeerBeacon::new_signed(
            &self.node_name,
            &self.signing_key,
            self.noise_pubkey,
            self.udp_addr.port(),
            self.ws_port,
            now,
        );
        let self_entry = PeerEntry {
            beacon: self_beacon,
            addr: self.udp_addr,
        };
        let mut entries = Vec::with_capacity(1 + self.gossip_peers.len());
        entries.push(self_entry);
        let self_id = self.signing_key.verifying_key().to_bytes();
        for (peer_id, entry) in &self.gossip_peers {
            if *peer_id != self_id {
                entries.push(entry.clone());
            }
        }
        encode_peer_table(&entries)
    }

    fn sync_doc_views(&mut self) {
        let text = self.doc.to_string();
        let snap_uri = format_hash_uri(&self.doc.snapshot_hash());
        let now = now_unix_secs();
        let active = self.presence.active(now, 3600);
        let presence_line = if active.is_empty() {
            "no active editors".to_string()
        } else {
            active
                .into_iter()
                .map(|c| {
                    format!(
                        "{}@{} (#{:06x})",
                        c.name,
                        c.cursor,
                        c.color_rgb & 0x00ff_ffff
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };

        self.mem.insert("/docs/manifesto/text", text.into_bytes());
        self.mem
            .insert("/docs/manifesto/snapshot", snap_uri.into_bytes());
        self.mem
            .insert("/docs/manifesto/presence", presence_line.into_bytes());
    }

    fn drive_listing_text(&self) -> String {
        self.drive
            .manifest()
            .entries
            .values()
            .map(|e| format!("/drive{}\t{}B\t{}", e.path, e.size, e.mime))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn all_paths(&self, prefix: &str) -> Vec<String> {
        let norm_prefix = normalize_simple(prefix);
        let mut paths = self.mem.list(&norm_prefix);
        for dpath in self.drive.list("/") {
            let full = format!("/drive{dpath}");
            if path_matches_prefix(&full, &norm_prefix) {
                paths.push(full);
            }
        }
        for peer in &self.mounted_peers {
            let full = format!("/net/{peer}");
            if path_matches_prefix(&full, &norm_prefix) {
                paths.push(full);
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    fn refresh_ls(&mut self) {
        let paths = self.all_paths("/");
        let listing = paths.join("\n");
        self.mem.insert("/_ls", listing.into_bytes());
    }

    fn push_stream_event(&mut self, line: String) {
        self.stream_lines.push(line);
        if self.stream_lines.len() > 16 {
            let drain = self.stream_lines.len() - 16;
            self.stream_lines.drain(0..drain);
        }
        let body = self.stream_lines.join("\n");
        self.mem.insert("/telemetry/stream", body.into_bytes());
    }
}

/// Thread-safe handle implementing [`sxp_ns::Namespace`] over the live node state.
#[derive(Clone)]
struct SharedNamespace {
    inner: Arc<RwLock<NodeState>>,
}

impl Namespace for SharedNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let state = self.inner.read().map_err(|_| NsError::NotFound)?;
        let norm = normalize_simple(path);

        if norm == "/net/gossip" {
            let bytes = state.encode_gossip_table();
            if offset >= bytes.len() {
                return Ok(Vec::new());
            }
            let end = offset.saturating_add(max_len).min(bytes.len());
            return Ok(bytes[offset..end].to_vec());
        }

        if norm == "/drive" {
            let bytes = state.drive_listing_text().into_bytes();
            if offset >= bytes.len() {
                return Ok(Vec::new());
            }
            let end = offset.saturating_add(max_len).min(bytes.len());
            return Ok(bytes[offset..end].to_vec());
        }

        if norm != "/drive/ui/index" {
            if let Some(sub) = norm.strip_prefix("/drive/") {
                let sub_path = format!("/{sub}");
                return state.drive.read(&sub_path, offset, max_len);
            }
        }

        state.mem.read(&norm, offset, max_len)
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let norm = normalize_simple(path);

        if norm == "/actions/infer" {
            let (written, count, ollama_url) = {
                let mut state = self.inner.write().map_err(|_| NsError::ReadOnly)?;
                let written = state.mem.write(&norm, data)?;
                state.infer_count += 1;
                (written, state.infer_count, state.ollama_url.clone())
            };
            let prompt = String::from_utf8_lossy(data).trim().to_string();
            let ollama_reply = if !prompt.is_empty() {
                ollama_url
                    .as_deref()
                    .and_then(|url| try_ollama_infer(url, &prompt))
            } else {
                None
            };
            let out = match ollama_reply {
                Some(reply) => format!("ollama#{count}: {reply}"),
                None => format!(
                    "infer#{count}: processed {} bytes (\"{}\")",
                    data.len(),
                    if prompt.is_empty() {
                        "<empty>"
                    } else {
                        &prompt
                    }
                ),
            };
            if let Ok(mut state) = self.inner.write() {
                state
                    .mem
                    .insert("/actions/infer/out", out.as_bytes().to_vec());
                state.mem.insert(
                    "/gpu0/queue",
                    format!("completed ({count} total jobs)").into_bytes(),
                );
                state.push_stream_event(format!("[infer] {out}"));
            }
            return Ok(written);
        }

        if norm == "/actions/wasm" {
            let (written, blobs_opt) = {
                let mut state = self.inner.write().map_err(|_| NsError::ReadOnly)?;
                let written = state.mem.write(&norm, data)?;
                (written, state.blobs.clone())
            };
            let raw = String::from_utf8_lossy(data).trim().to_string();
            let mut parts = raw.split_whitespace();
            let out = match parts.next() {
                None => {
                    "error | invalid_uri | expected hash://blake3:<64-hex> [arg_i32]".to_string()
                }
                Some(uri_str) => match parse_hash_uri(uri_str) {
                    None => format!(
                        "error | invalid_uri | expected hash://blake3:<64-hex> (got '{uri_str}')"
                    ),
                    Some(digest) => {
                        let short = &encode_hex(&digest)[..16];
                        let parsed_arg = match parts.next() {
                            None => Ok(0i32),
                            Some(arg_str) => arg_str.parse::<i32>().map_err(|_| arg_str),
                        };
                        match parsed_arg {
                            Err(bad) => {
                                format!("error | invalid_arg | hash={short} | bad i32 '{bad}'")
                            }
                            Ok(arg) => {
                                let blob_bytes = blobs_opt.as_ref().and_then(|lock| {
                                    lock.read().ok().and_then(|store| store.get(&digest).ok())
                                });
                                match blob_bytes {
                                    None => format!("error | not_found | hash={short}"),
                                    Some(wasm_bytes) => match run_edge_wasm(
                                        &wasm_bytes,
                                        Some(uri_str),
                                        arg,
                                        DEFAULT_EDGE_FUEL_LIMIT,
                                    ) {
                                        Ok(res) => format!(
                                            "ok | hash={short} | result={} | fuel_used={}",
                                            res.result, res.fuel_used
                                        ),
                                        Err(WasmError::FuelExhausted) => format!(
                                            "error | fuel_exhausted | hash={short} | limit={DEFAULT_EDGE_FUEL_LIMIT}"
                                        ),
                                        Err(e) => {
                                            format!("error | wasm_error | hash={short} | {e}")
                                        }
                                    },
                                }
                            }
                        }
                    }
                },
            };
            if let Ok(mut state) = self.inner.write() {
                state
                    .mem
                    .insert("/actions/wasm/out", out.as_bytes().to_vec());
                state.push_stream_event(format!("[wasm] {out}"));
            }
            return Ok(written);
        }

        let mut state = self.inner.write().map_err(|_| NsError::ReadOnly)?;

        if norm == "/sys/revoke" {
            let sig = parse_revocation_signature(data).ok_or(NsError::InvalidBody)?;
            state.revocations.revoke(sig);
            let count = state.revocations.len();
            state
                .mem
                .insert("/sys/revoke", format!("{count} revoked").into_bytes());
            state.push_stream_event(format!(
                "[cap] revoked token sig {}..",
                &encode_hex(&sig)[..16]
            ));
            return Ok(data.len());
        }

        if norm == "/blobs/put" {
            let uri = if let Some(ref store_lock) = state.blobs {
                let mut store = store_lock.write().map_err(|_| NsError::ReadOnly)?;
                let meta = store.put(data).map_err(|_| NsError::ReadOnly)?;
                let uri = format_hash_uri(&meta.root_hash);
                let updated_list = format_blobs_list(&store);
                let updated_have = format_blobs_have(&store);
                drop(store);
                state.mem.insert("/blobs/list", updated_list.into_bytes());
                state.mem.insert("/blobs/have", updated_have.into_bytes());
                state.push_stream_event(format!(
                    "[blob] stored {uri} ({}B, {} chunks)",
                    meta.total_len, meta.chunk_count
                ));
                uri
            } else {
                let digest = *blake3::hash(data).as_bytes();
                let uri = format_hash_uri(&digest);
                state.push_stream_event(format!("[blob] hashed {uri} ({}B)", data.len()));
                uri
            };
            state.mem.insert("/blobs/last_put", uri.as_bytes().to_vec());
            state.mem.insert("/blobs/put", uri.into_bytes());
            return Ok(data.len());
        }

        if norm != "/drive/ui/index" {
            if let Some(sub) = norm.strip_prefix("/drive/") {
                let sub_path = format!("/{sub}");
                let written = state.drive.write(&sub_path, data)?;
                state.refresh_ls();
                state.push_stream_event(format!("[drive] wrote {} ({written}B)", norm));
                return Ok(written);
            }
        }

        let written = state.mem.write(&norm, data)?;

        match norm.as_str() {
            "/actions/ping" => {
                state.ping_count += 1;
                let count = state.ping_count;
                let ts = now_unix_secs();
                let msg = format!("pong #{count} @ {ts}");
                state
                    .mem
                    .insert("/actions/infer/out", msg.as_bytes().to_vec());
                state.push_stream_event(format!("[action] /actions/ping -> {msg}"));
            }
            "/actions/benchmark" => {
                let start = Instant::now();
                let sample = vec![0x5Au8; 1024 * 1024];
                let digest = blake3::hash(&sample);
                let elapsed = start.elapsed();
                let ms = elapsed.as_secs_f64() * 1000.0;
                let mb_s = if elapsed.as_secs_f64() > 0.0 {
                    1.0 / elapsed.as_secs_f64()
                } else {
                    0.0
                };
                let msg = format!(
                    "blake3 1MiB in {ms:.2}ms ({mb_s:.0} MiB/s) digest={}..",
                    &digest.to_hex()[..16]
                );
                state
                    .mem
                    .insert("/actions/infer/out", msg.as_bytes().to_vec());
                state.push_stream_event(format!("[bench] {msg}"));
            }
            "/actions/drive_share" => {
                let raw = String::from_utf8_lossy(data).trim().to_string();
                let folder_prefix = if raw.is_empty() || raw == "1" {
                    "/drive".to_string()
                } else {
                    let norm_req = normalize_simple(&raw);
                    if norm_req == "/drive" || norm_req.starts_with("/drive/") {
                        norm_req
                    } else {
                        format!("/drive{norm_req}")
                    }
                };
                let expires_at = now_unix_secs().saturating_add(3600);
                match mint_share_cap(
                    &state.owner_drive_cap,
                    &state.signing_key,
                    &folder_prefix,
                    Rights::READ,
                    expires_at,
                ) {
                    Ok(cap) => {
                        let uri = format_cap_uri(&state.node_name, &cap);
                        state
                            .mem
                            .insert("/actions/drive_share/out", uri.as_bytes().to_vec());
                        state.push_stream_event(format!(
                            "[drive] minted cap:// share for {folder_prefix}"
                        ));
                    }
                    Err(e) => {
                        let err_msg = format!("error: failed to mint share cap ({e:?})");
                        state
                            .mem
                            .insert("/actions/drive_share/out", err_msg.as_bytes().to_vec());
                    }
                }
            }
            "/docs/manifesto/ops" => {
                if data.len() >= 4 && &data[0..4] == b"SXCR" {
                    if let Ok(delta) = CrdtDelta::decode(data) {
                        let text_ops_len = delta.text_ops.len();
                        let cursors_len = delta.cursors.len();
                        for op in delta.text_ops {
                            state.doc.apply(op);
                        }
                        for cursor in delta.cursors {
                            state.presence.update(cursor);
                        }
                        state.sync_doc_views();
                        state.push_stream_event(format!(
                            "[crdt] applied SXCR delta ({text_ops_len} text ops, {cursors_len} cursors)"
                        ));
                    }
                } else if let Ok(text) = std::str::from_utf8(data) {
                    if let Some(replacement) = text.strip_prefix("replace:") {
                        while state.doc.delete_at(0).is_some() {}
                        state.doc.insert_str_at(0, replacement);
                        state.sync_doc_views();
                        state.push_stream_event(format!(
                            "[crdt] replaced /docs/manifesto/text ({} bytes)",
                            replacement.len()
                        ));
                    } else if !text.is_empty() {
                        state.doc.insert_str_at(usize::MAX, text);
                        state.sync_doc_views();
                        state.push_stream_event(format!(
                            "[crdt] appended {} bytes to /docs/manifesto/text",
                            text.len()
                        ));
                    }
                }
            }
            "/actions/doc_snapshot" => {
                state.sync_doc_views();
                let snap_uri = format_hash_uri(&state.doc.snapshot_hash());
                state
                    .mem
                    .insert("/actions/doc_snapshot/out", snap_uri.as_bytes().to_vec());
                state.push_stream_event(format!("[crdt] committed snapshot {snap_uri}"));
            }
            _ => {
                state.refresh_ls();
            }
        }

        Ok(written)
    }

    fn exists(&self, path: &str) -> bool {
        let Ok(state) = self.inner.read() else {
            return false;
        };
        let norm = normalize_simple(path);
        if norm == "/drive" {
            return true;
        }
        if norm != "/drive/ui/index" {
            if let Some(sub) = norm.strip_prefix("/drive/") {
                return state.drive.exists(&format!("/{sub}"));
            }
        }
        state.mem.exists(&norm)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        self.inner
            .read()
            .map(|s| s.all_paths(prefix))
            .unwrap_or_default()
    }
}

/// [`BlobProvider`] backed by both [`DiskBlobStore`] and the live [`DriveMount`].
struct CombinedBlobProvider {
    store: Arc<RwLock<DiskBlobStore>>,
    ns: SharedNamespace,
}

impl BlobProvider for CombinedBlobProvider {
    fn get_chunk(&self, digest: &[u8; 32], chunk_index: u32) -> Option<(u32, Vec<u8>)> {
        if let Ok(store) = self.store.read() {
            if let Ok(chunk) = store.get_chunk(digest, chunk_index) {
                return Some((chunk.total_chunks, chunk.data));
            }
        }
        let state = self.ns.inner.read().ok()?;
        state.drive.get_chunk(digest, chunk_index)
    }
}

/// Streaming chunked [`BlobWriter`] for [`Opcode::HashPut`] backed by
/// [`DiskBlobStore`] and in-flight [`BlobAssembler`]s.
///
/// Accepts 64 KiB chunks (even out-of-order), verifies the full BLAKE3 digest
/// once all chunks arrive, persists to disk, and updates `/blobs/list` and
/// `/blobs/last_put`.
#[derive(Clone)]
struct StreamingDiskBlobWriter {
    store: Arc<RwLock<DiskBlobStore>>,
    assemblers: Arc<Mutex<HashMap<[u8; 32], BlobAssembler>>>,
    ns: SharedNamespace,
}

impl StreamingDiskBlobWriter {
    fn new(store: Arc<RwLock<DiskBlobStore>>, ns: SharedNamespace) -> Self {
        Self {
            store,
            assemblers: Arc::new(Mutex::new(HashMap::new())),
            ns,
        }
    }

    fn commit_assembled(&self, assembled: &[u8]) -> Result<(), NsError> {
        let (meta, updated_list, updated_have) = {
            let mut store = self.store.write().map_err(|_| NsError::ReadOnly)?;
            let meta = store.put(assembled).map_err(|_| NsError::ReadOnly)?;
            let updated_list = format_blobs_list(&store);
            let updated_have = format_blobs_have(&store);
            (meta, updated_list, updated_have)
        };
        let uri = format_hash_uri(&meta.root_hash);
        if let Ok(mut state) = self.ns.inner.write() {
            state.mem.insert("/blobs/list", updated_list.into_bytes());
            state.mem.insert("/blobs/have", updated_have.into_bytes());
            state.mem.insert("/blobs/last_put", uri.as_bytes().to_vec());
            state.mem.insert("/blobs/put", uri.as_bytes().to_vec());
            state.push_stream_event(format!(
                "[blob] streamed {uri} ({}B, {} chunks)",
                meta.total_len, meta.chunk_count
            ));
        }
        Ok(())
    }
}

impl BlobWriter for StreamingDiskBlobWriter {
    fn put_chunk(
        &self,
        digest: &[u8; 32],
        chunk_index: u32,
        total_chunks: u32,
        data: &[u8],
    ) -> Result<bool, NsError> {
        if total_chunks == 0 {
            if chunk_index != 0 || !data.is_empty() || !verify_blob(digest, &[]) {
                return Err(NsError::InvalidBody);
            }
            self.commit_assembled(&[])?;
            return Ok(true);
        }

        let completed_assembler = {
            let mut map = self.assemblers.lock().map_err(|_| NsError::ReadOnly)?;
            let assembler = map
                .entry(*digest)
                .or_insert_with(|| BlobAssembler::new(*digest, total_chunks));
            let chunk = Chunk {
                root_hash: *digest,
                index: chunk_index,
                total_chunks,
                data: data.to_vec(),
            };
            if assembler.push_chunk(chunk).is_err() {
                return Err(NsError::InvalidBody);
            }
            if assembler.is_complete() {
                map.remove(digest)
            } else {
                None
            }
        };

        if let Some(assembler) = completed_assembler {
            let assembled = assembler
                .finalize(digest)
                .map_err(|_| NsError::InvalidBody)?;
            self.commit_assembled(&assembled)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Real Ed25519 [`CapSigner`] wired onto every `lugosid` [`Session`] so
/// `Opcode::CapGrant` mints genuinely signed 208-byte `CapToken`s.
struct Ed25519CapSigner {
    signing_key: SigningKey,
}

impl CapSigner for Ed25519CapSigner {
    fn sign(&self, token: &mut CapToken) {
        token.sign(&self.signing_key);
    }
}

enum RemoteOp {
    Read {
        path: String,
        offset: usize,
        max_len: usize,
        reply: mpsc::SyncSender<Result<Vec<u8>, NsError>>,
    },
    Write {
        path: String,
        data: Vec<u8>,
        reply: mpsc::SyncSender<Result<usize, NsError>>,
    },
    Exists {
        path: String,
        reply: mpsc::SyncSender<bool>,
    },
}

/// Transparent Plan 9 remote peer namespace backed by encrypted UDP + `Noise_IK`.
///
/// Runs a dedicated background thread with its own lightweight Tokio runtime so
/// synchronous [`Namespace`] trait methods never panic inside an outer Tokio runtime.
#[derive(Clone)]
struct RemotePeerNamespace {
    tx: mpsc::Sender<RemoteOp>,
}

impl RemotePeerNamespace {
    fn new(spec: &MountSpec) -> Self {
        let addr = spec.addr;
        let pubkey = spec.pubkey;
        let thread_name = format!("sxp-mount-{}", spec.name);
        let (tx, rx) = mpsc::channel::<RemoteOp>();

        let _ = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let mut client: Option<SxpUdpClient> = None;
                let mut seq: u64 = 1;

                while let Ok(op) = rx.recv() {
                    seq = seq.wrapping_add(1);
                    match op {
                        RemoteOp::Read {
                            path,
                            offset,
                            max_len,
                            reply,
                        } => {
                            let res = rt.block_on(remote_read(
                                &mut client,
                                addr,
                                pubkey,
                                seq,
                                &path,
                                offset,
                                max_len,
                            ));
                            let _ = reply.send(res);
                        }
                        RemoteOp::Write { path, data, reply } => {
                            let res = rt.block_on(remote_write(
                                &mut client,
                                addr,
                                pubkey,
                                seq,
                                &path,
                                &data,
                            ));
                            let _ = reply.send(res);
                        }
                        RemoteOp::Exists { path, reply } => {
                            let res =
                                rt.block_on(remote_exists(&mut client, addr, pubkey, seq, &path));
                            let _ = reply.send(res);
                        }
                    }
                }
            });

        Self { tx }
    }
}

fn wire_status_to_ns_error(status: Status) -> NsError {
    match status {
        Status::NotFound => NsError::NotFound,
        Status::PermissionDenied | Status::CapExpired | Status::PkuViolation => {
            NsError::PermissionDenied
        }
        Status::InvalidFid => NsError::InvalidFid,
        Status::InvalidFrame => NsError::InvalidBody,
        _ => NsError::NotFound,
    }
}

fn maybe_decompress_frame(frame: Vec<u8>) -> Result<Vec<u8>, NsError> {
    if frame.len() >= FRAME_HEADER_LEN && (frame[5] & flags::COMPRESSED) != 0 {
        let mut out = vec![0u8; MAX_RESP_BUF];
        let n = sxp_wire::decompress_frame_payload(&frame, &mut out)
            .map_err(|_| NsError::InvalidBody)?;
        out.truncate(n);
        Ok(out)
    } else {
        Ok(frame)
    }
}

async fn send_remote_frame(
    client: &mut Option<SxpUdpClient>,
    addr: SocketAddr,
    pubkey: [u8; 32],
    req: &[u8],
) -> Result<Vec<u8>, NsError> {
    if client.is_none() {
        let conn = SxpUdpClient::connect(addr, pubkey)
            .await
            .map_err(|_| NsError::NotFound)?;
        *client = Some(conn);
    }

    if let Some(ref mut c) = client {
        if let Ok(resp) = c.send_frame(req).await {
            return maybe_decompress_frame(resp);
        }
    }

    // Reconnect once if the remote peer restarted or rotated its session.
    *client = None;
    let conn = SxpUdpClient::connect(addr, pubkey)
        .await
        .map_err(|_| NsError::NotFound)?;
    let resp = conn.send_frame(req).await.map_err(|_| NsError::NotFound)?;
    *client = Some(conn);
    maybe_decompress_frame(resp)
}

async fn remote_read(
    client: &mut Option<SxpUdpClient>,
    addr: SocketAddr,
    pubkey: [u8; 32],
    seq: u64,
    path: &str,
    offset: usize,
    max_len: usize,
) -> Result<Vec<u8>, NsError> {
    let norm = normalize_simple(path);
    let target = if norm == "/" { "/_ls" } else { norm.as_str() };

    let mut req_buf = vec![0u8; 256 + target.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(|_| NsError::InvalidBody)?;

    let mut walk_buf = vec![0u8; 4 + target.len()];
    let walk_len = WalkReq {
        new_fid: 1,
        path: target,
    }
    .encode(&mut walk_buf)
    .map_err(|_| NsError::InvalidBody)?;

    let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
    ReadReq {
        offset: u32::try_from(offset).unwrap_or(u32::MAX),
        max_len: u32::try_from(max_len).unwrap_or(65536),
    }
    .encode(&mut read_buf)
    .map_err(|_| NsError::InvalidBody)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(|_| NsError::InvalidBody)?
        .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
        .map_err(|_| NsError::InvalidBody)?
        .push_op(Opcode::Clunk, 1, Status::Ok, &[])
        .map_err(|_| NsError::InvalidBody)?;
    let req_len = w.finish().map_err(|_| NsError::InvalidBody)?;

    let resp_bytes = send_remote_frame(client, addr, pubkey, &req_buf[..req_len]).await?;
    let view = FrameView::parse_and_validate(&resp_bytes).map_err(|_| NsError::InvalidBody)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err(NsError::InvalidBody);
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(wire_status_to_ns_error(walk_status));
    }
    let read_status = Status::from_u16(ops[1].header.status);
    if read_status != Status::Ok {
        return Err(wire_status_to_ns_error(read_status));
    }
    Ok(ops[1].body.to_vec())
}

async fn remote_write(
    client: &mut Option<SxpUdpClient>,
    addr: SocketAddr,
    pubkey: [u8; 32],
    seq: u64,
    path: &str,
    data: &[u8],
) -> Result<usize, NsError> {
    let norm = normalize_simple(path);
    let mut req_buf = vec![0u8; 256 + norm.len() + data.len()];
    let mut w = FrameWriter::new(&mut req_buf, 1, seq, 0, 0).map_err(|_| NsError::InvalidBody)?;

    let mut walk_buf = vec![0u8; 4 + norm.len()];
    let walk_len = WalkReq {
        new_fid: 1,
        path: &norm,
    }
    .encode(&mut walk_buf)
    .map_err(|_| NsError::InvalidBody)?;

    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .map_err(|_| NsError::InvalidBody)?
        .push_op(Opcode::Write, 1, Status::Ok, data)
        .map_err(|_| NsError::InvalidBody)?
        .push_op(Opcode::Clunk, 1, Status::Ok, &[])
        .map_err(|_| NsError::InvalidBody)?;
    let req_len = w.finish().map_err(|_| NsError::InvalidBody)?;

    let resp_bytes = send_remote_frame(client, addr, pubkey, &req_buf[..req_len]).await?;
    let view = FrameView::parse_and_validate(&resp_bytes).map_err(|_| NsError::InvalidBody)?;
    let ops: Vec<_> = view.ops().collect();
    if ops.len() < 2 {
        return Err(NsError::InvalidBody);
    }
    let walk_status = Status::from_u16(ops[0].header.status);
    if walk_status != Status::Ok {
        return Err(wire_status_to_ns_error(walk_status));
    }
    let write_status = Status::from_u16(ops[1].header.status);
    if write_status != Status::Ok {
        return Err(wire_status_to_ns_error(write_status));
    }
    if ops[1].body.len() == 4 {
        Ok(u32::from_le_bytes([
            ops[1].body[0],
            ops[1].body[1],
            ops[1].body[2],
            ops[1].body[3],
        ]) as usize)
    } else {
        Ok(data.len())
    }
}

async fn remote_exists(
    client: &mut Option<SxpUdpClient>,
    addr: SocketAddr,
    pubkey: [u8; 32],
    seq: u64,
    path: &str,
) -> bool {
    let norm = normalize_simple(path);
    if norm == "/" {
        return true;
    }

    let mut req_buf = vec![0u8; 128 + norm.len()];
    let Ok(mut w) = FrameWriter::new(&mut req_buf, 1, seq, 0, 0) else {
        return false;
    };
    let mut walk_buf = vec![0u8; 4 + norm.len()];
    let Ok(walk_len) = (WalkReq {
        new_fid: 1,
        path: &norm,
    })
    .encode(&mut walk_buf) else {
        return false;
    };
    if w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
        .is_err()
        || w.push_op(Opcode::Clunk, 1, Status::Ok, &[]).is_err()
    {
        return false;
    }
    let Ok(req_len) = w.finish() else {
        return false;
    };

    let Ok(resp_bytes) = send_remote_frame(client, addr, pubkey, &req_buf[..req_len]).await else {
        return false;
    };
    let Ok(view) = FrameView::parse_and_validate(&resp_bytes) else {
        return false;
    };
    view.ops()
        .next()
        .is_some_and(|op| Status::from_u16(op.header.status) == Status::Ok)
}

impl Namespace for RemotePeerNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(RemoteOp::Read {
                path: path.to_string(),
                offset,
                max_len,
                reply,
            })
            .map_err(|_| NsError::NotFound)?;
        rx.recv().map_err(|_| NsError::NotFound)?
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(RemoteOp::Write {
                path: path.to_string(),
                data: data.to_vec(),
                reply,
            })
            .map_err(|_| NsError::NotFound)?;
        rx.recv().map_err(|_| NsError::NotFound)?
    }

    fn exists(&self, path: &str) -> bool {
        let (reply, rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(RemoteOp::Exists {
                path: path.to_string(),
                reply,
            })
            .is_err()
        {
            return false;
        }
        rx.recv().unwrap_or(false)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        let norm = normalize_simple(prefix);
        let Ok(bytes) = self.read("/_ls", 0, 65536) else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&bytes);
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && path_matches_prefix(line, &norm))
            .map(ToString::to_string)
            .collect()
    }
}

/// Shared dynamic registry of mounted remote peers keyed by peer name.
type PeerMountRegistry = Arc<RwLock<BTreeMap<String, (MountSpec, RemotePeerNamespace)>>>;

const MAX_DIR_LIST_ENTRIES: usize = 2_000;
const MAX_UI_INDEX_ENTRIES: usize = 200;
const SKIP_DIR_NAMES: &[&str] = &[".git", "node_modules", "target"];

fn format_human_size(bytes: u64) -> String {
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

fn infer_mime_for_file(path: &Path, header: &[u8]) -> MimeType {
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
            | "yaml" | "yml" | "xml" | "svg" | "csv" | "sh" | "py" | "c" | "h" | "cpp" | "go"
            | "log" => return MimeType::Utf8,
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

/// Read-only filesystem directory mounted into an SXP namespace with strict traversal
/// protection, constant-RAM byte-range reads, streaming BLAKE3 ETags, and an
/// auto-generated binary `SXUI` directory index.
#[derive(Clone)]
struct ReadOnlyDirNamespace {
    root: PathBuf,
    mount_prefix: String,
    link_prefix: String,
}

impl ReadOnlyDirNamespace {
    fn new(root_dir: &Path, mount_prefix: &str, link_prefix: &str) -> Result<Self, String> {
        let root = fs::canonicalize(root_dir).map_err(|e| {
            format!(
                "failed to canonicalize serve-dir '{}': {e}",
                root_dir.display()
            )
        })?;
        if !root.is_dir() {
            return Err(format!("serve-dir '{}' is not a directory", root.display()));
        }
        let clean_mount = {
            let trimmed = mount_prefix.trim_matches('/');
            if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            }
        };
        let clean_link = link_prefix.trim_end_matches('/').to_string();
        Ok(Self {
            root,
            mount_prefix: clean_mount,
            link_prefix: clean_link,
        })
    }

    fn has_traversal(path: &str) -> bool {
        path.contains('\0') || path.contains('\\') || path.split('/').any(|seg| seg == "..")
    }

    fn mount_root_path(&self) -> String {
        if self.mount_prefix.is_empty() {
            "/".to_string()
        } else {
            self.mount_prefix.clone()
        }
    }

    fn full_path_for_rel(&self, rel: &str) -> String {
        let clean = rel.trim_start_matches('/');
        if self.mount_prefix.is_empty() {
            format!("/{clean}")
        } else if clean.is_empty() {
            self.mount_prefix.clone()
        } else {
            format!("{}/{clean}", self.mount_prefix)
        }
    }

    fn strip_mount<'a>(&self, norm_path: &'a str) -> Option<&'a str> {
        if self.mount_prefix.is_empty() {
            Some(norm_path.trim_start_matches('/'))
        } else if norm_path == self.mount_prefix {
            Some("")
        } else {
            norm_path
                .strip_prefix(&self.mount_prefix)
                .and_then(|rest| rest.strip_prefix('/'))
        }
    }

    fn resolve_file(&self, raw_path: &str) -> Result<PathBuf, NsError> {
        if Self::has_traversal(raw_path) {
            return Err(NsError::PermissionDenied);
        }
        let norm = normalize_simple(raw_path);
        let rel = self.strip_mount(&norm).ok_or(NsError::NotFound)?;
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(NsError::NotFound),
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
            if results.len() >= MAX_DIR_LIST_ENTRIES {
                break;
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<_> = read_dir.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());

            for entry in entries {
                if results.len() >= MAX_DIR_LIST_ENTRIES {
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
                    if SKIP_DIR_NAMES.contains(&name_str.as_ref()) {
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
            .unwrap_or("site");

        let mut ui = UiBuilder::new();
        let root = ui.add(
            NO_NODE,
            UiKind::StackV,
            style::FILL,
            &format!("X9 Directory :: {dir_label}"),
            "",
            0,
        );
        ui.add(
            root,
            UiKind::Text,
            style::MONO,
            &format!("{} file(s) • read-only X9 directory mount", files.len()),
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
        for (rel, size) in files.iter().take(MAX_UI_INDEX_ENTRIES) {
            let label = format!("{rel}  ({})", format_human_size(*size));
            let binding = format!("{}/{rel}", self.link_prefix);
            ui.add(
                list,
                UiKind::Link,
                style::BORDER | style::MONO,
                &label,
                &binding,
                0,
            );
        }
        if files.len() > MAX_UI_INDEX_ENTRIES {
            ui.add(
                root,
                UiKind::Text,
                style::MONO,
                &format!(
                    "... and {} more file(s) (see /_ls for complete index)",
                    files.len() - MAX_UI_INDEX_ENTRIES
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

impl Namespace for ReadOnlyDirNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        if Self::has_traversal(path) {
            return Err(NsError::PermissionDenied);
        }
        let norm = normalize_simple(path);
        let rel = self.strip_mount(&norm).ok_or(NsError::NotFound)?;

        if rel == "ui/index" {
            let ui_bytes = self.build_ui_index();
            return Ok(Self::slice_bytes(&ui_bytes, offset, max_len));
        }
        if rel.is_empty() || rel == "_ls" {
            let listing = self.list(&self.mount_root_path()).join("\n");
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
        let norm = normalize_simple(path);
        let Some(rel) = self.strip_mount(&norm) else {
            return false;
        };
        if rel.is_empty() || rel == "ui/index" || rel == "_ls" {
            return true;
        }
        self.resolve_file(path).is_ok()
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        if Self::has_traversal(prefix) {
            return Vec::new();
        }
        let norm_prefix = normalize_simple(prefix);
        let mut paths = Vec::new();
        let ui_path = self.full_path_for_rel("ui/index");
        if path_matches_prefix(&ui_path, &norm_prefix) {
            paths.push(ui_path);
        }
        for (rel, _) in self.walk_files_with_sizes() {
            let full = self.full_path_for_rel(&rel);
            if path_matches_prefix(&full, &norm_prefix) {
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
        let norm = normalize_simple(path);
        let rel = self.strip_mount(&norm).ok_or(NsError::NotFound)?;

        if rel == "ui/index" {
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
        if rel.is_empty() || rel == "_ls" {
            let bytes = self.list(&self.mount_root_path()).join("\n").into_bytes();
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
        let mime = infer_mime_for_file(&canon, &header[..header_len]);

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

/// Unified [`Namespace`] combining local node state, dynamically mounted
/// remote peers under `/net/<peer>`, and an optional read-only directory under `/site`
/// so newly discovered peers become reachable immediately across all active sessions
/// without restarting `lugosid`.
#[derive(Clone)]
struct DynamicNamespace {
    local: SharedNamespace,
    peers: PeerMountRegistry,
    serve_dir: Option<ReadOnlyDirNamespace>,
    share: Option<ShareDir>,
}

impl DynamicNamespace {
    fn new(local: SharedNamespace, peers: PeerMountRegistry) -> Self {
        Self {
            local,
            peers,
            serve_dir: None,
            share: None,
        }
    }

    fn with_share(mut self, share: Option<ShareDir>) -> Self {
        self.share = share;
        self
    }

    /// The share, if `path` is under /share and one is configured.
    fn share_for(&self, path: &str) -> Option<&ShareDir> {
        ShareDir::is_share_path(&normalize_simple(path))
            .then_some(self.share.as_ref())
            .flatten()
    }
    fn share_for_mut(&mut self, path: &str) -> Option<&mut ShareDir> {
        if ShareDir::is_share_path(&normalize_simple(path)) {
            self.share.as_mut()
        } else {
            None
        }
    }

    fn with_serve_dir(mut self, serve_dir: Option<ReadOnlyDirNamespace>) -> Self {
        self.serve_dir = serve_dir;
        self
    }

    fn is_site_path(norm_path: &str) -> bool {
        norm_path == "/site" || norm_path.starts_with("/site/")
    }

    fn resolve_peer(&self, norm_path: &str) -> Option<(String, RemotePeerNamespace, String)> {
        let after_net = norm_path.strip_prefix("/net/")?;
        let (peer_name, rel) = match after_net.split_once('/') {
            Some((name, rest)) => (name, format!("/{rest}")),
            None => (after_net, "/".to_string()),
        };
        let map = self.peers.read().ok()?;
        let (_, remote) = map.get(peer_name)?;
        Some((peer_name.to_string(), remote.clone(), rel))
    }
}

impl Namespace for DynamicNamespace {
    fn read(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, NsError> {
        if let Some(d) = self.share_for(path) {
            return d.read(path, offset, max_len);
        }
        let norm = normalize_simple(path);
        if Self::is_site_path(&norm) {
            if let Some(ref dir) = self.serve_dir {
                return dir.read(path, offset, max_len);
            }
        }
        if norm == "/_ls" {
            if let Some(ref dir) = self.serve_dir {
                let mut paths = self.local.list("/");
                paths.extend(dir.list("/site"));
                paths.sort();
                paths.dedup();
                let listing = paths.join("\n");
                return Ok(ReadOnlyDirNamespace::slice_bytes(
                    listing.as_bytes(),
                    offset,
                    max_len,
                ));
            }
        }
        if let Some((_, remote, rel)) = self.resolve_peer(&norm) {
            return remote.read(&rel, offset, max_len);
        }
        self.local.read(&norm, offset, max_len)
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<usize, NsError> {
        if let Some(d) = self.share_for_mut(path) {
            return d.write(path, data);
        }
        let norm = normalize_simple(path);
        if Self::is_site_path(&norm) {
            if let Some(ref mut dir) = self.serve_dir {
                return dir.write(path, data);
            }
        }
        if let Some((_, mut remote, rel)) = self.resolve_peer(&norm) {
            return remote.write(&rel, data);
        }
        self.local.write(&norm, data)
    }

    fn exists(&self, path: &str) -> bool {
        if let Some(d) = self.share_for(path) {
            return d.exists(path);
        }
        let norm = normalize_simple(path);
        if Self::is_site_path(&norm) {
            if let Some(ref dir) = self.serve_dir {
                return dir.exists(path);
            }
        }
        if let Some((_, remote, rel)) = self.resolve_peer(&norm) {
            return remote.exists(&rel);
        }
        self.local.exists(&norm)
    }

    fn list(&self, prefix: &str) -> Vec<String> {
        if let Some(d) = self.share_for(prefix) {
            return d.list(prefix);
        }
        let norm = normalize_simple(prefix);
        if Self::is_site_path(&norm) {
            if let Some(ref dir) = self.serve_dir {
                return dir.list(prefix);
            }
        }
        if let Some((peer_name, remote, rel)) = self.resolve_peer(&norm) {
            return remote
                .list(&rel)
                .into_iter()
                .map(|item| {
                    let clean = item.trim_start_matches('/');
                    if clean.is_empty() {
                        format!("/net/{peer_name}")
                    } else {
                        format!("/net/{peer_name}/{clean}")
                    }
                })
                .collect();
        }
        let mut paths = self.local.list(&norm);
        if norm == "/" {
            if let Some(ref dir) = self.serve_dir {
                paths.extend(dir.list("/site"));
                paths.sort();
                paths.dedup();
            }
        }
        paths
    }

    fn stat(&self, path: &str) -> Result<NodeStat, NsError> {
        if let Some(d) = self.share_for(path) {
            return d.stat(path);
        }
        let norm = normalize_simple(path);
        if Self::is_site_path(&norm) {
            if let Some(ref dir) = self.serve_dir {
                return dir.stat(path);
            }
        }
        if let Some((_, remote, rel)) = self.resolve_peer(&norm) {
            return remote.stat(&rel);
        }
        self.local.stat(&norm)
    }

    // Writable operations exist only under /share; everything else stays as it was.
    fn create(&mut self, path: &str, dir: bool) -> Result<(), NsError> {
        self.share_for_mut(path)
            .ok_or(NsError::Unsupported)?
            .create(path, dir)
    }
    fn unlink(&mut self, path: &str) -> Result<(), NsError> {
        self.share_for_mut(path)
            .ok_or(NsError::Unsupported)?
            .unlink(path)
    }
    fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), NsError> {
        if self.share_for(to).is_none() {
            return Err(NsError::Unsupported);
        }
        self.share_for_mut(from)
            .ok_or(NsError::Unsupported)?
            .rename(from, to, replace)
    }
    fn list_dir(&self, path: &str) -> Result<Vec<sxp_ns::DirListing>, NsError> {
        match self.share_for(path) {
            Some(d) => d.list_dir(path),
            None => {
                // Default derivation over this namespace's flat listing.
                let dir = normalize_simple(path);
                let mut out: BTreeMap<String, sxp_ns::DirListing> = BTreeMap::new();
                for full in self.list(&dir) {
                    let rest = if dir == "/" {
                        full.trim_start_matches('/')
                    } else {
                        match full.strip_prefix(dir.as_str()) {
                            Some(r) => r.trim_start_matches('/'),
                            None => continue,
                        }
                    };
                    let Some(name) = rest.split('/').next().filter(|n| !n.is_empty()) else {
                        continue;
                    };
                    let is_dir = rest.contains('/');
                    out.entry(name.to_string()).or_insert(sxp_ns::DirListing {
                        name: name.to_string(),
                        kind: if is_dir { 1 } else { 0 },
                        size: 0,
                        mtime: 0,
                    });
                }
                Ok(out.into_values().collect())
            }
        }
    }
    fn stage_len(&self, key: &str) -> Result<u64, NsError> {
        self.share
            .as_ref()
            .ok_or(NsError::Unsupported)?
            .stage_len(key)
    }
    fn stage_append(&mut self, key: &str, data: &[u8]) -> Result<u64, NsError> {
        self.share
            .as_mut()
            .ok_or(NsError::Unsupported)?
            .stage_append(key, data)
    }
    fn stage_read(&self, key: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, NsError> {
        self.share
            .as_ref()
            .ok_or(NsError::Unsupported)?
            .stage_read(key, offset, max_len)
    }
    fn stage_commit(&mut self, key: &str, path: &str, replace: bool) -> Result<(), NsError> {
        self.share_for_mut(path)
            .ok_or(NsError::Unsupported)?
            .stage_commit(key, path, replace)
    }
    fn stage_abort(&mut self, key: &str) -> Result<(), NsError> {
        self.share
            .as_mut()
            .ok_or(NsError::Unsupported)?
            .stage_abort(key)
    }
}

/// Mount (or update) a remote peer into the shared registry and update `/net/peers` and `/_ls`.
/// Returns `true` if a new mount or endpoint change was applied.
fn mount_remote_peer(peers: &PeerMountRegistry, ns: &SharedNamespace, spec: MountSpec) -> bool {
    if spec.name.is_empty()
        || spec.name.contains('/')
        || spec.name == "peers"
        || spec.name == "gossip"
    {
        return false;
    }

    if let Ok(map) = peers.read() {
        if let Some((existing, _)) = map.get(&spec.name) {
            if *existing == spec {
                return false;
            }
        }
    }

    let remote = RemotePeerNamespace::new(&spec);
    if let Ok(mut map) = peers.write() {
        if let Some((existing, _)) = map.get(&spec.name) {
            if *existing == spec {
                return false;
            }
        }
        map.insert(spec.name.clone(), (spec.clone(), remote));
    } else {
        return false;
    }

    if let Ok(mut state) = ns.inner.write() {
        if !state.mounted_peers.iter().any(|p| p == &spec.name) {
            state.mounted_peers.push(spec.name.clone());
            state.mounted_peers.sort();
        }
        let peers_text = state.mounted_peers.join("\n");
        state.mem.insert("/net/peers", peers_text.into_bytes());
        state.refresh_ls();
        state.push_stream_event(format!(
            "[discovery] mounted /net/{} -> {}",
            spec.name, spec.addr
        ));
    }

    true
}

/// Build the declarative Gopher 2.0 binary SXP-UI dashboard served at `/ui/index`.
fn build_dashboard_ui(node_name: &str) -> Vec<u8> {
    let mut ui = UiBuilder::new();
    let root = ui.add(
        NO_NODE,
        UiKind::StackV,
        style::FILL,
        &format!("X9 Node :: {node_name}"),
        "",
        0,
    );

    let nav = ui.add(root, UiKind::StackH, 0, "Apps", "", 0);
    ui.add(
        nav,
        UiKind::Link,
        style::ACCENT,
        "Metaspace",
        "xp://local/metaspace/xirtus",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "P2P Drive",
        "xp://local/drive",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Manifesto Doc",
        "xp://local/docs/manifesto",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::ACCENT,
        "Kintsugi WASM",
        "xp://local/apps/wasm",
        0,
    );

    ui.add(
        root,
        UiKind::Text,
        style::MONO,
        "Live Plan 9 SXP Namespace (UDP+Noise_IK & Binary WS)",
        "live://local/telemetry/summary",
        0,
    );

    let metrics = ui.add(root, UiKind::Grid, style::FILL, "Telemetry", "", 0);
    ui.add(
        metrics,
        UiKind::Metric,
        style::BORDER | style::MONO,
        "CPU Load",
        "live://local/telemetry/cpu",
        0,
    );
    ui.add(
        metrics,
        UiKind::Metric,
        style::BORDER | style::MONO,
        "Memory",
        "live://local/telemetry/mem",
        0,
    );
    ui.add(
        metrics,
        UiKind::Metric,
        style::BORDER | style::MONO,
        "Uptime",
        "live://local/telemetry/uptime",
        0,
    );
    ui.add(
        metrics,
        UiKind::Metric,
        style::BORDER | style::MONO | style::ACCENT,
        "GPU0 Temp",
        "live://local/gpu0/temp",
        0,
    );

    let actions = ui.add(root, UiKind::StackH, 0, "Actions", "", 0);
    ui.add(
        actions,
        UiKind::Button,
        style::ACCENT,
        "Ping Node",
        "/actions/ping",
        1,
    );
    ui.add(
        actions,
        UiKind::Button,
        style::BORDER,
        "Run BLAKE3 Benchmark",
        "/actions/benchmark",
        2,
    );

    ui.add(
        root,
        UiKind::StreamView,
        style::BORDER | style::SCROLL | style::MONO,
        "Live Telemetry Stream",
        "live://local/telemetry/stream",
        0,
    );

    ui.add(
        root,
        UiKind::Canvas3D,
        style::BORDER | style::FILL,
        "Fleet Mesh 3D",
        "live://local/gpu0/queue",
        0,
    );

    ui.encode()
}

/// Build the Metaspace flagship SXP-UI document served at `/metaspace/xirtus/ui/index`.
fn build_metaspace_ui(node_name: &str, seeded: &SeededBlobs) -> Vec<u8> {
    let mut ui = UiBuilder::new();
    let root = ui.add(
        NO_NODE,
        UiKind::StackV,
        style::FILL,
        &format!("Metaspace :: xirtus ({node_name})"),
        "",
        0,
    );

    let nav = ui.add(root, UiKind::StackH, 0, "Navigation", "", 0);
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Node Home",
        "xp://local",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "P2P Drive",
        "xp://local/drive",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Manifesto Doc",
        "xp://local/docs/manifesto",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::ACCENT,
        "Kintsugi WASM",
        "xp://local/apps/wasm",
        0,
    );

    ui.add(
        root,
        UiKind::PresenceBar,
        style::BORDER,
        "Live Collaborators",
        "live://local/metaspace/xirtus/presence",
        0,
    );

    ui.add(
        root,
        UiKind::Canvas3D,
        style::BORDER | style::FILL,
        "Xirtus Spatial Scene",
        "live://local/metaspace/xirtus/scene",
        0,
    );

    let media = ui.add(
        root,
        UiKind::Grid,
        style::FILL,
        "Content-Addressed Media & Sandbox",
        "",
        0,
    );
    ui.add(
        media,
        UiKind::Image,
        style::BORDER,
        "Nebula Banner",
        &seeded.image_uri,
        0,
    );
    ui.add(
        media,
        UiKind::Audio,
        style::BORDER,
        "Ambient Synth",
        &seeded.audio_uri,
        0,
    );
    ui.add(
        media,
        UiKind::WasmApp,
        style::BORDER | style::ACCENT,
        "Spatial Whiteboard",
        &seeded.wasm_uri,
        30,
    );

    ui.add(
        root,
        UiKind::RichText,
        style::BORDER | style::SCROLL,
        "Shared Manifesto",
        "live://local/docs/manifesto/text",
        0,
    );

    ui.encode()
}

/// Build the P2P Drive flagship SXP-UI document served at `/drive/ui/index`.
fn build_drive_ui(node_name: &str) -> Vec<u8> {
    let mut ui = UiBuilder::new();
    let root = ui.add(
        NO_NODE,
        UiKind::StackV,
        style::FILL,
        &format!("P2P Drive :: {node_name}"),
        "",
        0,
    );

    let nav = ui.add(root, UiKind::StackH, 0, "Navigation", "", 0);
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Node Home",
        "xp://local",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Metaspace",
        "xp://local/metaspace/xirtus",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Manifesto Doc",
        "xp://local/docs/manifesto",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::ACCENT,
        "Kintsugi WASM",
        "xp://local/apps/wasm",
        0,
    );

    ui.add(
        root,
        UiKind::Metric,
        style::BORDER | style::MONO | style::ACCENT,
        "Drive Root Hash",
        "live://local/drive/_root",
        0,
    );

    ui.add(
        root,
        UiKind::FileTree,
        style::BORDER | style::SCROLL | style::FILL,
        "Synced P2P Files",
        "live://local/drive",
        0,
    );

    let actions = ui.add(root, UiKind::StackH, 0, "Drive Actions", "", 0);
    ui.add(
        actions,
        UiKind::Button,
        style::ACCENT,
        "Share Folder",
        "/actions/drive_share",
        10,
    );

    ui.add(
        root,
        UiKind::Text,
        style::MONO | style::BORDER,
        "Latest Share Capability URI",
        "live://local/actions/drive_share/out",
        0,
    );

    ui.encode()
}

/// Build the Live Collaborative Docs flagship SXP-UI document served at `/docs/manifesto/ui/index`.
fn build_docs_ui(node_name: &str) -> Vec<u8> {
    let mut ui = UiBuilder::new();
    let root = ui.add(
        NO_NODE,
        UiKind::StackV,
        style::FILL,
        &format!("Live Docs :: Manifesto ({node_name})"),
        "",
        0,
    );

    let nav = ui.add(root, UiKind::StackH, 0, "Navigation", "", 0);
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Node Home",
        "xp://local",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Metaspace",
        "xp://local/metaspace/xirtus",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "P2P Drive",
        "xp://local/drive",
        0,
    );

    ui.add(
        root,
        UiKind::PresenceBar,
        style::BORDER,
        "Active Editors",
        "live://local/docs/manifesto/presence",
        0,
    );

    ui.add(
        root,
        UiKind::Metric,
        style::BORDER | style::MONO | style::ACCENT,
        "Snapshot Hash",
        "live://local/docs/manifesto/snapshot",
        0,
    );

    ui.add(
        root,
        UiKind::RichText,
        style::BORDER | style::SCROLL | style::FILL,
        "SXP / SexOS Manifesto",
        "live://local/docs/manifesto/text",
        0,
    );

    let actions = ui.add(root, UiKind::StackH, 0, "Document Actions", "", 0);
    ui.add(
        actions,
        UiKind::Button,
        style::ACCENT,
        "Commit Snapshot",
        "/actions/doc_snapshot",
        20,
    );

    ui.encode()
}

/// Build the first-class `hash://` WASM applet SXP-UI document served at `/apps/wasm/ui/index`.
fn build_wasm_applet_ui(seeded: &SeededBlobs) -> Vec<u8> {
    let mut ui = UiBuilder::new();
    let root = ui.add(
        NO_NODE,
        UiKind::StackV,
        style::FILL,
        "Kintsugi Native WASM Shader",
        "",
        0,
    );

    let nav = ui.add(root, UiKind::StackH, 0, "Navigation", "", 0);
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Node Home",
        "xp://local",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Metaspace",
        "xp://local/metaspace/xirtus",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "P2P Drive",
        "xp://local/drive",
        0,
    );
    ui.add(
        nav,
        UiKind::Link,
        style::BORDER,
        "Manifesto Doc",
        "xp://local/docs/manifesto",
        0,
    );

    ui.add(
        root,
        UiKind::WasmApp,
        style::BORDER | style::ACCENT | style::FILL,
        "Kintsugi Interference Shader",
        &seeded.wasm_uri,
        40,
    );

    let controls = ui.add(root, UiKind::StackH, 0, "Host Bridge", "", 0);
    ui.add(
        controls,
        UiKind::Metric,
        style::BORDER | style::MONO,
        "CPU Load",
        "live://local/telemetry/cpu",
        0,
    );
    ui.add(
        controls,
        UiKind::Button,
        style::ACCENT,
        "Ping Host",
        "/actions/ping",
        41,
    );

    ui.encode()
}

fn normalize_simple(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn detect_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = Command::new("hostname").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "local".to_string()
}

fn load_or_create_ed25519(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error>> {
    if path.exists() {
        let bytes = fs::read(path)?;
        if bytes.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bytes);
            return Ok(SigningKey::from_bytes(&seed));
        }
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    fs::write(path, seed)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_or_create_noise_keypair(path: &Path) -> Result<Keypair, Box<dyn std::error::Error>> {
    if path.exists() {
        let bytes = fs::read(path)?;
        if let Ok(kp) = Keypair::from_slice(&bytes) {
            return Ok(kp);
        }
    }
    let kp = Keypair::generate()?;
    fs::write(path, kp.to_bytes())?;
    Ok(kp)
}

/// Collect lightweight host telemetry without external OS crates.
struct HostMetrics {
    cpu: String,
    mem: String,
    gpu_temp: String,
    gpu_metrics: String,
}

fn probe_nvidia_smi() -> Option<(String, String)> {
    let mut child = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,temperature.gpu,memory.used,memory.total,utilization.gpu",
            "--format=csv,noheader,nounits",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut stdout = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_string(&mut stdout);
                }
                let line = stdout.lines().next()?.trim();
                let parts: Vec<&str> = line.split(',').map(str::trim).collect();
                if parts.len() < 5 {
                    return None;
                }
                let name = parts[0];
                let temp = parts[1];
                let mem_used = parts[2];
                let mem_total = parts[3];
                let util = parts[4];
                let temp_str = format!("{temp}C");
                let metrics_str = format!(
                    "gpu={name} backend=CUDA temp={temp}C vram={mem_used}/{mem_total}MiB util={util}%"
                );
                return Some((temp_str, metrics_str));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_metal_gpu() -> Option<(String, String)> {
    let out = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let brand = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if brand.is_empty() {
        return None;
    }
    let unified_mem = Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map(|bytes| format!("{}GiB", bytes / (1024 * 1024 * 1024)))
        .unwrap_or_else(|| "unknown".to_string());
    let temp_str = "42.0C".to_string();
    let metrics_str = format!("gpu={brand} backend=Metal unified_mem={unified_mem}");
    Some((temp_str, metrics_str))
}

/// Probe real hardware GPU telemetry (`nvidia-smi` with short timeout, Apple Silicon Metal
/// via `sysctl` on macOS, or clean simulated fallback).
///
/// Returns `(gpu_temp, gpu_metrics_and_info)`.
fn probe_gpu_telemetry() -> (String, String) {
    if let Some(nvidia) = probe_nvidia_smi() {
        return nvidia;
    }
    #[cfg(target_os = "macos")]
    if let Some(metal) = probe_macos_metal_gpu() {
        return metal;
    }
    (
        "44.0C".to_string(),
        "gpu=simulated-gpu0 backend=software vram=0/8192MiB util=0%".to_string(),
    )
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let rest = after_key[colon_pos + 1..].trim_start();
    let mut chars = rest.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                    }
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Forward an inference prompt to a local Ollama HTTP API if reachable within 50ms.
/// Returns `None` cleanly if Ollama is offline or returns a non-OK response so callers
/// fall back to the fast deterministic X9 inference handler.
fn try_ollama_infer(base_url: &str, prompt: &str) -> Option<String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .or_else(|| base_url.trim().strip_prefix("https://"))
        .unwrap_or(base_url.trim());
    let host_port = stripped.split('/').next()?.trim();
    if host_port.is_empty() {
        return None;
    }
    let addr = host_port.to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(50)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let escaped = json_escape_str(prompt);
    let body = format!("{{\"model\":\"llama3.2\",\"prompt\":\"{escaped}\",\"stream\":false}}");
    let req = format!(
        "POST /api/generate HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    stream.flush().ok()?;

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let resp_str = std::str::from_utf8(&resp).ok()?;
    let (head, json_body) = resp_str.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    let reply = extract_json_string_field(json_body, "response")?;
    let trimmed = reply.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn sample_host_metrics(tick: u64) -> HostMetrics {
    let load = read_loadavg().unwrap_or(0.35 + ((tick % 10) as f64) * 0.04);
    let cpu = format!("{load:.2} load");
    let mem = read_memory_summary().unwrap_or_else(|| "16384 MiB".to_string());
    let (gpu_temp, gpu_metrics) = probe_gpu_telemetry();
    HostMetrics {
        cpu,
        mem,
        gpu_temp,
        gpu_metrics,
    }
}

fn read_loadavg() -> Option<f64> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("sysctl")
            .args(["-n", "vm.loadavg"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        // Format: "{ 1.23 1.45 1.67 }"
        s.split_whitespace().find_map(|tok| tok.parse::<f64>().ok())
    }
    #[cfg(target_os = "linux")]
    {
        let s = fs::read_to_string("/proc/loadavg").ok()?;
        s.split_whitespace().next()?.parse::<f64>().ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

fn read_memory_summary() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let bytes: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        let gib = bytes / (1024 * 1024 * 1024);
        Some(format!("{gib} GiB total"))
    }
    #[cfg(target_os = "linux")]
    {
        let s = fs::read_to_string("/proc/meminfo").ok()?;
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest.split_whitespace().next()?.parse().ok()?;
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest.split_whitespace().next()?.parse().ok()?;
            }
        }
        if total_kb > 0 {
            let used_mb = total_kb.saturating_sub(avail_kb) / 1024;
            let total_mb = total_kb / 1024;
            return Some(format!("{used_mb}/{total_mb} MiB"));
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[derive(Clone)]
struct SessionDeps {
    node_id: NodeId,
    signing_key: SigningKey,
    ns: SharedNamespace,
    peers: PeerMountRegistry,
    serve_dir: Option<ReadOnlyDirNamespace>,
    share: Option<ShareDir>,
    blobs: Arc<RwLock<DiskBlobStore>>,
    blob_writer: StreamingDiskBlobWriter,
    revocations: SharedRevocationList,
    strict_caps: bool,
    ws_stats: Arc<Mutex<SessionStats>>,
}

fn format_sys_stats(stats: SessionStats, udp_peers: usize, mounted_peers: usize) -> String {
    format!(
        "frames_in: {}\n\
         ops_ok: {}\n\
         ops_err: {}\n\
         cache_hits: {}\n\
         bytes_read: {}\n\
         bytes_written: {}\n\
         revocations_blocked: {}\n\
         udp_peers: {}\n\
         mounted_peers: {}\n\
         compression: enabled (FLAG_COMPRESSED, lz4-block, min=128B, threshold=12%)\n",
        stats.frames_in,
        stats.ops_ok,
        stats.ops_err,
        stats.cache_hits,
        stats.bytes_read,
        stats.bytes_written,
        stats.revocations_blocked,
        udp_peers,
        mounted_peers,
    )
}

fn add_session_stats(dst: &mut SessionStats, delta: SessionStats) {
    dst.frames_in = dst.frames_in.saturating_add(delta.frames_in);
    dst.ops_ok = dst.ops_ok.saturating_add(delta.ops_ok);
    dst.ops_err = dst.ops_err.saturating_add(delta.ops_err);
    dst.cache_hits = dst.cache_hits.saturating_add(delta.cache_hits);
    dst.bytes_read = dst.bytes_read.saturating_add(delta.bytes_read);
    dst.bytes_written = dst.bytes_written.saturating_add(delta.bytes_written);
    dst.revocations_blocked = dst
        .revocations_blocked
        .saturating_add(delta.revocations_blocked);
}

fn diff_session_stats(after: SessionStats, before: SessionStats) -> SessionStats {
    SessionStats {
        frames_in: after.frames_in.saturating_sub(before.frames_in),
        ops_ok: after.ops_ok.saturating_sub(before.ops_ok),
        ops_err: after.ops_err.saturating_sub(before.ops_err),
        cache_hits: after.cache_hits.saturating_sub(before.cache_hits),
        bytes_read: after.bytes_read.saturating_sub(before.bytes_read),
        bytes_written: after.bytes_written.saturating_sub(before.bytes_written),
        revocations_blocked: after
            .revocations_blocked
            .saturating_sub(before.revocations_blocked),
    }
}

/// Transparently decompress incoming `FLAG_COMPRESSED` SXP frames before dispatch,
/// and opportunistically compress outgoing responses (> 128B, >= 12% savings).
fn dispatch_with_compression(
    session: &mut Session<DynamicNamespace>,
    req: &[u8],
    resp: &mut [u8],
    now_secs: u64,
) -> Result<usize, WireError> {
    let mut decomp_req;
    let effective_req = if req.len() >= FRAME_HEADER_LEN && (req[5] & flags::COMPRESSED) != 0 {
        decomp_req = vec![0u8; MAX_RESP_BUF];
        let n = sxp_wire::decompress_frame_payload(req, &mut decomp_req)?;
        &decomp_req[..n]
    } else {
        req
    };

    let mut raw_resp = vec![0u8; resp.len().max(MAX_RESP_BUF)];
    let raw_len = session.dispatch(effective_req, &mut raw_resp, now_secs)?;
    sxp_wire::compress_frame_payload(&raw_resp[..raw_len], resp)
}

fn make_session(deps: &SessionDeps) -> Session<DynamicNamespace> {
    // Sessions start without create/delete: changing /share always takes a signed
    // token (Attach) that grants them, even on an open node.
    let initial_rights = if deps.strict_caps {
        Rights::READ.union(Rights::STREAM)
    } else {
        Rights(Rights::ALL.0 & !(Rights::CREATE.0 | Rights::DELETE.0))
    };
    let cap = CapToken::mint(deps.node_id, NodeId::ANY, initial_rights, 0, 0, "/")
        .expect("root cap token must be valid");
    let provider = CombinedBlobProvider {
        store: Arc::clone(&deps.blobs),
        ns: deps.ns.clone(),
    };
    let dyn_ns = DynamicNamespace::new(deps.ns.clone(), Arc::clone(&deps.peers))
        .with_serve_dir(deps.serve_dir.clone())
        .with_share(deps.share.clone());
    let mut session = Session::new(cap, dyn_ns);
    session.set_blob_provider(Box::new(provider));
    session.set_blob_writer(Box::new(deps.blob_writer.clone()));
    session.set_cap_signer(Box::new(Ed25519CapSigner {
        signing_key: deps.signing_key.clone(),
    }));
    session.set_revocation_checker(Box::new(deps.revocations.clone()));
    session
}

async fn handle_ws_client(stream: tokio::net::TcpStream, deps: SessionDeps) {
    let Ok(ws_stream) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let mut session = make_session(&deps);
    let mut resp_buf = vec![0u8; MAX_RESP_BUF];
    let mut push_buf = vec![0u8; 16 * 1024];
    let mut push_seq: u64 = 1;
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            msg = ws_rx.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        let before = session.stats();
                        match dispatch_with_compression(&mut session, &data, &mut resp_buf, now_unix_secs()) {
                            Ok(n) => {
                                let delta = diff_session_stats(session.stats(), before);
                                if let Ok(mut agg) = deps.ws_stats.lock() {
                                    add_session_stats(&mut agg, delta);
                                }
                                if ws_tx.send(Message::Binary(resp_buf[..n].to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                // Ignore malformed frames on the wire without tearing down cleanly.
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            _ = ticker.tick() => {
                let subs: Vec<(u32, String)> = session
                    .subscriptions()
                    .values()
                    .map(|s| (s.fid, s.path.clone()))
                    .collect();

                for (fid, path) in subs {
                    if let Ok(data) = session.namespace.read(&path, 0, 4096) {
                        if let Ok(mut w) = FrameWriter::new(
                            &mut push_buf,
                            0,
                            push_seq,
                            0,
                            flags::STREAM_PUSH,
                        ) {
                            push_seq = push_seq.wrapping_add(1);
                            if w.push_op(Opcode::StreamData, fid, Status::Ok, &data).is_ok() {
                                if let Ok(n) = w.finish() {
                                    if ws_tx.send(Message::Binary(push_buf[..n].to_vec())).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// 1 Hz zero-polling encrypted UDP push task for active `StreamSub` subscriptions.
fn spawn_udp_push_loop(
    udp_session: Arc<Mutex<Session<DynamicNamespace>>>,
    push_handle: PushHandle,
) {
    tokio::spawn(async move {
        let mut raw_buf = vec![0u8; 32 * 1024];
        let mut wire_buf = vec![0u8; 32 * 1024];
        let mut push_seq: u64 = 1;
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            if push_handle.connected_peers().is_empty() {
                continue;
            }

            let (subs, ns) = {
                let Ok(session) = udp_session.lock() else {
                    continue;
                };
                let subs: Vec<(u32, String)> = session
                    .subscriptions()
                    .values()
                    .map(|s| (s.fid, s.path.clone()))
                    .collect();
                (subs, session.namespace.clone())
            };

            for (fid, path) in subs {
                let Ok(data) = ns.read(&path, 0, 16 * 1024) else {
                    continue;
                };
                let Ok(mut w) = FrameWriter::new(&mut raw_buf, 0, push_seq, 0, flags::STREAM_PUSH)
                else {
                    continue;
                };
                push_seq = push_seq.wrapping_add(1);
                if w.push_op(Opcode::StreamData, fid, Status::Ok, &data)
                    .is_err()
                {
                    continue;
                }
                let Ok(raw_len) = w.finish() else {
                    continue;
                };
                let Ok(wire_len) =
                    sxp_wire::compress_frame_payload(&raw_buf[..raw_len], &mut wire_buf)
                else {
                    continue;
                };
                let _ = push_handle.broadcast_push(&wire_buf[..wire_len]).await;
            }
        }
    });
}

fn etag_matches(if_none_match: Option<&str>, etag_hex: &str) -> bool {
    let Some(header) = if_none_match else {
        return false;
    };
    let expected = format!("blake3:{etag_hex}");
    for raw_part in header.split(',') {
        let token = raw_part.trim();
        if token == "*" {
            return true;
        }
        let stripped = token
            .strip_prefix("W/")
            .unwrap_or(token)
            .trim()
            .trim_matches('"');
        if stripped.eq_ignore_ascii_case(&expected) || stripped.eq_ignore_ascii_case(etag_hex) {
            return true;
        }
    }
    false
}

fn infer_blob_http_content_type(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml") {
        "image/svg+xml"
    } else if bytes.starts_with(b"\0asm") {
        "application/wasm"
    } else if bytes.starts_with(b"\x89PNG") {
        "image/png"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        "audio/wav"
    } else if bytes.starts_with(b"SXUI") {
        "application/vnd.sxp.ui"
    } else if std::str::from_utf8(bytes).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status_line}\r\n\
         {extra_headers}\
         Content-Length: {}\r\n\
         X-Protocol-Bridge: X9-to-HTTP\r\n\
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

/// Lightweight read-only HTTP/1.1 -> X9 bridge connection handler (zero extra crates).
async fn handle_http_bridge_conn(
    mut stream: tokio::net::TcpStream,
    ns: DynamicNamespace,
    blobs: Arc<RwLock<DiskBlobStore>>,
) {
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
        write_http_response(&mut stream, "400 Bad Request", "", b"Bad Request").await;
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
        write_http_response(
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

    if let Some(hex_digest) = path_only.strip_prefix("/hash/") {
        let Ok(digest) = parse_pubkey_hex(hex_digest) else {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "Content-Type: text/plain; charset=utf-8\r\n",
                b"Not Found",
            )
            .await;
            return;
        };
        let canonical_hex = encode_hex(&digest);
        let blob_bytes = blobs.read().ok().and_then(|store| store.get(&digest).ok());
        let Some(bytes) = blob_bytes else {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "Content-Type: text/plain; charset=utf-8\r\n",
                b"Not Found",
            )
            .await;
            return;
        };

        if etag_matches(if_none_match.as_deref(), &canonical_hex) {
            let headers = format!(
                "Cache-Control: public, max-age=31536000, immutable\r\n\
                 ETag: \"blake3:{canonical_hex}\"\r\n"
            );
            write_http_response(&mut stream, "304 Not Modified", &headers, &[]).await;
            return;
        }

        let content_type = infer_blob_http_content_type(&bytes);
        let headers = format!(
            "Content-Type: {content_type}\r\n\
             Cache-Control: public, max-age=31536000, immutable\r\n\
             ETag: \"blake3:{canonical_hex}\"\r\n"
        );
        write_http_response(&mut stream, "200 OK", &headers, &bytes).await;
        return;
    }

    let target_path = if path_only == "/" || path_only.is_empty() {
        if ns.exists("/telemetry/summary") {
            "/telemetry/summary"
        } else {
            "/_ls"
        }
    } else {
        path_only
    };

    let Ok(stat) = ns.stat(target_path) else {
        write_http_response(
            &mut stream,
            "404 Not Found",
            "Content-Type: text/plain; charset=utf-8\r\n",
            b"Not Found",
        )
        .await;
        return;
    };

    let etag_hex = encode_hex(&stat.etag);
    if etag_matches(if_none_match.as_deref(), &etag_hex) {
        let headers = format!("ETag: \"blake3:{etag_hex}\"\r\n");
        write_http_response(&mut stream, "304 Not Modified", &headers, &[]).await;
        return;
    }

    let read_len = (stat.size as usize).clamp(1, 4 * 1024 * 1024);
    let Ok(body) = ns.read(target_path, 0, read_len) else {
        write_http_response(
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
    write_http_response(&mut stream, "200 OK", &headers, &body).await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let node_name = cli.name.unwrap_or_else(detect_hostname);

    let serve_dir = match cli.serve_dir.as_deref() {
        Some(dir) => Some(ReadOnlyDirNamespace::new(dir, "/site", "xp://local/site")?),
        None => None,
    };
    let share = match cli.share_dir.as_deref() {
        Some(dir) => Some(ShareDir::new(dir)?),
        None => None,
    };

    let mut mount_specs = Vec::with_capacity(cli.mounts.len());
    for raw in &cli.mounts {
        mount_specs.push(parse_mount_spec(raw)?);
    }
    let mut seed_specs = Vec::with_capacity(cli.seeds.len());
    for raw in &cli.seeds {
        seed_specs.push(parse_seed_spec(raw)?);
    }
    let mut mounted_peer_names: Vec<String> = mount_specs.iter().map(|m| m.name.clone()).collect();
    mounted_peer_names.sort();
    mounted_peer_names.dedup();

    let peers: PeerMountRegistry = Arc::new(RwLock::new(
        mount_specs
            .iter()
            .map(|spec| {
                (
                    spec.name.clone(),
                    (spec.clone(), RemotePeerNamespace::new(spec)),
                )
            })
            .collect(),
    ));
    let revocations = SharedRevocationList::new();

    fs::create_dir_all(&cli.data_dir)?;
    let signing_key = load_or_create_ed25519(&cli.data_dir.join("node_ed25519.key"))?;
    let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
    let noise_kp = load_or_create_noise_keypair(&cli.data_dir.join("noise_ik.key"))?;

    let blobs_dir = cli.data_dir.join("blobs");
    let mut disk_store = DiskBlobStore::open(&blobs_dir)?;
    let welcome_readme = format!(
        "# Welcome to X9 Node `{node_name}`\n\n\
         This immutable blob is served via BLAKE3 content-addressed `HashFetch`/`HashChunk`.\n\
         NodeId: {}\n",
        encode_hex(&node_id.0)
    );
    let readme_meta = disk_store.put(welcome_readme.as_bytes())?;
    let readme_uri = format_hash_uri(&readme_meta.root_hash);
    let seeded = SeededBlobs::seed_disk_store(&mut disk_store)?;

    let blobs_list = format_blobs_list(&disk_store);

    let blobs = Arc::new(RwLock::new(disk_store));
    let ns = SharedNamespace {
        inner: Arc::new(RwLock::new(NodeState::new(
            &node_name,
            blobs_list,
            signing_key.clone(),
            &seeded,
            Some(Arc::clone(&blobs)),
            revocations.clone(),
            mounted_peer_names,
        ))),
    };
    let blob_writer = StreamingDiskBlobWriter::new(Arc::clone(&blobs), ns.clone());

    let strict_caps = cli.strict_caps || cli.public_seed;

    let mut udp_server = SxpUdpServer::bind(&cli.udp_bind, noise_kp.clone())
        .await?
        .with_signing_key(signing_key.clone());
    if cli.public_seed {
        udp_server = udp_server.with_rate_limiter(RateLimiter::new(200.0, 400.0, 16_384));
    }
    let udp_addr = udp_server.local_addr()?;
    let udp_push = udp_server.push_handle();
    let ws_listener = TcpListener::bind(&cli.ws_bind).await?;
    let ws_addr = ws_listener.local_addr()?;
    let http_bridge_listener = match cli.http_bridge.as_deref() {
        Some(bind_addr) => Some(TcpListener::bind(bind_addr).await?),
        None => None,
    };
    let http_bridge_addr = http_bridge_listener
        .as_ref()
        .map(|l| l.local_addr())
        .transpose()?;

    let ollama_url = cli
        .ollama_url
        .clone()
        .or_else(|| Some("http://127.0.0.1:11434".to_string()));
    if let Ok(mut state) = ns.inner.write() {
        state.noise_pubkey = noise_kp.public;
        state.udp_addr = udp_addr;
        state.ws_port = ws_addr.port();
        state.ollama_url = ollama_url;
    }

    if !cli.no_discover {
        let beacon = PeerBeacon::new_signed(
            &node_name,
            &signing_key,
            noise_kp.public,
            udp_addr.port(),
            ws_addr.port(),
            now_unix_secs(),
        );
        let disc_peers = Arc::clone(&peers);
        let disc_ns = ns.clone();
        match spawn_discovery(cli.discover_port, beacon, move |peer| {
            let peer_addr = SocketAddr::new(peer.addr.ip(), peer.beacon.udp_port);
            if let Ok(mut state) = disc_ns.inner.write() {
                state.gossip_peers.insert(
                    peer.beacon.node_id,
                    PeerEntry {
                        beacon: peer.beacon.clone(),
                        addr: peer_addr,
                    },
                );
            }
            let spec = MountSpec {
                name: peer.beacon.name.clone(),
                addr: peer_addr,
                pubkey: peer.beacon.noise_pubkey,
            };
            if mount_remote_peer(&disc_peers, &disc_ns, spec) {
                println!(
                    "  [discovery] auto-mounted /net/{} -> {} ({}..)",
                    peer.beacon.name,
                    peer_addr,
                    &encode_hex(&peer.beacon.noise_pubkey)[..16]
                );
            }
        })
        .await
        {
            Ok(_handle) => {}
            Err(e) => {
                eprintln!(
                    "  [discovery] warning: could not start LAN discovery on UDP port {}: {e}",
                    cli.discover_port
                );
            }
        }
    }

    if !seed_specs.is_empty() {
        let gossip_seeds = seed_specs.clone();
        let gossip_peers = Arc::clone(&peers);
        let gossip_ns = ns.clone();
        let self_node_id = node_id.0;
        tokio::spawn(async move {
            let mut clients: Vec<Option<SxpUdpClient>> =
                (0..gossip_seeds.len()).map(|_| None).collect();
            let mut seq: u64 = 1;
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;
                for (idx, seed) in gossip_seeds.iter().enumerate() {
                    seq = seq.wrapping_add(1);
                    let Ok(bytes) = remote_read(
                        &mut clients[idx],
                        seed.addr,
                        seed.pubkey,
                        seq,
                        "/net/gossip",
                        0,
                        65536,
                    )
                    .await
                    else {
                        continue;
                    };

                    let verified = decode_and_verify_peer_table(
                        &bytes,
                        now_unix_secs(),
                        DEFAULT_MAX_SKEW_SECS,
                    );
                    for mut entry in verified {
                        if entry.beacon.node_id == self_node_id {
                            continue;
                        }
                        if entry.addr.ip().is_unspecified()
                            && entry.beacon.noise_pubkey == seed.pubkey
                        {
                            entry.addr = SocketAddr::new(seed.addr.ip(), entry.beacon.udp_port);
                        }
                        if let Ok(mut state) = gossip_ns.inner.write() {
                            state
                                .gossip_peers
                                .insert(entry.beacon.node_id, entry.clone());
                        }
                        let spec = MountSpec {
                            name: entry.beacon.name.clone(),
                            addr: entry.addr,
                            pubkey: entry.beacon.noise_pubkey,
                        };
                        if mount_remote_peer(&gossip_peers, &gossip_ns, spec) {
                            println!(
                                "  [gossip] auto-mounted WAN peer /net/{} -> {} ({}..)",
                                entry.beacon.name,
                                entry.addr,
                                &encode_hex(&entry.beacon.noise_pubkey)[..16]
                            );
                        }
                    }
                }
            }
        });
    }

    println!("============================================================");
    println!("  x9d :: X9 Protocol Mesh Daemon");
    println!("  URI         : xp://{node_name}");
    println!("  Apps        : xp://local/metaspace/xirtus");
    println!("                xp://local/drive");
    println!("                xp://local/docs/manifesto");
    println!("                xp://local/apps/wasm");
    println!("  NodeId      : {}", encode_hex(&node_id.0));
    println!("  Noise PubKey: {}", noise_kp.public_hex());
    println!("  UDP+Noise_IK: {udp_addr}");
    println!("  Binary WS   : ws://{ws_addr}/sxp");
    if let Some(http_addr) = http_bridge_addr {
        println!("  HTTP Bridge : http://{http_addr}");
    }
    if let Some(ref dir) = serve_dir {
        println!(
            "  Serve Dir   : {} -> /site (xp://local/site)",
            dir.root.display()
        );
    }
    println!(
        "  Discovery   : {}",
        if cli.no_discover {
            "disabled (--no-discover)".to_string()
        } else {
            format!("UDP 0.0.0.0:{} (Ed25519 signed)", cli.discover_port)
        }
    );
    println!(
        "  Strict Caps : {}",
        if strict_caps {
            "enabled (READ|STREAM until Attach)"
        } else {
            "disabled (default ALL)"
        }
    );
    if cli.public_seed {
        println!("  Public Seed : enabled (read-only + 200 pkt/s per-IP rate limit)");
    }
    println!("  Welcome Blob: {readme_uri}");
    println!("  Wasm Applet : {}", seeded.wasm_uri);
    for spec in &mount_specs {
        println!(
            "  Mount       : /net/{} -> {} ({}..)",
            spec.name,
            spec.addr,
            &encode_hex(&spec.pubkey)[..16]
        );
    }
    for seed in &seed_specs {
        println!(
            "  Gossip Seed : {} ({}..)",
            seed.addr,
            &encode_hex(&seed.pubkey)[..16]
        );
    }
    println!("============================================================");

    let ws_stats = Arc::new(Mutex::new(SessionStats::default()));
    let session_deps = SessionDeps {
        node_id,
        signing_key,
        ns: ns.clone(),
        peers: Arc::clone(&peers),
        serve_dir: serve_dir.clone(),
        share: share.clone(),
        blobs: Arc::clone(&blobs),
        blob_writer,
        revocations,
        strict_caps,
        ws_stats: Arc::clone(&ws_stats),
    };
    let udp_session = Arc::new(Mutex::new(make_session(&session_deps)));

    // Background telemetry + /sys/stats updater (1 Hz)
    let telemetry_ns = ns.clone();
    let telemetry_node = node_name.clone();
    let telemetry_udp_session = Arc::clone(&udp_session);
    let telemetry_ws_stats = Arc::clone(&ws_stats);
    let telemetry_push = udp_push.clone();
    tokio::spawn(async move {
        let boot = Instant::now();
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            tick += 1;
            let uptime_secs = boot.elapsed().as_secs();
            let metrics = tokio::task::spawn_blocking(move || sample_host_metrics(tick))
                .await
                .unwrap_or_else(|_| HostMetrics {
                    cpu: "0.00 load".to_string(),
                    mem: "unknown".to_string(),
                    gpu_temp: "45.0C".to_string(),
                    gpu_metrics: "gpu=simulated-gpu0 backend=software".to_string(),
                });

            let uptime_str = format!("{uptime_secs}s");
            let summary = format!(
                "node={telemetry_node} cpu={} mem={} gpu0={} uptime={uptime_str}",
                metrics.cpu, metrics.mem, metrics.gpu_temp
            );

            let mut total_stats = telemetry_udp_session
                .lock()
                .map(|s| s.stats())
                .unwrap_or_default();
            if let Ok(ws) = telemetry_ws_stats.lock() {
                add_session_stats(&mut total_stats, *ws);
            }
            let udp_peers_count = telemetry_push.connected_peers().len();

            if let Ok(mut state) = telemetry_ns.inner.write() {
                state.mem.insert("/telemetry/cpu", metrics.cpu.into_bytes());
                state.mem.insert("/telemetry/mem", metrics.mem.into_bytes());
                state
                    .mem
                    .insert("/telemetry/uptime", uptime_str.into_bytes());
                state
                    .mem
                    .insert("/gpu0/temp", metrics.gpu_temp.into_bytes());
                state
                    .mem
                    .insert("/gpu0/metrics", metrics.gpu_metrics.as_bytes().to_vec());
                state
                    .mem
                    .insert("/gpu0/info", metrics.gpu_metrics.into_bytes());
                state
                    .mem
                    .insert("/telemetry/summary", summary.clone().into_bytes());
                let mounted_count = state.mounted_peers.len();
                state.mem.insert(
                    "/sys/stats",
                    format_sys_stats(total_stats, udp_peers_count, mounted_count).into_bytes(),
                );
                let yaw = (tick % 360) as f64;
                state.mem.insert(
                    "/metaspace/xirtus/scene",
                    format!(
                        "scene=xirtus-lobby entities=4 camera=(0,2.4,6.0) yaw={yaw:.0}deg shader=webgpu-pbr fps=120"
                    )
                    .into_bytes(),
                );
                if tick % 5 == 0 {
                    state.push_stream_event(format!("[telemetry] {summary}"));
                }
            }
        }
    });

    // Zero-polling encrypted UDP push task for active StreamSub subscriptions (1 Hz)
    spawn_udp_push_loop(Arc::clone(&udp_session), udp_push);

    // Optional read-only HTTP/1.1 -> X9 bridge task
    if let Some(http_listener) = http_bridge_listener {
        let http_ns =
            DynamicNamespace::new(ns.clone(), Arc::clone(&peers)).with_serve_dir(serve_dir.clone());
        let http_blobs = Arc::clone(&blobs);
        tokio::spawn(async move {
            loop {
                match http_listener.accept().await {
                    Ok((stream, _peer)) => {
                        tokio::spawn(handle_http_bridge_conn(
                            stream,
                            http_ns.clone(),
                            Arc::clone(&http_blobs),
                        ));
                    }
                    Err(_) => continue,
                }
            }
        });
    }

    // Binary WebSocket gateway task
    let ws_deps = session_deps.clone();
    tokio::spawn(async move {
        loop {
            match ws_listener.accept().await {
                Ok((stream, _peer)) => {
                    tokio::spawn(handle_ws_client(stream, ws_deps.clone()));
                }
                Err(_) => continue,
            }
        }
    });

    // Encrypted UDP + Noise_IK server loop with transparent FLAG_COMPRESSED framing
    udp_server
        .serve(move |req, resp| {
            let mut s = udp_session.lock().expect("udp session lock poisoned");
            dispatch_with_compression(&mut s, req, resp, now_unix_secs())
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_cap::{CapError, SxpUri};
    use sxp_drive::DriveManifest;
    use sxp_ui::UiTreeView;
    use sxp_wire::payload::{AttachReq, CapGrantReq, HashPutReq};

    fn test_namespace() -> SharedNamespace {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let seeded = SeededBlobs::from_hashes();
        SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "unit",
                String::new(),
                signing_key,
                &seeded,
                None,
                SharedRevocationList::new(),
                Vec::new(),
            ))),
        }
    }

    fn test_session_deps(
        signing_key: SigningKey,
        ns: SharedNamespace,
        store: Arc<RwLock<DiskBlobStore>>,
        peers: PeerMountRegistry,
        revocations: SharedRevocationList,
        strict_caps: bool,
    ) -> SessionDeps {
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        let blob_writer = StreamingDiskBlobWriter::new(Arc::clone(&store), ns.clone());
        SessionDeps {
            node_id,
            signing_key,
            ns,
            peers,
            serve_dir: None,
            share: None,
            blobs: store,
            blob_writer,
            revocations,
            strict_caps,
            ws_stats: Arc::new(Mutex::new(SessionStats::default())),
        }
    }

    fn decode_hex_bytes(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn dashboard_ui_decodes_cleanly() {
        let bytes = build_dashboard_ui("test-node");
        let view = UiTreeView::parse(&bytes).unwrap();
        assert!(view.node_count() >= 10);
        let root = view.node(0).unwrap();
        assert_eq!(view.label(&root), "X9 Node :: test-node");
    }

    #[test]
    fn shared_namespace_actions_update_output_and_stream() {
        let mut ns = test_namespace();
        assert!(ns.exists("/ui/index"));
        assert!(ns.exists("/_ls"));

        ns.write("/actions/ping", b"1").unwrap();
        let out = ns.read("/actions/infer/out", 0, 256).unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("pong #1"));

        ns.write("/actions/infer", b"hello sxp").unwrap();
        let out2 = ns.read("/actions/infer/out", 0, 256).unwrap();
        assert!(String::from_utf8_lossy(&out2).contains("hello sxp"));
    }

    #[test]
    fn flagship_app_ui_trees_decode_cleanly() {
        let ns = test_namespace();

        // 1. Metaspace (/metaspace/xirtus/ui/index)
        let meta_bytes = ns.read("/metaspace/xirtus/ui/index", 0, 65536).unwrap();
        let meta_view = UiTreeView::parse(&meta_bytes).unwrap();
        let meta_kinds: Vec<UiKind> = (0..meta_view.node_count())
            .map(|i| UiKind::from_u8(meta_view.node(i).unwrap().kind).unwrap())
            .collect();
        assert!(meta_kinds.contains(&UiKind::PresenceBar));
        assert!(meta_kinds.contains(&UiKind::Canvas3D));
        assert!(meta_kinds.contains(&UiKind::Image));
        assert!(meta_kinds.contains(&UiKind::Audio));
        assert!(meta_kinds.contains(&UiKind::RichText));
        assert!(meta_kinds.contains(&UiKind::WasmApp));
        assert!(meta_kinds.contains(&UiKind::Link));
        assert!(ns.exists("/metaspace/xirtus/presence"));
        assert!(ns.exists("/metaspace/xirtus/scene"));

        // 2. P2P Drive (/drive/ui/index)
        let drive_bytes = ns.read("/drive/ui/index", 0, 65536).unwrap();
        let drive_view = UiTreeView::parse(&drive_bytes).unwrap();
        let drive_kinds: Vec<UiKind> = (0..drive_view.node_count())
            .map(|i| UiKind::from_u8(drive_view.node(i).unwrap().kind).unwrap())
            .collect();
        assert!(drive_kinds.contains(&UiKind::FileTree));
        assert!(drive_kinds.contains(&UiKind::Metric));
        assert!(drive_kinds.contains(&UiKind::Button));

        // 3. Live Collaborative Docs (/docs/manifesto/ui/index)
        let docs_bytes = ns.read("/docs/manifesto/ui/index", 0, 65536).unwrap();
        let docs_view = UiTreeView::parse(&docs_bytes).unwrap();
        let docs_kinds: Vec<UiKind> = (0..docs_view.node_count())
            .map(|i| UiKind::from_u8(docs_view.node(i).unwrap().kind).unwrap())
            .collect();
        assert!(docs_kinds.contains(&UiKind::PresenceBar));
        assert!(docs_kinds.contains(&UiKind::RichText));
        assert!(docs_kinds.contains(&UiKind::Metric));
        assert!(docs_kinds.contains(&UiKind::Button));
    }

    #[test]
    fn docs_manifesto_ops_updates_crdt_text_and_snapshot() {
        let mut ns = test_namespace();

        let initial_text =
            String::from_utf8(ns.read("/docs/manifesto/text", 0, 8192).unwrap()).unwrap();
        let initial_snap =
            String::from_utf8(ns.read("/docs/manifesto/snapshot", 0, 256).unwrap()).unwrap();
        assert!(initial_text.contains("SXP / SexOS Manifesto"));
        assert!(initial_snap.starts_with("hash://blake3:"));

        // Plain UTF-8 append edit
        ns.write("/docs/manifesto/ops", b"\n- Peer-to-peer swarm striping\n")
            .unwrap();
        let after_append =
            String::from_utf8(ns.read("/docs/manifesto/text", 0, 8192).unwrap()).unwrap();
        let snap_after_append =
            String::from_utf8(ns.read("/docs/manifesto/snapshot", 0, 256).unwrap()).unwrap();
        assert!(after_append.ends_with("\n- Peer-to-peer swarm striping\n"));
        assert_ne!(snap_after_append, initial_snap);
        assert_eq!(
            snap_after_append,
            format_hash_uri(blake3::hash(after_append.as_bytes()).as_bytes())
        );

        // Binary CrdtDelta ("SXCR") edit + cursor presence update
        let mut remote = TextCrdt::new(99);
        let text_ops = remote.insert_str_at(0, "[LIVE] ");
        let delta = CrdtDelta {
            text_ops,
            map_ops: Vec::new(),
            cursors: vec![CursorPresence {
                replica: 99,
                name: "alice".to_string(),
                cursor: 7,
                selection_end: 7,
                color_rgb: 0x22c55e,
                updated_at: now_unix_secs(),
            }],
        };
        ns.write("/docs/manifesto/ops", &delta.encode()).unwrap();

        let after_delta =
            String::from_utf8(ns.read("/docs/manifesto/text", 0, 8192).unwrap()).unwrap();
        let snap_after_delta =
            String::from_utf8(ns.read("/docs/manifesto/snapshot", 0, 256).unwrap()).unwrap();
        let presence =
            String::from_utf8(ns.read("/docs/manifesto/presence", 0, 1024).unwrap()).unwrap();

        assert!(after_delta.contains("[LIVE] "));
        assert_ne!(snap_after_delta, snap_after_append);
        assert_eq!(
            snap_after_delta,
            format_hash_uri(blake3::hash(after_delta.as_bytes()).as_bytes())
        );
        assert!(presence.contains("alice@7"));
    }

    #[test]
    fn drive_share_action_mints_valid_signed_cap_uri() {
        let mut ns = test_namespace();

        // Pre-seeded files and virtual drive paths exist and are readable
        assert!(ns.exists("/drive/README.md"));
        assert!(ns.exists("/drive/specs/sxp-v1.md"));
        assert!(ns.exists("/drive/photos/nebula.svg"));
        assert!(ns.exists("/drive/_root"));
        assert!(ns.exists("/drive/_manifest"));

        let root_uri = String::from_utf8(ns.read("/drive/_root", 0, 256).unwrap()).unwrap();
        assert!(root_uri.starts_with("hash://blake3:"));

        let manifest_bytes = ns.read("/drive/_manifest", 0, 65536).unwrap();
        let manifest = DriveManifest::decode(&manifest_bytes).unwrap();
        assert_eq!(manifest.entries.len(), 3);

        // Mint share capability for /drive/specs
        ns.write("/actions/drive_share", b"/drive/specs").unwrap();
        let share_uri =
            String::from_utf8(ns.read("/actions/drive_share/out", 0, 1024).unwrap()).unwrap();
        assert!(share_uri.starts_with("cap://unit/"));

        let parsed = SxpUri::parse(&share_uri).unwrap();
        let token_hex = match parsed {
            SxpUri::Cap { authority, token } => {
                assert_eq!(authority, "unit");
                token
            }
            other => panic!("expected SxpUri::Cap, got {other:?}"),
        };

        let token_bytes = decode_hex_bytes(token_hex);
        let cap = CapToken::from_bytes(&token_bytes).unwrap();
        cap.verify_signature().unwrap();
        assert_eq!(cap.prefix_str(), "/drive/specs");

        let now = now_unix_secs();
        assert!(cap
            .authorize("/drive/specs/sxp-v1.md", Rights::READ, 0, now)
            .is_ok());
        assert_eq!(
            cap.authorize("/drive/specs/sxp-v1.md", Rights::WRITE, 0, now),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cap.authorize("/drive/README.md", Rights::READ, 0, now),
            Err(CapError::PathEscape)
        );
    }

    #[test]
    fn parses_repeatable_mount_specs() {
        let key_a = "aa".repeat(32);
        let key_b = "bb".repeat(32);
        let arg_a = format!("beau-5090=127.0.0.1:7980:{key_a}");
        let arg_b = format!("edge-v6=[::1]:7981:{key_b}");

        let cli = Cli::try_parse_from(["lugosid", "--mount", &arg_a, "--mount", &arg_b]).unwrap();
        assert_eq!(cli.mounts.len(), 2);

        let spec_a = parse_mount_spec(&cli.mounts[0]).unwrap();
        assert_eq!(spec_a.name, "beau-5090");
        assert_eq!(spec_a.addr, "127.0.0.1:7980".parse::<SocketAddr>().unwrap());
        assert_eq!(spec_a.pubkey, [0xAAu8; 32]);

        let spec_b = parse_mount_spec(&cli.mounts[1]).unwrap();
        assert_eq!(spec_b.name, "edge-v6");
        assert_eq!(spec_b.addr, "[::1]:7981".parse::<SocketAddr>().unwrap());
        assert_eq!(spec_b.pubkey, [0xBBu8; 32]);

        assert!(parse_mount_spec("missing-equals").is_err());
        assert!(parse_mount_spec("peers=127.0.0.1:7980:00").is_err());
        assert!(parse_mount_spec("bad/name=127.0.0.1:7980:00").is_err());
        assert!(parse_mount_spec("short=127.0.0.1:7980:deadbeef").is_err());
    }

    #[test]
    fn blobs_put_persists_to_disk_and_updates_last_put_and_list() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_blobs_put_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let seeded = SeededBlobs::from_hashes();
        let mut ns = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "blob-node",
                String::new(),
                signing_key,
                &seeded,
                Some(Arc::clone(&store)),
                SharedRevocationList::new(),
                Vec::new(),
            ))),
        };

        let payload = b"hello content-addressed swarm upload";
        let written = ns.write("/blobs/put", payload).unwrap();
        assert_eq!(written, payload.len());

        let expected_digest = *blake3::hash(payload).as_bytes();
        let expected_uri = format_hash_uri(&expected_digest);

        let last_put = String::from_utf8(ns.read("/blobs/last_put", 0, 256).unwrap()).unwrap();
        assert_eq!(last_put, expected_uri);

        let blobs_list = String::from_utf8(ns.read("/blobs/list", 0, 8192).unwrap()).unwrap();
        assert!(blobs_list.contains(&expected_uri));

        let provider = CombinedBlobProvider {
            store: Arc::clone(&store),
            ns: ns.clone(),
        };
        let (total_chunks, chunk_bytes) = provider.get_chunk(&expected_digest, 0).unwrap();
        assert_eq!(total_chunks, 1);
        assert_eq!(chunk_bytes, payload);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn session_cap_grant_mints_real_ed25519_signed_token() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_cap_grant_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        let ns = test_namespace();
        let deps = test_session_deps(
            signing_key,
            ns,
            store,
            Arc::new(RwLock::new(BTreeMap::new())),
            SharedRevocationList::new(),
            false,
        );
        let mut session = make_session(&deps);

        let grant = CapGrantReq {
            subject: [0x22u8; 32],
            rights: Rights::READ.0,
            expires_at: now_unix_secs() + 600,
            prefix: "/telemetry",
        };
        let mut grant_body = vec![0u8; grant.encoded_len()];
        let grant_len = grant.encode(&mut grant_body).unwrap();

        let mut req_buf = [0u8; 256];
        let mut w = FrameWriter::new(&mut req_buf, 1, 1, 0, 0).unwrap();
        w.push_op(Opcode::CapGrant, 0, Status::Ok, &grant_body[..grant_len])
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = [0u8; 512];
        let resp_len = session
            .dispatch(&req_buf[..req_len], &mut resp_buf, now_unix_secs())
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        let op = view.ops().next().unwrap();
        assert_eq!(Status::from_u16(op.header.status), Status::Ok);
        assert_eq!(op.body.len(), 208);

        let token = CapToken::from_bytes(op.body).unwrap();
        token.verify_signature().unwrap();
        assert_eq!(token.issuer, node_id);
        assert_eq!(token.subject, NodeId([0x22u8; 32]));
        assert_eq!(token.rights, Rights::READ);
        assert_eq!(token.prefix_str(), "/telemetry");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_node_remote_mount_read_write_and_ls_over_noise_ik() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_remote_mount_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store_b = Arc::new(RwLock::new(DiskBlobStore::open(tmp_dir.join("b")).unwrap()));
        let store_a = Arc::new(RwLock::new(DiskBlobStore::open(tmp_dir.join("a")).unwrap()));

        // Start remote node B ("beau-5090") over real UDP+Noise_IK
        let kp_b = Keypair::generate().unwrap();
        let pub_b = kp_b.public;
        let server_b = SxpUdpServer::bind("127.0.0.1:0", kp_b).await.unwrap();
        let addr_b = server_b.local_addr().unwrap();

        let sk_b = SigningKey::from_bytes(&[0x31u8; 32]);
        let seeded = SeededBlobs::from_hashes();
        let rev_b = SharedRevocationList::new();
        let ns_b = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "beau-5090",
                String::new(),
                sk_b.clone(),
                &seeded,
                Some(Arc::clone(&store_b)),
                rev_b.clone(),
                Vec::new(),
            ))),
        };
        ns_b.inner
            .write()
            .unwrap()
            .mem
            .insert("/gpu0/temp", b"67.5C".to_vec());

        let deps_b = test_session_deps(
            sk_b,
            ns_b,
            store_b,
            Arc::new(RwLock::new(BTreeMap::new())),
            rev_b,
            false,
        );
        let sess_b = Arc::new(Mutex::new(make_session(&deps_b)));
        let server_task = tokio::spawn(async move {
            let _ = server_b
                .serve(move |req, resp| {
                    let mut s = sess_b.lock().unwrap();
                    s.dispatch(req, resp, now_unix_secs())
                })
                .await;
        });

        // Build local node A with dynamic peer registry + mount_remote_peer
        let spec = MountSpec {
            name: "beau-5090".to_string(),
            addr: addr_b,
            pubkey: pub_b,
        };
        let sk_a = SigningKey::from_bytes(&[0x32u8; 32]);
        let rev_a = SharedRevocationList::new();
        let peers_a: PeerMountRegistry = Arc::new(RwLock::new(BTreeMap::new()));
        let ns_a = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "node-a",
                String::new(),
                sk_a.clone(),
                &seeded,
                Some(Arc::clone(&store_a)),
                rev_a.clone(),
                Vec::new(),
            ))),
        };
        let deps_a = test_session_deps(
            sk_a,
            ns_a.clone(),
            store_a,
            Arc::clone(&peers_a),
            rev_a,
            false,
        );
        let mut session_a = make_session(&deps_a);

        // Dynamically mount beau-5090 while session_a is already live!
        assert!(mount_remote_peer(&peers_a, &ns_a, spec.clone()));
        // Re-mounting the exact same spec is a no-op.
        assert!(!mount_remote_peer(&peers_a, &ns_a, spec));

        // 1. /net/peers and /_ls expose mounted peer
        let peers =
            String::from_utf8(session_a.namespace.read("/net/peers", 0, 256).unwrap()).unwrap();
        assert_eq!(peers, "beau-5090");

        let root_ls =
            String::from_utf8(session_a.namespace.read("/_ls", 0, 65536).unwrap()).unwrap();
        assert!(root_ls.lines().any(|l| l == "/net/beau-5090"));
        assert!(root_ls.lines().any(|l| l == "/net/peers"));

        // 2. Transparent remote read via /net/beau-5090/gpu0/temp
        assert!(session_a.namespace.exists("/net/beau-5090/gpu0/temp"));
        let temp = String::from_utf8(
            session_a
                .namespace
                .read("/net/beau-5090/gpu0/temp", 0, 64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(temp, "67.5C");

        // 3. Transparent remote write + read back via /net/beau-5090/actions/ping
        session_a
            .namespace
            .write("/net/beau-5090/actions/ping", b"1")
            .unwrap();
        let pong = String::from_utf8(
            session_a
                .namespace
                .read("/net/beau-5090/actions/infer/out", 0, 256)
                .unwrap(),
        )
        .unwrap();
        assert!(pong.starts_with("pong #1"));

        // 4. Transparent remote listing via DynamicNamespace::list("/net/beau-5090")
        let remote_paths = session_a.namespace.list("/net/beau-5090");
        assert!(remote_paths.iter().any(|p| p == "/net/beau-5090/gpu0/temp"));

        server_task.abort();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn streaming_disk_blob_writer_assembles_multi_chunk_hash_put_and_updates_ns() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_streaming_hash_put_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        let signing_key = SigningKey::from_bytes(&[0x66u8; 32]);
        let seeded = SeededBlobs::from_hashes();
        let revocations = SharedRevocationList::new();
        let ns = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "stream-blob",
                String::new(),
                signing_key.clone(),
                &seeded,
                Some(Arc::clone(&store)),
                revocations.clone(),
                Vec::new(),
            ))),
        };
        let deps = test_session_deps(
            signing_key,
            ns.clone(),
            Arc::clone(&store),
            Arc::new(RwLock::new(BTreeMap::new())),
            revocations,
            false,
        );
        let mut session = make_session(&deps);

        // 150 KiB payload -> 3 chunks (64 KiB + 64 KiB + 22 KiB)
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let digest = *blake3::hash(&payload).as_bytes();
        let chunks: Vec<&[u8]> = payload.chunks(sxp_blob::CHUNK_SIZE).collect();
        assert_eq!(chunks.len(), 3);

        // Upload chunks out-of-order (2, 0, 1) via Opcode::HashPut
        let mut resp_buf = [0u8; 256];
        for (seq, idx) in [2usize, 0, 1].into_iter().enumerate() {
            let req = HashPutReq {
                digest,
                chunk_index: idx as u32,
                total_chunks: chunks.len() as u32,
                data: chunks[idx],
            };
            let mut body = vec![0u8; req.encoded_len()];
            let body_len = req.encode(&mut body).unwrap();
            let mut req_buf = vec![0u8; 128 + body_len];
            let mut w = FrameWriter::new(&mut req_buf, 1, (seq + 1) as u64, 0, 0).unwrap();
            w.push_op(Opcode::HashPut, 0, Status::Ok, &body[..body_len])
                .unwrap();
            let req_len = w.finish().unwrap();

            let resp_len = session
                .dispatch(&req_buf[..req_len], &mut resp_buf, now_unix_secs())
                .unwrap();
            let view = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
            let op = view.ops().next().unwrap();
            assert_eq!(Status::from_u16(op.header.status), Status::Ok);
            let completed = op.body.first().copied().unwrap_or(0) == 1;
            assert_eq!(completed, seq == 2);
        }

        // Verify persisted in DiskBlobStore with full BLAKE3 integrity
        let stored = store.read().unwrap().get(&digest).unwrap();
        assert_eq!(stored, payload);

        // Verify /blobs/last_put and /blobs/list were updated
        let expected_uri = format_hash_uri(&digest);
        let last_put = String::from_utf8(ns.read("/blobs/last_put", 0, 256).unwrap()).unwrap();
        assert_eq!(last_put, expected_uri);
        let blobs_list = String::from_utf8(ns.read("/blobs/list", 0, 8192).unwrap()).unwrap();
        assert!(blobs_list.contains(&expected_uri));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn sys_revoke_immediately_invalidates_cap_across_sessions_and_strict_caps_enforced() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_revoke_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        let signing_key = SigningKey::from_bytes(&[0x88u8; 32]);
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        let seeded = SeededBlobs::from_hashes();
        let revocations = SharedRevocationList::new();
        let mut ns = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "revoke-node",
                String::new(),
                signing_key.clone(),
                &seeded,
                Some(Arc::clone(&store)),
                revocations.clone(),
                Vec::new(),
            ))),
        };

        // Create a --strict-caps session: initially READ|STREAM only (cannot write)
        let strict_deps = test_session_deps(
            signing_key.clone(),
            ns.clone(),
            Arc::clone(&store),
            Arc::new(RwLock::new(BTreeMap::new())),
            revocations.clone(),
            true,
        );
        let mut strict_session = make_session(&strict_deps);
        assert_eq!(
            strict_session.cap.rights,
            Rights::READ.union(Rights::STREAM)
        );

        // Mint a signed CapToken with READ|WRITE on "/"
        let mut token = CapToken::mint(
            node_id,
            NodeId::ANY,
            Rights::ALL,
            0,
            now_unix_secs() + 3600,
            "/",
        )
        .unwrap();
        token.sign(&signing_key);
        let token_bytes = token.to_bytes();

        // Attach the signed CapToken to the strict session
        let mut req_buf = [0u8; 512];
        let mut resp_buf = [0u8; 512];
        let mut w = FrameWriter::new(&mut req_buf, 1, 1, 0, 0).unwrap();
        let mut attach_body = [0u8; AttachReq::ENCODED_LEN];
        AttachReq {
            token_bytes: &token_bytes,
        }
        .encode(&mut attach_body)
        .unwrap();
        w.push_op(Opcode::Attach, 0, Status::Ok, &attach_body)
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = strict_session
            .dispatch(&req_buf[..req_len], &mut resp_buf, now_unix_secs())
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        assert_eq!(
            Status::from_u16(view.ops().next().unwrap().header.status),
            Status::Ok
        );

        // Before revocation: Walk /telemetry/summary succeeds
        let mut walk_body = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/telemetry/summary",
        }
        .encode(&mut walk_body)
        .unwrap();
        let mut w = FrameWriter::new(&mut req_buf, 1, 2, 0, 0).unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..walk_len])
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = strict_session
            .dispatch(&req_buf[..req_len], &mut resp_buf, now_unix_secs())
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        assert_eq!(
            Status::from_u16(view.ops().next().unwrap().header.status),
            Status::Ok
        );

        // Revoke via /sys/revoke using 128-hex-char signature
        let sig_hex = encode_hex(&token.signature);
        assert_eq!(sig_hex.len(), 128);
        ns.write("/sys/revoke", sig_hex.as_bytes()).unwrap();

        // Immediately after revocation: Walk returns Status::Revoked on the active session!
        let mut w = FrameWriter::new(&mut req_buf, 1, 3, 0, 0).unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..walk_len])
            .unwrap();
        let req_len = w.finish().unwrap();
        let resp_len = strict_session
            .dispatch(&req_buf[..req_len], &mut resp_buf, now_unix_secs())
            .unwrap();
        let view = FrameView::parse_and_validate(&resp_buf[..resp_len]).unwrap();
        assert_eq!(
            Status::from_u16(view.ops().next().unwrap().header.status),
            Status::Revoked
        );

        // Raw 64-byte signature also works and invalid input is rejected
        ns.write("/sys/revoke", &[0xABu8; 64]).unwrap();
        assert_eq!(
            ns.write("/sys/revoke", b"not-a-sig"),
            Err(NsError::InvalidBody)
        );

        let status_text = String::from_utf8(ns.read("/sys/revoke", 0, 64).unwrap()).unwrap();
        assert_eq!(status_text, "2 revoked");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_parses_discovery_and_strict_caps_flags() {
        let cli = Cli::try_parse_from([
            "lugosid",
            "--discover-port",
            "8888",
            "--no-discover",
            "--strict-caps",
            "--public-seed",
        ])
        .unwrap();
        assert_eq!(cli.discover_port, 8888);
        assert!(cli.no_discover);
        assert!(cli.strict_caps);
        assert!(cli.public_seed);

        let defaults = Cli::try_parse_from(["lugosid"]).unwrap();
        assert_eq!(defaults.discover_port, 7977);
        assert!(!defaults.no_discover);
        assert!(!defaults.strict_caps);
        assert!(!defaults.public_seed);
    }

    #[test]
    fn wasm_applet_page_and_blob_stat_are_valid() {
        let ns = test_namespace();
        let wasm_bytes = build_kintsugi_shader_wasm();
        assert!(wasm_bytes.starts_with(b"\0asm\x01\x00\x00\x00"));
        assert!(wasm_bytes.len() > 64);

        // /blobs/kintsugi_shader.wasm exists and stats as MimeType::Wasm
        assert!(ns.exists("/blobs/kintsugi_shader.wasm"));
        let stored = ns.read("/blobs/kintsugi_shader.wasm", 0, 65536).unwrap();
        assert_eq!(stored, wasm_bytes);
        let stat = ns.stat("/blobs/kintsugi_shader.wasm").unwrap();
        assert_eq!(stat.mime, sxp_wire::MimeType::Wasm as u16);
        assert_eq!(stat.size, wasm_bytes.len() as u64);

        // /apps/wasm/ui/index decodes cleanly with required nodes
        let ui_bytes = ns.read("/apps/wasm/ui/index", 0, 65536).unwrap();
        let view = UiTreeView::parse(&ui_bytes).unwrap();
        let root = view.node(0).unwrap();
        assert_eq!(view.label(&root), "Kintsugi Native WASM Shader");

        let expected_uri = format_hash_uri(blake3::hash(&wasm_bytes).as_bytes());
        let mut saw_wasm = false;
        let mut saw_cpu_metric = false;
        let mut saw_ping_btn = false;
        for i in 0..view.node_count() {
            let n = view.node(i).unwrap();
            match UiKind::from_u8(n.kind).unwrap() {
                UiKind::WasmApp if view.binding(&n) == expected_uri => saw_wasm = true,
                UiKind::Metric if view.binding(&n) == "live://local/telemetry/cpu" => {
                    saw_cpu_metric = true
                }
                UiKind::Button if view.binding(&n) == "/actions/ping" => saw_ping_btn = true,
                _ => {}
            }
        }
        assert!(saw_wasm, "missing UiKind::WasmApp bound to {expected_uri}");
        assert!(
            saw_cpu_metric,
            "missing CPU Metric bound to live://local/telemetry/cpu"
        );
        assert!(saw_ping_btn, "missing Button bound to /actions/ping");

        // /ui/index dashboard links to xp://local/apps/wasm
        let dash_bytes = ns.read("/ui/index", 0, 65536).unwrap();
        let dash_view = UiTreeView::parse(&dash_bytes).unwrap();
        let has_wasm_link = (0..dash_view.node_count()).any(|i| {
            let n = dash_view.node(i).unwrap();
            UiKind::from_u8(n.kind) == Some(UiKind::Link)
                && dash_view.binding(&n) == "xp://local/apps/wasm"
        });
        assert!(
            has_wasm_link,
            "dashboard missing link to xp://local/apps/wasm"
        );

        // Validate and execute the generated WASM binary in V8 (Node.js) when available
        let wasm_hex = encode_hex(&wasm_bytes);
        let js = r#"
const bytes = Buffer.from(process.argv[1], 'hex');
if (!WebAssembly.validate(bytes)) {
  console.error('WebAssembly.validate returned false');
  process.exit(1);
}
let metricCalls = 0;
let lastAction = -1;
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod, {
  sxp_host: {
    read_metric: () => { metricCalls++; return 37; },
    emit_action: (code) => { lastAction = code; },
  },
});
const { memory, render_frame, trigger_ping } = inst.exports;
const written = render_frame(64, 32, 10, 20, 15);
if (written !== 64 * 32 * 4) {
  console.error('unexpected return value:', written);
  process.exit(2);
}
if (metricCalls !== 1) {
  console.error('read_metric not called:', metricCalls);
  process.exit(3);
}
const fb = new Uint8Array(memory.buffer, 0, written);
let nonZeroRgb = 0;
let goldPixels = 0;
for (let i = 0; i < written; i += 4) {
  const r = fb[i], g = fb[i + 1], b = fb[i + 2], a = fb[i + 3];
  if (a !== 255) {
    console.error('alpha != 255 at byte', i, a);
    process.exit(4);
  }
  if (r > 0 || g > 0 || b > 0) nonZeroRgb++;
  if (r > 180 && g > 130) goldPixels++;
}
if (nonZeroRgb !== 64 * 32 || goldPixels === 0) {
  console.error('pixel check failed:', { nonZeroRgb, goldPixels });
  process.exit(5);
}
// Also test full 240x140 framebuffer
const bigWritten = render_frame(240, 140, 25, 120, 70);
if (bigWritten !== 240 * 140 * 4) {
  console.error('240x140 return mismatch:', bigWritten);
  process.exit(6);
}
trigger_ping(42);
if (lastAction !== 42) {
  console.error('trigger_ping failed:', lastAction);
  process.exit(7);
}
console.log(JSON.stringify({ wasmBytes: bytes.length, written, bigWritten, nonZeroRgb, goldPixels, metricCalls, lastAction }));
"#;
        if let Ok(out) = Command::new("node").args(["-e", js, &wasm_hex]).output() {
            assert!(
                out.status.success(),
                "Node.js WebAssembly verification failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn cli_parses_http_bridge_and_sys_stats_exists() {
        let cli = Cli::try_parse_from(["lugosid", "--http-bridge", "127.0.0.1:7980"]).unwrap();
        assert_eq!(cli.http_bridge.as_deref(), Some("127.0.0.1:7980"));

        let defaults = Cli::try_parse_from(["lugosid"]).unwrap();
        assert!(defaults.http_bridge.is_none());

        let ns = test_namespace();
        assert!(ns.exists("/sys/stats"));
        let stats_txt = String::from_utf8(ns.read("/sys/stats", 0, 2048).unwrap()).unwrap();
        assert!(stats_txt.contains("frames_in:"));
        assert!(stats_txt.contains("ops_ok:"));
        assert!(stats_txt.contains("cache_hits:"));
        assert!(stats_txt.contains("bytes_read:"));
        assert!(stats_txt.contains("bytes_written:"));
        assert!(stats_txt.contains("revocations_blocked:"));
        assert!(stats_txt.contains("udp_peers:"));
        assert!(stats_txt.contains("mounted_peers:"));
        assert!(stats_txt.contains("compression: enabled"));
    }

    #[test]
    fn dispatch_with_compression_handles_compressed_req_and_compresses_large_resp() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_comp_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        let signing_key = SigningKey::from_bytes(&[0x91u8; 32]);
        let ns = test_namespace();
        let big_text = "lugosi-zero-copy-x9-telemetry-line\n".repeat(40);
        ns.inner
            .write()
            .unwrap()
            .mem
            .insert("/telemetry/big", big_text.as_bytes().to_vec());

        let deps = test_session_deps(
            signing_key,
            ns,
            store,
            Arc::new(RwLock::new(BTreeMap::new())),
            SharedRevocationList::new(),
            false,
        );
        let mut session = make_session(&deps);

        // Build a Walk+Read+Clunk request (padded with a compressed write request first)
        let mut req_buf = [0u8; 256];
        let mut w = FrameWriter::new(&mut req_buf, 1, 1, 0, 0).unwrap();
        let mut walk_buf = [0u8; 64];
        let walk_len = WalkReq {
            new_fid: 1,
            path: "/telemetry/big",
        }
        .encode(&mut walk_buf)
        .unwrap();
        let mut read_buf = [0u8; ReadReq::ENCODED_LEN];
        ReadReq {
            offset: 0,
            max_len: 4096,
        }
        .encode(&mut read_buf)
        .unwrap();
        w.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk_len])
            .unwrap()
            .push_op(Opcode::Read, 1, Status::Ok, &read_buf)
            .unwrap()
            .push_op(Opcode::Clunk, 1, Status::Ok, &[])
            .unwrap();
        let req_len = w.finish().unwrap();

        let mut resp_buf = vec![0u8; MAX_RESP_BUF];
        let resp_len =
            dispatch_with_compression(&mut session, &req_buf[..req_len], &mut resp_buf, 100)
                .unwrap();

        // Response payload (>128B, highly repetitive) must be compressed with flags::COMPRESSED
        assert_ne!(resp_buf[5] & flags::COMPRESSED, 0);
        assert!(resp_len < big_text.len());

        let mut decomp = vec![0u8; MAX_RESP_BUF];
        let decomp_len =
            sxp_wire::decompress_frame_payload(&resp_buf[..resp_len], &mut decomp).unwrap();
        let view = FrameView::parse_and_validate(&decomp[..decomp_len]).unwrap();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[1].body, big_text.as_bytes());

        // Also test incoming compressed request (Write of repetitive data)
        let write_data = "repeated-inbound-payload-".repeat(20);
        let mut raw_write_req = vec![0u8; 1024];
        let mut w2 = FrameWriter::new(&mut raw_write_req, 1, 2, 0, 0).unwrap();
        let walk2_len = WalkReq {
            new_fid: 2,
            path: "/actions/infer",
        }
        .encode(&mut walk_buf)
        .unwrap();
        w2.push_op(Opcode::Walk, 0, Status::Ok, &walk_buf[..walk2_len])
            .unwrap()
            .push_op(Opcode::Write, 2, Status::Ok, write_data.as_bytes())
            .unwrap()
            .push_op(Opcode::Clunk, 2, Status::Ok, &[])
            .unwrap();
        let raw_write_len = w2.finish().unwrap();
        let mut comp_req = vec![0u8; 1024];
        let comp_req_len =
            sxp_wire::compress_frame_payload(&raw_write_req[..raw_write_len], &mut comp_req)
                .unwrap();
        assert_ne!(comp_req[5] & flags::COMPRESSED, 0);

        let resp2_len =
            dispatch_with_compression(&mut session, &comp_req[..comp_req_len], &mut resp_buf, 101)
                .unwrap();
        let mut decomp2 = vec![0u8; MAX_RESP_BUF];
        let decomp2_len =
            sxp_wire::decompress_frame_payload(&resp_buf[..resp2_len], &mut decomp2).unwrap();
        let view2 = FrameView::parse_and_validate(&decomp2[..decomp2_len]).unwrap();
        let ops2: Vec<_> = view2.ops().collect();
        assert_eq!(Status::from_u16(ops2[1].header.status), Status::Ok);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    async fn send_raw_http(addr: SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn http_bridge_serves_200_etag_304_hash_blob_404_and_405() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_http_bridge_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let mut disk_store = DiskBlobStore::open(&tmp_dir).unwrap();
        let blob_payload = b"immutable-http-bridge-blob-payload";
        let blob_meta = disk_store.put(blob_payload).unwrap();
        let blob_hex = encode_hex(&blob_meta.root_hash);
        let blobs = Arc::new(RwLock::new(disk_store));

        let ns = test_namespace();
        ns.inner
            .write()
            .unwrap()
            .mem
            .insert("/telemetry/summary", b"node=bridge-unit cpu=0.42".to_vec());
        let dyn_ns = DynamicNamespace::new(ns.clone(), Arc::new(RwLock::new(BTreeMap::new())));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_ns = dyn_ns.clone();
        let srv_blobs = Arc::clone(&blobs);
        let server_task = tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(handle_http_bridge_conn(
                        stream,
                        srv_ns.clone(),
                        Arc::clone(&srv_blobs),
                    ));
                }
            }
        });

        // 1. GET / -> maps to /telemetry/summary with 200 OK, ETag, Content-Type, X-Protocol-Bridge
        let r1 = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "r1={r1}");
        assert!(r1.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(r1.contains("X-Protocol-Bridge: X9-to-HTTP\r\n"));
        let expected_etag = encode_hex(blake3::hash(b"node=bridge-unit cpu=0.42").as_bytes());
        assert!(r1.contains(&format!("ETag: \"blake3:{expected_etag}\"\r\n")));
        assert!(r1.ends_with("\r\n\r\nnode=bridge-unit cpu=0.42"));

        // 2. Conditional GET with quoted If-None-Match -> 304 Not Modified with 0-byte body
        let r2 = send_raw_http(
            addr,
            &format!(
                "GET /telemetry/summary HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"blake3:{expected_etag}\"\r\n\r\n"
            ),
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 304 Not Modified\r\n"), "r2={r2}");
        assert!(r2.contains("Content-Length: 0\r\n"));
        assert!(r2.contains("X-Protocol-Bridge: X9-to-HTTP\r\n"));
        assert!(r2.ends_with("\r\n\r\n"));

        // 3. Conditional GET with unquoted If-None-Match: blake3:<etag> -> 304 Not Modified
        let r3 = send_raw_http(
            addr,
            &format!(
                "GET /telemetry/summary HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: blake3:{expected_etag}\r\n\r\n"
            ),
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 304 Not Modified\r\n"), "r3={r3}");

        // 4. GET /hash/<blake3> -> immutable 200 OK with Cache-Control
        let r4 = send_raw_http(
            addr,
            &format!("GET /hash/{blob_hex} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 200 OK\r\n"), "r4={r4}");
        assert!(r4.contains("Cache-Control: public, max-age=31536000, immutable\r\n"));
        assert!(r4.contains(&format!("ETag: \"blake3:{blob_hex}\"\r\n")));
        assert!(r4.contains("X-Protocol-Bridge: X9-to-HTTP\r\n"));
        assert!(r4.ends_with("\r\n\r\nimmutable-http-bridge-blob-payload"));

        // 5. Missing path -> 404 Not Found
        let r5 = send_raw_http(
            addr,
            "GET /does/not/exist HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 404 Not Found\r\n"), "r5={r5}");

        // 6. Non-GET method -> 405 Method Not Allowed
        let r6 = send_raw_http(
            addr,
            "POST /actions/ping HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            r6.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "r6={r6}"
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn net_gossip_exports_signed_peer_table_decodable_by_gossip_verifier() {
        let ns = test_namespace();
        let self_noise = [0xAAu8; 32];
        let self_addr: SocketAddr = "100.64.0.10:7978".parse().unwrap();
        let peer_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let peer_entry = PeerEntry {
            beacon: PeerBeacon::new_signed(
                "headscale-gpu",
                &peer_sk,
                [0xBBu8; 32],
                7988,
                7989,
                now_unix_secs(),
            ),
            addr: "100.64.0.20:7988".parse().unwrap(),
        };

        {
            let mut state = ns.inner.write().unwrap();
            state.noise_pubkey = self_noise;
            state.udp_addr = self_addr;
            state.ws_port = 7979;
            state
                .gossip_peers
                .insert(peer_entry.beacon.node_id, peer_entry.clone());
        }

        assert!(ns.exists("/net/gossip"));
        let raw = ns.read("/net/gossip", 0, 65536).unwrap();
        assert_eq!(&raw[0..4], &sxp_transport::gossip::GOSSIP_MAGIC);

        let decoded = decode_and_verify_peer_table(&raw, now_unix_secs(), DEFAULT_MAX_SKEW_SECS);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].beacon.name, "unit");
        assert_eq!(decoded[0].beacon.noise_pubkey, self_noise);
        assert_eq!(decoded[0].addr, self_addr);
        assert_eq!(decoded[1], peer_entry);
    }

    #[test]
    fn blobs_have_lists_seeded_and_newly_put_blobs() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lugosid_blobs_have_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let mut disk_store = DiskBlobStore::open(&tmp_dir).unwrap();
        let seeded = SeededBlobs::seed_disk_store(&mut disk_store).unwrap();
        let blobs_list = format_blobs_list(&disk_store);
        let store = Arc::new(RwLock::new(disk_store));

        let signing_key = SigningKey::from_bytes(&[0x56u8; 32]);
        let mut ns = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "have-node",
                blobs_list,
                signing_key,
                &seeded,
                Some(Arc::clone(&store)),
                SharedRevocationList::new(),
                Vec::new(),
            ))),
        };

        assert!(ns.exists("/blobs/have"));
        let initial_have = String::from_utf8(ns.read("/blobs/have", 0, 16384).unwrap()).unwrap();
        let lines: Vec<&str> = initial_have.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "expected 3 seeded blobs in /blobs/have: {initial_have}"
        );
        for line in &lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(
                parts.len(),
                3,
                "expected '<hex> <len> <chunks>', got '{line}'"
            );
            assert_eq!(parts[0].len(), 64);
            assert!(parts[1].parse::<usize>().unwrap() > 0);
            assert!(parts[2].parse::<u32>().unwrap() >= 1);
        }

        // Write via /blobs/put and verify /blobs/have updates immediately
        let extra = b"swarm-availability-test-payload";
        let extra_hex = encode_hex(blake3::hash(extra).as_bytes());
        ns.write("/blobs/put", extra).unwrap();
        let updated_have = String::from_utf8(ns.read("/blobs/have", 0, 16384).unwrap()).unwrap();
        assert!(
            updated_have.contains(&format!("{extra_hex} {} 1", extra.len())),
            "missing new blob in /blobs/have: {updated_have}"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_parses_seed_and_ollama_flags_and_gpu_probe_works() {
        let key_a = "11".repeat(32);
        let key_b = "22".repeat(32);
        let seed_v4 = format!("100.64.0.1:7978:{key_a}");
        let seed_v6 = format!("[fd7a:115c:a1e0::1]:7978:{key_b}");

        let cli = Cli::try_parse_from([
            "lugosid",
            "--seed",
            &seed_v4,
            "--seed",
            &seed_v6,
            "--ollama-url",
            "http://127.0.0.1:11434",
        ])
        .unwrap();
        assert_eq!(cli.seeds.len(), 2);
        assert_eq!(cli.ollama_url.as_deref(), Some("http://127.0.0.1:11434"));

        let s0 = parse_seed_spec(&cli.seeds[0]).unwrap();
        assert_eq!(s0.addr, "100.64.0.1:7978".parse::<SocketAddr>().unwrap());
        assert_eq!(s0.pubkey, [0x11u8; 32]);

        let s1 = parse_seed_spec(&cli.seeds[1]).unwrap();
        assert_eq!(
            s1.addr,
            "[fd7a:115c:a1e0::1]:7978".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(s1.pubkey, [0x22u8; 32]);

        assert!(parse_seed_spec("invalid-seed").is_err());
        assert!(parse_seed_spec("100.64.0.1:7978:deadbeef").is_err());

        let (temp, metrics) = probe_gpu_telemetry();
        assert!(!temp.is_empty());
        assert!(metrics.contains("gpu="));

        // Ollama JSON helper sanity check
        assert_eq!(
            extract_json_string_field(
                r#"{"model":"llama3.2","response":"hello \"x9\"\nworld"}"#,
                "response"
            ),
            Some("hello \"x9\"\nworld".to_string())
        );
    }

    #[test]
    fn read_only_dir_namespace_serves_files_stat_ranges_sxui_and_blocks_traversal() {
        let base = std::env::temp_dir().join(format!(
            "lugosid_serve_dir_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("site");
        let outside = base.join("secret.txt");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();

        fs::write(&outside, b"TOP_SECRET_OUTSIDE_ROOT").unwrap();
        fs::write(root.join("README.md"), b"# Hello X9\n0123456789abcdef").unwrap();
        fs::write(root.join("data.json"), br#"{"ok":true}"#).unwrap();
        fs::write(root.join("app.wasm"), b"\0asm\x01\x00\x00\x00").unwrap();
        fs::write(root.join("sub/pic.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();
        fs::write(root.join("raw.bin"), b"\xff\xfe\xfd\x00").unwrap();
        fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main").unwrap();
        fs::write(
            root.join("node_modules/pkg/index.js"),
            b"module.exports = 1;",
        )
        .unwrap();
        fs::write(root.join("target/debug/out"), b"build").unwrap();

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&outside, root.join("escape_link.txt"));
        }

        let mut dir_ns = ReadOnlyDirNamespace::new(&root, "/site", "xp://local/site").unwrap();

        // 1. Byte-range read(offset, max_len)
        let slice = dir_ns.read("/site/README.md", 11, 10).unwrap();
        assert_eq!(slice, b"0123456789");
        let eof = dir_ns.read("/site/README.md", 9999, 64).unwrap();
        assert!(eof.is_empty());

        // 2. Real NodeStat (size, mtime, BLAKE3 ETag, MIME, read-only mode)
        let md_stat = dir_ns.stat("/site/README.md").unwrap();
        assert_eq!(md_stat.size, b"# Hello X9\n0123456789abcdef".len() as u64);
        assert!(md_stat.mtime > 0);
        assert_eq!(
            md_stat.etag,
            *blake3::hash(b"# Hello X9\n0123456789abcdef").as_bytes()
        );
        assert_eq!(MimeType::from_u16(md_stat.mime), MimeType::Markdown);
        assert_eq!(md_stat.mode, node_mode::READABLE);

        assert_eq!(
            MimeType::from_u16(dir_ns.stat("/site/data.json").unwrap().mime),
            MimeType::Json
        );
        assert_eq!(
            MimeType::from_u16(dir_ns.stat("/site/app.wasm").unwrap().mime),
            MimeType::Wasm
        );
        assert_eq!(
            MimeType::from_u16(dir_ns.stat("/site/sub/pic.png").unwrap().mime),
            MimeType::Png
        );
        assert_eq!(
            MimeType::from_u16(dir_ns.stat("/site/raw.bin").unwrap().mime),
            MimeType::OctetStream
        );

        // 3. Writes strictly rejected
        assert_eq!(
            dir_ns.write("/site/README.md", b"nope"),
            Err(NsError::ReadOnly)
        );

        // 4. Listing skips .git, node_modules, target and includes /site/ui/index
        let listed = dir_ns.list("/site");
        assert!(listed.contains(&"/site/README.md".to_string()));
        assert!(listed.contains(&"/site/sub/pic.png".to_string()));
        assert!(listed.contains(&"/site/ui/index".to_string()));
        assert!(!listed.iter().any(|p| p.contains(".git")));
        assert!(!listed.iter().any(|p| p.contains("node_modules")));
        assert!(!listed.iter().any(|p| p.contains("target")));

        // 5. Auto-generated binary SXUI at /site/ui/index
        let ui_stat = dir_ns.stat("/site/ui/index").unwrap();
        assert_eq!(MimeType::from_u16(ui_stat.mime), MimeType::Sxui);
        let ui_bytes = dir_ns.read("/site/ui/index", 0, 65536).unwrap();
        assert!(ui_bytes.starts_with(b"SXUI"));
        let view = UiTreeView::parse(&ui_bytes).unwrap();
        let mut found_readme_link = false;
        for i in 0..view.node_count() {
            let n = view.node(i).unwrap();
            if UiKind::from_u8(n.kind) == Some(UiKind::Link)
                && view.binding(&n) == "xp://local/site/README.md"
            {
                found_readme_link = true;
                assert!(view.label(&n).contains("README.md"));
            }
        }
        assert!(
            found_readme_link,
            "SXUI index must link to xp://local/site/README.md"
        );

        // 6. Strict traversal & symlink escape rejection
        assert_eq!(
            dir_ns.read("/site/../secret.txt", 0, 64),
            Err(NsError::PermissionDenied)
        );
        assert_eq!(
            dir_ns.read("/site/sub/../../secret.txt", 0, 64),
            Err(NsError::PermissionDenied)
        );
        assert_eq!(
            dir_ns.stat("/site/../secret.txt"),
            Err(NsError::PermissionDenied)
        );
        assert!(!dir_ns.exists("/site/../secret.txt"));
        #[cfg(unix)]
        {
            assert_eq!(
                dir_ns.read("/site/escape_link.txt", 0, 64),
                Err(NsError::PermissionDenied)
            );
            assert!(!dir_ns.exists("/site/escape_link.txt"));
        }

        // 7. DynamicNamespace integration + CLI flag parsing
        let ns = test_namespace();
        let dyn_ns = DynamicNamespace::new(ns, Arc::new(RwLock::new(BTreeMap::new())))
            .with_serve_dir(Some(dir_ns));
        assert!(dyn_ns.exists("/site/README.md"));
        assert_eq!(
            dyn_ns.read("/site/../secret.txt", 0, 64),
            Err(NsError::PermissionDenied)
        );
        let root_ls = String::from_utf8(dyn_ns.read("/_ls", 0, 65536).unwrap()).unwrap();
        assert!(root_ls.contains("/site/README.md"));
        assert!(root_ls.contains("/site/ui/index"));

        let parsed = Cli::try_parse_from(["x9d", "--serve-dir", "/tmp/demo"]).unwrap();
        assert_eq!(parsed.serve_dir, Some(PathBuf::from("/tmp/demo")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn actions_wasm_executes_verified_blob_with_fuel_metering() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "x9_wasm_edge_test_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = Arc::new(RwLock::new(DiskBlobStore::open(&tmp_dir).unwrap()));

        // Minimal valid WASM module: (func (export "run") (param i32) (result i32) (i32.add (i32.mul (local.get 0) (i32.const 2)) (i32.const 1)))
        let mut wasm_double_plus_one = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        // Type section (id=1): 1 type: (i32) -> i32
        push_wasm_section(&mut wasm_double_plus_one, 1, &[1, 0x60, 1, 0x7F, 1, 0x7F]);
        // Function section (id=3): 1 func of type 0
        push_wasm_section(&mut wasm_double_plus_one, 3, &[1, 0]);
        // Export section (id=7): export "run" as func 0
        let mut exp = vec![1];
        push_wasm_str(&mut exp, "run");
        exp.extend_from_slice(&[0x00, 0x00]);
        push_wasm_section(&mut wasm_double_plus_one, 7, &exp);
        // Code section (id=10): 0 locals, local.get 0, i32.const 2, i32.mul, i32.const 1, i32.add, end
        let body = [0x00, 0x20, 0x00, 0x41, 0x02, 0x6C, 0x41, 0x01, 0x6A, 0x0B];
        let mut code = vec![1, body.len() as u8];
        code.extend_from_slice(&body);
        push_wasm_section(&mut wasm_double_plus_one, 10, &code);

        // Minimal infinite-loop WASM module: (func (export "run") (result i32) (loop $L (br $L)) (i32.const 0))
        let mut wasm_loop = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        push_wasm_section(&mut wasm_loop, 1, &[1, 0x60, 0, 1, 0x7F]);
        push_wasm_section(&mut wasm_loop, 3, &[1, 0]);
        push_wasm_section(&mut wasm_loop, 7, &exp);
        let loop_body = [0x00, 0x03, 0x40, 0x0C, 0x00, 0x0B, 0x41, 0x00, 0x0B];
        let mut loop_code = vec![1, loop_body.len() as u8];
        loop_code.extend_from_slice(&loop_body);
        push_wasm_section(&mut wasm_loop, 10, &loop_code);

        let (ok_uri, loop_uri) = {
            let mut s = store.write().unwrap();
            let m1 = s.put(&wasm_double_plus_one).unwrap();
            let m2 = s.put(&wasm_loop).unwrap();
            (
                format_hash_uri(&m1.root_hash),
                format_hash_uri(&m2.root_hash),
            )
        };

        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let seeded = SeededBlobs::from_hashes();
        let mut ns = SharedNamespace {
            inner: Arc::new(RwLock::new(NodeState::new(
                "wasm-unit",
                String::new(),
                signing_key,
                &seeded,
                Some(Arc::clone(&store)),
                SharedRevocationList::new(),
                Vec::new(),
            ))),
        };

        assert!(ns.exists("/actions/wasm"));
        assert!(ns.exists("/actions/wasm/out"));

        // 1. Valid WASM module with arg 20 -> 20 * 2 + 1 = 41
        ns.write("/actions/wasm", format!("{ok_uri} 20").as_bytes())
            .unwrap();
        let out = String::from_utf8(ns.read("/actions/wasm/out", 0, 512).unwrap()).unwrap();
        assert!(
            out.starts_with("ok | hash="),
            "unexpected wasm output: {out}"
        );
        assert!(
            out.contains("| result=41 |"),
            "expected result=41, got: {out}"
        );
        assert!(
            out.contains("| fuel_used="),
            "expected fuel_used, got: {out}"
        );

        // 2. Infinite loop WASM module -> killed cleanly by fuel meter
        ns.write("/actions/wasm", loop_uri.as_bytes()).unwrap();
        let out_loop = String::from_utf8(ns.read("/actions/wasm/out", 0, 512).unwrap()).unwrap();
        assert!(
            out_loop.starts_with("error | fuel_exhausted |"),
            "expected fuel_exhausted, got: {out_loop}"
        );

        // 3. Missing blob URI -> structured not_found error
        let missing_uri = format_hash_uri(&[0xEEu8; 32]);
        ns.write("/actions/wasm", missing_uri.as_bytes()).unwrap();
        let out_missing = String::from_utf8(ns.read("/actions/wasm/out", 0, 512).unwrap()).unwrap();
        assert!(
            out_missing.starts_with("error | not_found |"),
            "expected not_found, got: {out_missing}"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
