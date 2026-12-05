# SXP (X9) — SexOS & Lugosi Native Protocol Specification

**Status:** RFC v1.0 (Implemented & Verified)  
**Workspace:** `xirtus/x9` (`crates/sxp-*`, `crates/lugosid`, `crates/sxp-cli`, `crates/sxp-bench`)  
**Targets:** SexOS (`#![no_std]` SASOS PDX servers: `sexnet`, `sexdisplay`), Lugosi Fleet Daemons (`lugosid` on macOS/Linux), X9 CLI (`sxp-cli`), Kintsugi Mesh Browser (`kintsugi/`)  
**Benchmarks:** See [BENCHMARKS.md](./BENCHMARKS.md)

---

## 1. Purpose & Design Pillars

SXP (**Single-Address-Space XIPC Protocol**, codename **X9**) unifies Plan 9's synthetic-file namespaces (`9P`), Gopher's declarative simplicity, BitTorrent/IPFS content addressing, and WireGuard/Noise transport security into a single binary protocol:

1. **Zero-copy `#[repr(C)]` binary wire framing (`sxp-wire`):** Fixed 32-byte `FrameHeader` + 16-byte `OpHeader`, validated in-place at >32M ops/s with zero heap allocations before SexOS PKU domain key handoff.
2. **Pipelined compound operations:** `Walk + Read/CondRead/Write/Stat + Clunk` execute in a single encrypted datagram, eliminating 9P's multi-RTT tax.
3. **Hybrid self-certifying addressing (`sxp-cap`):** Unifies immutable content-addressed blobs (`hash://`), mutable live namespaces/streams (`live://`), attenuated cryptographic capabilities (`cap://`), and human-facing navigation (`xp://`, with `x9://`, `x://`, `sex://` aliases).
4. **End-to-end encrypted multiplexed UDP (`sxp-transport`):** `Noise_IK_25519_ChaChaPoly_BLAKE2s`, WireGuard-style 64-bit `ReplayWindow`, Jacobson/Karels adaptive SRTT, transparent fragmentation, unsolicited `STREAM_PUSH`, and Ed25519-signed `PeerBeacon` LAN auto-discovery.
5. **Declarative binary UI ("Gopher 2.0", `sxp-ui`) + First-Class `hash://` WASM Applets (`sxp-wasm`):** Compact flat `SXUI` scene graphs (~1 KiB) paired with capability-sandboxed, fuel-metered `wasmi` applets (e.g., 511-byte native Kintsugi shader).

---

## 2. Hybrid Addressing Model (`sxp-cap`)

Every resource in X9/SXP is addressed by one of four URI families:

| Scheme | Semantics | Example |
| :--- | :--- | :--- |
| `hash://` | Immutable, content-addressed 256-bit BLAKE3 digest. Fetched in parallel 64 KiB chunks (`HashFetch` / `HashChunk`) and uploaded via `HashPut`. | `hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` |
| `live://` | Mutable Plan 9–style synthetic file or server-pushed stream exported by a node's namespace. | `live://beau-5090/gpu0/queue` |
| `cap://` | Unforgeable, attenuated cryptographic capability token granting scoped access to a namespace subtree. | `cap://ed25519:<node_hex>/<token_b64>` |
| `xp://` | **Canonical** human-facing navigation URI resolving a node (self-certifying ID or local mesh petname) and mounting `/ui/index`. Accepted aliases: `x9://`, `x://`, `sex://`. | `xp://xirtus.dev/fleet` |

---

## 3. Zero-Copy Binary Wire Format (`sxp-wire`)

All multi-byte integers are **little-endian**. Headers are fixed-size, naturally aligned `#[repr(C)]` structs validated in-place with zero heap allocations (`#![no_std]`).

### 3.1 Frame Header (32 bytes, 8-byte aligned)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      magic ("SXP9" = 0x39505853)              |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    version    |     flags     |          op_count             |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         payload_len                           |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         pku_domain                            | 12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               | 16..24
+                        session_id (u64)                       +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               | 24..32
+                           seq (u64)                           +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`magic`**: `0x39505853` (`b"SXP9"` LE).
- **`version`**: `1`.
- **`flags`** (`sxp_wire::flags`):
  - `0x01` `COMPOUND`: Payload contains `op_count` pipelined `OpHeader` + body records.
  - `0x02` `RESPONSE`: Frame is a response matching `seq`.
  - `0x04` `PKU_HANDOFF`: Payload is aligned for direct SexOS PKU domain key flip.
  - `0x08` `STREAM_PUSH`: Unsolicited server-pushed stream frame (`live://` subscription).
  - `0x10` `ENCRYPTED`: Transport-level Noise/AEAD encryption active (omitted on local PDX IPC).
  - `0x20` `COMPRESSED`: Frame payload is compressed using the `#![no_std]` LZ4-style block codec (`compress_frame_payload` / `decompress_frame_payload`).
- **`op_count`**: Number of pipelined operations (`>= 1`).
- **`payload_len`**: Exact byte length of payload following the 32-byte header (compressed length when `flags::COMPRESSED` is set).
- **`pku_domain`**: SexOS PKU domain routing tag (validated against session `CapToken`, never trusted blindly).

### 3.2 Operation Header (16 bytes)

Each operation inside the (uncompressed) payload begins with a 16-byte `OpHeader` followed by `body_len` bytes zero-padded to an 8-byte boundary:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    opcode     |   op_flags    |            status             |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            fid                                |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         body_len                              |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         reserved                              | 12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 3.3 Implemented Opcodes (`Opcode`)

| Opcode | Name | Request / Response Payload |
| :--- | :--- | :--- |
| `0x01` | `Attach` | `AttachReq` (exact 208-byte canonical `CapToken`). Verifies Ed25519 signature, expiry, revocation, and binds session root FID. |
| `0x02` | `Walk` | `WalkReq` (`[new_fid: u32 LE][utf8 path]`). Resolves relative/absolute path from `fid` to `new_fid`. |
| `0x03` | `Mount` | Mount a remote namespace or `hash://` tree onto a local namespace path. |
| `0x04` | `Read` | Standard 8-byte `ReadReq` (`[offset: u32 LE][max_len: u32 LE]`) **or** 40-byte conditional `CondReadReq` (`[offset: u32 LE][max_len: u32 LE][if_none_match: [u8; 32]]`). If the node's BLAKE3 digest matches `if_none_match`, responds with 0-byte body and `Status::NotModified`. |
| `0x05` | `Write` | Typed binary write to `fid` (control files, `/ui/act` `UiActionPayload`, CRDT ops). |
| `0x06` | `StreamSub` | `StreamSubReq` (`[interval_ms: u32 LE][flags: u32 LE]`). Subscribes to unsolicited `STREAM_PUSH` updates on `fid`. |
| `0x07` | `StreamData` | Server-pushed zero-copy stream chunk for an active subscription `fid`. |
| `0x08` | `CapGrant` | `CapGrantReq` (`[subject: 32B][rights: u16][expires_at: u64][prefix_len: u16][prefix]`). Mints and signs an attenuated child `CapToken`. |
| `0x09` | `HashFetch` | `HashFetchReq` (`[digest: 32B][chunk_index: u32 LE]`, 36 B). Requests a 64 KiB BLAKE3-verified chunk. |
| `0x0A` | `HashChunk` | `HashChunkResp` (`[digest: 32B][chunk_index: u32][total_chunks: u32][data...]`, 40 B header + chunk). |
| `0x0B` | `Clunk` | Releases `fid` and cancels any associated stream subscription. |
| `0x0C` | `Stat` | Empty request body → returns fixed 64-byte `NodeStat` (`size: u64`, `mtime: u64`, `etag: [u8; 32]`, `mime: u16` [`MimeType`], `mode: u16` [`node_mode`], `reserved: [u8; 12]`). |
| `0x0D` | `HashPut` | `HashPutReq` (`[digest: 32B][chunk_index: u32][total_chunks: u32][data...]`, 40 B header + chunk). Uploads content-addressed 64 KiB chunks; final chunk verifies full BLAKE3 root digest. |
| `0x0E` | `Create` | fid = directory. `CreateReq` (`[kind: u8 (0 file, 1 dir)][name...]`). Needs `c` on the new path; `Exists` if taken. |
| `0x0F` | `Unlink` | fid = directory. `UnlinkReq` (`[name...]`). Removes a file or empty directory (`NotEmpty` otherwise). Needs `d`. |
| `0x10` | `Rename` | fid = source directory. `RenameReq` (`[to_dir_fid: u32][flags: u32 (1 = REPLACE)][from_len: u16][from...][to...]`). Atomic. Needs `d` on the source, `c` on the target (and `d` on it when replacing). |
| `0x11` | `StageOpen` | fid = target directory. `StageOpenReq` (`[digest: 32B BLAKE3][size: u64][flags: u32 (1 = REPLACE)][name...]`) → `StageOpenResp` (`[stage_id: u32][have: u64]`). Starts or resumes an upload; `have` says where to continue. Needs `w`+`c`. |
| `0x12` | `StageChunk` | fid = stage id. `StageChunkReq` (`[offset: u64][data...]`) → `[have: u64]`. In order only (`WrongOffset` + `have` otherwise); BLAKE3 runs as bytes arrive. |
| `0x13` | `CommitPath` | fid = stage id, empty body. Checks size + BLAKE3, re-checks rights, then links the staged file at its path in one atomic step: readers see the old file or the whole new one. |
| `0x14` | `List` | fid = directory. `ListReq` (`[start: u32][max_entries: u32]`, or empty) → `[next: u32 (0 = done)]` + `DirEntry` records (`[kind: u8][size: u64][mtime: u64][name_len: u16][name...]`). Needs `r`. |
| `0xFF` | `Error` | Structured error status + optional UTF-8 diagnostic. |

Names in `Create`/`Unlink`/`Rename`/`StageOpen` are one path segment under a directory fid: never `/`, `\\`, `.`, `..`, empty, NUL, or over 255 bytes (`payload::valid_name`).

### 3.4 Status Codes (`Status`)

| Code | Name | Meaning |
| :--- | :--- | :--- |
| `0` | `Ok` | Operation succeeded. |
| `1` | `NotFound` | Path or BLAKE3 blob/chunk not found. |
| `2` | `PermissionDenied` | Capability lacks required `Rights` or path escapes `path_prefix`. |
| `3` | `InvalidFid` | Unknown or clunked FID. |
| `4` | `InvalidFrame` | Malformed wire frame or payload. |
| `5` | `CapExpired` | `CapToken::expires_at` exceeded. |
| `6` | `PkuViolation` | Frame `pku_domain` mismatches `CapToken::pku_domain`. |
| `7` | `Busy` | Resource temporarily busy. |
| `8` | `Unsupported` | Operation not supported by target handler. |
| `9` | `NotModified` | Conditional `Read` (`CondReadReq`) matched current BLAKE3 ETag; 0-byte body returned. |
| `10` | `Revoked` | `CapToken` signature was explicitly revoked via `RevocationChecker` / session revocation set. |
| `11` | `Exists` | The name is already taken (`Create`, `Rename`/`CommitPath` without REPLACE). |
| `12` | `NotEmpty` | `Unlink` of a directory that still holds entries. |
| `13` | `HashMismatch` | Staged bytes do not match the announced BLAKE3; the stage is discarded. |
| `14` | `WrongOffset` | Stage chunk out of order, or commit before all bytes arrived; body = `have: u64`. |
| `255` | `Internal` | Internal server error. |

### 3.5 Built-In `#![no_std]` LZ4-Style Block Compression (`flags::COMPRESSED`)

`sxp-wire::compress` provides a zero-allocation, bounds-checked LZ4-style block codec using a fixed `[u16; 1024]` stack hash table:

- **Wire layout:** `[uncompressed_len: u32 LE]` followed by LZ4-style `(token, [ext_lit_len], literals, offset: u16 LE, [ext_match_len])` sequences.
- **Opportunistic threshold:** `compress_frame_payload` only sets `flags::COMPRESSED` (`0x20`) when `payload_len > 128` and compression reduces payload size by at least **12%** (`compressed_len <= payload_len * 0.88`). Otherwise the frame is sent uncompressed.
- **Safety:** `decompress_block` performs checked arithmetic and bounds verification on every literal and back-reference copy, guaranteeing zero panics on adversarial inputs.

---

## 4. Encrypted Multiplexed UDP Transport & Discovery (`sxp-transport`)

### 4.1 `Noise_IK` Datagram Framing & Anti-Replay
- **Handshake:** `Noise_IK_25519_ChaChaPoly_BLAKE2s` (1-RTT mutual authentication using server static X25519 public key).
- **Data Datagram Header (17 bytes):** `[tag=0x03: 1B][msg_id: u32 LE][frag_idx: u16 LE][frag_total: u16 LE][nonce: u64 LE]` followed by ChaCha20-Poly1305 ciphertext + 16-byte AEAD tag.
- **Transparent Fragmentation:** Frames larger than 8,192 B plaintext (such as 64 KiB `HashChunk` payloads) are automatically fragmented and reassembled so datagrams stay safely below macOS's 9,216 B `net.inet.udp.maxdgram` limit.
- **WireGuard-Style 64-bit `ReplayWindow`:** O(1), zero-allocation sliding bitmap (`last_seq: u64`, `bitmap: u64`) checked pre-decryption (`would_accept`) to drop stale/replayed datagrams cheaply, and advanced (`check_and_update`) **only after** AEAD authentication succeeds.
- **Multiplexing & Push:** `SxpUdpClient` demultiplexes concurrent in-flight requests by `FrameHeader::seq` with zero head-of-line blocking, and routes unsolicited `flags::STREAM_PUSH` frames to broadcast subscribers (`subscribe_pushes`).

### 4.2 Jacobson/Karels Adaptive SRTT (`RttEstimator`)
- Implements RFC 6298 EWMA (`alpha = 1/8`, `beta = 1/4`) with Karn's algorithm (only unambiguous first-attempt completions update `srtt` / `rttvar`).
- Adaptive retransmission timeout: `RTO = clamp(srtt + 4 * rttvar, 40ms, 2000ms)` with exponential backoff on retries.

### 4.3 Parallel Swarm Blob Fetch (`fetch_blob_parallel`)
- Fetches chunk 0 to learn `total_chunks`, then pipelines remaining 64 KiB `HashFetch` requests across one or more `SxpUdpClient` peers with a bounded sliding window (`window.clamp(1, 32)`), reassembling out-of-order chunks via `BlobAssembler` and verifying the full 256-bit BLAKE3 root digest.

### 4.4 Ed25519-Signed LAN Peer Discovery (`PeerBeacon`)
- Nodes broadcast signed UDP beacons (`magic = "SXPB"`):
  `[magic: 4B][name_len: u16][name: utf8][node_id: 32B Ed25519][noise_pubkey: 32B X25519][udp_port: u16][ws_port: u16][timestamp: u64][signature: 64B Ed25519]`.
- Receivers strictly verify the Ed25519 signature against `node_id` and enforce timestamp freshness (`DEFAULT_MAX_SKEW_SECS = 300s`) before accepting a peer.

---

## 5. Capability Security & Per-Process Namespaces (`sxp-cap`, `sxp-ns`)

- **Self-Certifying Identity:** Every node is its 32-byte Ed25519 public key (`NodeId`).
- **Attenuated `CapToken` (208 bytes):** `issuer (32B) | subject (32B) | rights (u16) | prefix_len (u8) | pad (u8) | pku_domain (u32) | expires_at (u64) | path_prefix (64B) | signature (64B)`.
- **Monotonic Attenuation & Revocation:** `CapToken::attenuate` enforces strict narrowing of `Rights`, `path_prefix` (blocking `..` traversal), and `expires_at`. `Session` enforces live revocation via `RevocationChecker` (`Status::Revoked`) and tracks per-session `SessionStats` (`frames_in`, `ops_ok`, `ops_err`, `cache_hits`, `bytes_read`, `bytes_written`, `revocations_blocked`).
- **Rights and `ops=` letters:** `r` read, `w` write, `c` create, `d` delete/rename, `s` stream, `x` exec, `g` delegate (`Rights::from_ops` / `to_ops`). A writable share is `cap://x9/<host>/<subpath>?ops=rwcd&exp=<ts>`; a typo or repeated letter is refused rather than guessed. Namespaces opt into writes through `Namespace::create`/`unlink`/`rename`/`list_dir`/`stage_*` (default: `Unsupported`).
- **Plan 9 MountTable:** Supports `BindMode::Replace`, `Before`, and `After` union mounts over any `Namespace` implementation.

---

## 6. Declarative Binary UI (`sxp-ui`) & First-Class `hash://` WASM Applets (`sxp-wasm`)

- **Binary Scene Graph (`SXUI`):** 16-byte `UiTreeHeader` + flat array of 32-byte `UiNode` records + trailing UTF-8 string arena. Zero pointer chasing, zero heap allocation to validate (`UiTreeView::parse`).
- **18 Semantic `UiKind`s (`0x01..=0x12`):** `StackV`, `StackH`, `Grid`, `Text`, `Metric`, `Button`, `Input`, `Canvas3D`, `StreamView`, `Link`, `List`, `Image`, `Video`, `Audio`, `RichText`, `FileTree`, `WasmApp`, `PresenceBar`.
- **First-Class `hash://` WASM Applets (`sxp-wasm`):** A `UiKind::WasmApp` node binds to an immutable `hash://blake3:<hex>` WASM binary (such as Lugosi's 511-byte native Kintsugi shader). The host verifies the BLAKE3 digest and executes the module inside a fuel-metered `wasmi` sandbox whose only I/O is capability-attenuated `Namespace` host calls (`read`, `write`, `emit_ui`).

---

## 7. Optional Read-Only HTTP→X9 Bridge (`lugosid --http-bridge`)

To ease migration and allow legacy tools (`curl`, browsers, monitoring scrapers) to inspect X9 nodes without adding external HTTP server dependencies, `lugosid` optionally binds a lightweight, zero-extra-crate read-only HTTP/1.1→X9 bridge (`--http-bridge <addr>`):

- **Read-only (`GET` only):** Non-`GET` methods return `405 Method Not Allowed`.
- **Content-addressed blobs (`/hash/<64-hex>`):** Serves verified BLAKE3 blobs with `ETag: "blake3:<hex>"`, `Cache-Control: public, max-age=31536000, immutable`, and `304 Not Modified` on `If-None-Match`.
- **Namespace reads (`/<path>`):** Maps directly to `Namespace::stat` + `Namespace::read`, emitting canonical `Content-Type` from `NodeStat::mime`, `ETag: "blake3:<hex>"`, and `304 Not Modified` when `If-None-Match` matches.

---

## 8. Workspace Architecture

```text
Lugosi/
├── Cargo.toml                  # Rust workspace root (12 crates)
├── crates/
│   ├── sxp-wire/               # #![no_std] #[repr(C)] framing, opcodes, NodeStat, CondReadReq, LZ codec
│   ├── sxp-cap/                # #![no_std] Hybrid URIs (xp/x9/x/sex/hash/live/cap), Ed25519 CapToken
│   ├── sxp-ui/                 # #![no_std] Gopher 2.0 binary SXUI scene graph (18 UiKinds)
│   ├── sxp-ns/                 # #![no_std] Plan 9 MountTable, Session dispatcher, Stat/Revocation/Stats
│   ├── sxp-blob/               # BLAKE3 64 KiB chunk store (MemBlobStore, DiskBlobStore, BlobAssembler)
│   ├── sxp-transport/          # Noise_IK UDP, ReplayWindow, adaptive SRTT, PeerBeacon, parallel fetch
│   ├── sxp-crdt/               # Collaborative CRDT document state synced over live://
│   ├── sxp-drive/              # Hierarchical drive/file tree synced over X9
│   ├── sxp-wasm/               # Fuel-metered, capability-sandboxed wasmi host for hash:// WASM applets
│   ├── lugosid/                # Full X9 fleet daemon (UDP+Noise_IK, WS gateway, optional HTTP bridge)
│   ├── sxp-cli/                # Native CLI client for xp://, live://, hash://, cap://
│   └── sxp-bench/              # Release-mode head-to-head benchmark suite (X9 vs HTTP/1.1)
└── docs/
    ├── sxp_protocol_spec.md    # RFC v1.0 specification (this document)
    └── x9_vs_http_benchmarks.md # Real measured release-mode benchmark report
```
