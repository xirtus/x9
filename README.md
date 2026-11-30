<p align="center">
  <img src="./assets/x9-logo-daylight.jpg" alt="X9 Protocol Logo" width="760" />
</p>

<p align="center">
  <a href="https://github.com/xirtus/x9/actions/workflows/ci.yml">
    <img src="https://github.com/xirtus/x9/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
</p>

# X9 Protocol

**The Zero-Copy, Capability-Native Successor to HTTP, Gopher & IPFS.**

X9 (wire protocol **SXP**) unifies Plan 9 synthetic-file namespaces, Gopher's declarative UI simplicity, BitTorrent/IPFS content-addressed swarms, and WireGuard/Noise transport security into a single binary protocol—paired with **[Kintsugi](https://github.com/xirtus/kintsugi)**, a Post-Apple Liquid Glass mesh browser.

Designed from the ground up to run both as a `#![no_std]` microkernel protocol (for SexOS PKU/PDX zero-copy ring handoff) and across macOS/Linux user-space nodes over a single encrypted UDP socket.

---

## Why X9?

<p align="center">
  <img src="./assets/x9-vs-legacy.jpg" alt="Evolution from HTTP, Gopher, and Plan 9 (9P) to X9 Protocol" width="100%" />
</p>

| Dimension | HTTP/1.1–3 | Gopher | IPFS | **X9 (SXP)** |
| :--- | :--- | :--- | :--- | :--- |
| **Wire Format** | Text headers / HPACK / QPACK | Plaintext lines | Protobuf / libp2p | **`#[repr(C)]` zero-copy binary** (32 B frame + 16 B op, 32M ops/s) |
| **Round Trips** | Separate requests / head-of-line (TCP) | 1 RTT per menu | Multi-RTT DHT + Bitswap | **Pipelined compound frames** (`Walk+Read/CondRead+Clunk` in 1 datagram) |
| **Security & Auth** | Optional TLS + bearer cookies/JWTs | None | Optional libp2p Noise | **Mandatory `Noise_IK` UDP + 64-bit `ReplayWindow` + 208 B Ed25519 `CapToken`** |
| **Addressing** | Location-bound URLs | Host + selector | Immutable CIDs only | **Hybrid URIs**: `x9://` (`xp://`), `live://`, `hash://blake3:…`, `cap://` |
| **UI & Compute** | Multi-MB HTML/CSS/JS bundles | Static text menus | Static gateways | **~1 KiB binary `SXUI` scene graphs + capability-sandboxed `hash://` WASM** |
| **Kernel Readiness** | Userspace TCP/TLS stacks | Userspace | Userspace | **`#![no_std]` core** (`sxp-wire`, `sxp-cap`, `sxp-ui`, `sxp-ns`, `sxp-sexos`) |

---

## Measured Benchmarks

Release-mode head-to-head results from `cargo run --release -p sxp-bench` on Apple M5 (`arm64`, macOS loopback), comparing **X9/SXP** (ChaCha20-Poly1305 encrypted UDP + 64-bit anti-replay + Ed25519 `CapToken` + BLAKE3) against **unencrypted plaintext HTTP/1.1** (TCP keep-alive, `TCP_NODELAY`):

| Benchmark | X9/SXP (Encrypted UDP + Binary) | HTTP/1.1 (Plaintext TCP) | Delta |
| :--- | :--- | :--- | :--- |
| **In-Process Framing** (500k ops, zero-alloc) | **34.47M ops/s** (29.0 ns/op) | 2.59M ops/s (386.2 ns/op) | **13.31× faster** |
| **Wire Footprint** (`Walk+Read+Clunk` vs `GET`) | **264 B** raw / **330 B** encrypted | 402 B plaintext | **34.3% smaller** raw (**17.9%** incl. AEAD) |
| **Live Concurrent** (16 clients, 1,600 reqs) | **97,607–112,422 req/s** (1 UDP socket) | 173,663 req/s (16 TCP sockets) | Encrypted single-socket mux + `BufferPool`, zero HOL |
| **Conditional Cache Hit** (`NotModified` / `304`) | **23.9 µs** p50 · **224 B** raw (**290 B** enc) | 18.5 µs p50 · 397 B plaintext | **27.0% fewer bytes** incl. AEAD, tighter p99 |
| **4 MiB Verified Blob** (BLAKE3-verified) | **322.4 MB/s** (12.41 ms, batched `HashFetch`) | 1,868.3 MB/s (plaintext loopback) | Saturates 2.5 GbE with per-chunk BLAKE3 + AEAD |
| **`#![no_std]` LZ Compression** (4,920 B frame) | **10.65×** (462 B) · **6.21 GB/s** decomp | External gzip/brotli | Zero-alloc `[u16; 1024]` stack hash table |
| **UI + Applet Footprint** (`/ui/index` + WASM) | **1,517 B** (1,006 B `SXUI` + 511 B WASM) | ~180 KiB gzipped minimal SPA | **122× smaller** |
| **2-Hop Onion Circuit** (`Client → Relay → Exit`) | **230.9–291.9 µs** p50 (up to **4,145 req/s**) | N/A (external Tor/I2P) | Opt-in 2× `Noise_N` layers on same UDP socket |

Full methodology and engineering breakdown: [docs/BENCHMARKS.md](./docs/BENCHMARKS.md).

---

## Build an X9 App in 15 Lines of Rust (`x9-sdk`)

Serve a declarative binary `SXUI` interface, dynamic read routes, interactive writable actions, and BLAKE3 content-addressed blobs over mandatory `Noise_IK` encrypted UDP—with zero HTML, zero JavaScript, and zero TLS boilerplate:

```rust
use x9_sdk::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (app, banner_uri) = X9App::new("hello-x9")
        .blob(b"Hello from BLAKE3 content-addressed storage!");

    app.ui("/ui/index", |ui| {
        let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Hello X9", "", 0);
        ui.add(root, UiKind::Text, style::BORDER, "Banner", &banner_uri, 0);
        ui.add(root, UiKind::Button, style::ACCENT, "Greet", "/actions/greet", 1);
    })
    .route_read("/api/status", || b"online".to_vec())
    .route_action("/actions/greet", |input| {
        format!("Hello, {}!", String::from_utf8_lossy(input).trim()).into_bytes()
    })
    .serve("127.0.0.1:9000")
    .await
}
```

Run the full runnable example with `cargo run -p x9-sdk --example hello_x9`.

For multiplayer conflict-free state synchronization, mount a live CRDT map with `.crdt_map("/state/shared")` and run the 2-node encrypted convergence demo:
```bash
cargo run -p x9-sdk --example collab_board
```

---

## Hybrid URI Addressing

Every resource on an X9 mesh uses one of four self-certifying or scoped URI families:

| Scheme | Semantics | Example |
| :--- | :--- | :--- |
| `x9://` / `xp://` | Human-facing navigation resolving a node (self-certifying key or local petname), mounting `/ui/index` or a synthetic path. | `x9://local/ui/index`, `xp://xirtus.dev/fleet` |
| `live://` | Mutable Plan 9–style synthetic files and unsolicited server-pushed streams (`STREAM_PUSH`). | `live://local/telemetry/summary` |
| `hash://blake3:…` | Immutable, content-addressed 256-bit BLAKE3 blobs fetched in parallel 64 KiB swarm chunks (`HashFetch`/`HashChunk`). | `hash://blake3:af1349b9f5f9a1a6…` |
| `cap://` | Unforgeable, 208-byte Ed25519 attenuated capability tokens granting scoped, delegatable subtree rights. | `cap://ed25519:<node_hex>/<token_b64>` |

---

## Architecture & Crate Map

<p align="center">
  <img src="./assets/x9-architecture-map.jpg" alt="X9 Protocol Unified Mesh Architecture Map" width="100%" />
</p>

The workspace comprises **14 Rust crates** (with a `#![no_std]` microkernel-ready core) plus the **Kintsugi** browser frontend:

### `#![no_std]` Microkernel Core
| Crate | Purpose |
| :--- | :--- |
| `crates/sxp-wire` | Zero-copy `#[repr(C)]` `FrameHeader`/`OpHeader`, pipelined compound framing, `#![no_std]` LZ4-style compression (`6.87 GB/s` decode). |
| `crates/sxp-cap` | 208-byte Ed25519 `CapToken` attenuation & verification, hybrid URI parser (`x9://`, `xp://`, `live://`, `hash://`, `cap://`). |
| `crates/sxp-ui` | Binary `SXUI` declarative UI scene graph encoder/decoder ("Gopher 2.0"). |
| `crates/sxp-ns` | Plan 9–style synthetic namespace tree, `Walk`/`Read`/`CondRead`/`Write`/`Stat`/`Watch` dispatch & fid table. |
| `crates/sxp-sexos` | SexOS Single-Address-Space OS (SASOS) PKU/PDX zero-copy ring adapter (`sexnet` / `sexdisplay`). |

### Transport, Storage, Compute & Sync
| Crate | Purpose |
| :--- | :--- |
| `crates/sxp-transport` | `Noise_IK` multiplexed UDP, `BufferPool`, 64-bit `ReplayWindow`, Jacobson/Karels SRTT, batched `HashFetch`, `STREAM_PUSH`, LAN `PeerBeacon`, Ed25519 STUN (`nat`), opt-in `Noise_N` onion circuits (`onion`). |
| `crates/sxp-blob` | Content-addressed 64 KiB BLAKE3 chunk store, parallel multi-peer swarm fetch (`fetch_blob_parallel`), resumable downloads. |
| `crates/sxp-crdt` | Conflict-free replicated state primitives (`LwwMap`, `OrSet`) synchronized over X9 namespaces. |
| `crates/sxp-wasm` | Capability-sandboxed, fuel-metered `wasmi` runtime for `hash://` WASM applets & shaders. |
| `crates/sxp-drive` | Local & mesh-backed synthetic filesystem mounts with live watch notifications. |

### SDK, Daemons, CLI, Benchmarks & Browser
| Component | Purpose |
| :--- | :--- |
| `crates/x9-sdk` | Ergonomic Rust SDK (`X9App`, `X9NodeHandle`) for building encrypted X9 applications with binary `SXUI`, dynamic routes, actions, and BLAKE3 blobs in ~15 lines. |
| `crates/lugosid` | Reference X9 mesh daemon (`x9d`, alias `lugosid`) with UDP Noise transport, LAN gossip discovery, `SXUI` + WASM serving, and local HTTP/WS bridge (`:7980`). |
| `crates/sxp-cli` | Command-line client (`x9`, alias `sxp`) for the `x9 demo` showcase, interactive shell sessions, RTT ping probes, namespace navigation, streaming, swarm transfers, peer gossip, and capability minting. |
| `crates/sxp-bench` | Reproducible release-mode benchmark suite comparing X9/SXP against plaintext HTTP/1.1. |
| `kintsugi/` | **[Kintsugi](https://github.com/xirtus/kintsugi)** — Post-Apple Liquid Glass + Logic Noir native X9 mesh browser. See [kintsugi/README.md](./kintsugi/README.md). |

Protocol specification (RFC v1.0): [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

---

## Quickstart

### Install (`x9d` & `x9`)
Install prebuilt release binaries (with SHA-256 verification and automatic Cargo fallback):
```sh
curl -fsSL https://raw.githubusercontent.com/xirtus/x9/main/install.sh | sh
```

Deploying across a multi-node Headscale / WAN fleet (`systemd` & `launchd`)? See the **[Fleet Deployment Kit](./deploy/README.md)**.

### 0. Run the 1-Command Live Mesh Showcase (`x9 demo`)
Spin up an in-process 2-node encrypted mesh (`Noise_IK` ping, 2-hop E2E `Noise_N` + `Noise_NNpsk0` onion read, Ed25519 STUN, and BLAKE3 `HashFetch`) in under 1 second:
```bash
cargo run -p sxp-cli --bin x9 -- demo
```

### 1. Run Tests & Benchmarks
```bash
cargo test --workspace
cargo run --release -p sxp-bench
```

### 2. Boot an X9 Node (`x9d`)
```bash
cargo run --bin x9d -- --name local --http-bridge 127.0.0.1:7980
# (legacy alias `lugosid` is also built for backwards compatibility)
```
Copy the `Noise PubKey` printed in the startup banner (`PUBKEY=<64-hex>`).

### 3. Explore via `x9` CLI
```bash
# Measure encrypted Noise_IK UDP RTT (pipelined Walk+Stat+Clunk)
cargo run --bin x9 -- ping 127.0.0.1:7978 "$PUBKEY" --count 10

# Open a persistent interactive Plan 9 / X9 shell (ls, cd, pwd, cat, stat, write, peers, gossip, ping)
cargo run --bin x9 -- shell 127.0.0.1:7978 "$PUBKEY"

# Navigate synthetic namespaces & streams
cargo run --bin x9 -- ls 127.0.0.1:7978 "$PUBKEY"
cargo run --bin x9 -- stat 127.0.0.1:7978 "$PUBKEY" /ui/index
cargo run --bin x9 -- watch 127.0.0.1:7978 "$PUBKEY" /telemetry/summary

# Serve any local folder read-only over encrypted UDP+Noise_IK (auto-generates /ui/index SXUI)
cargo run --bin x9 -- serve ./my-folder --udp-bind 0.0.0.0:7978 --http-bridge 127.0.0.1:7980

# Content-addressed BLAKE3 swarm blobs (single file push, recursive folder sync, resumable download)
cargo run --bin x9 -- push 127.0.0.1:7978 "$PUBKEY" ./README.md
cargo run --bin x9 -- sync ./my-folder 127.0.0.1:7978 "$PUBKEY"
cargo run --bin x9 -- get 127.0.0.1:7978 "$PUBKEY" hash://blake3:<digest> --out ./out.md --resume

# Server-side fuel-metered WASM edge compute (/actions/wasm -> /actions/wasm/out)
# 1. Push a .wasm module exporting run(i32)->i32 (or main) via `x9 push` to get hash://blake3:<digest>
# 2. Trigger execution in `x9 shell`:
#    write /actions/wasm hash://blake3:<digest> 20
#    cat /actions/wasm/out   # -> ok | hash=<short> | result=41 | fuel_used=<n>

# Cryptographically verified peer gossip table & Ed25519 STUN NAT discovery
cargo run --bin x9 -- gossip 127.0.0.1:7978 "$PUBKEY"
cargo run --bin x9 -- stun 127.0.0.1:7978

# Opt-in multi-hop Noise_N onion-routed read (Client -> Relay -> Exit)
cargo run --bin x9 -- cat 127.0.0.1:7978 "$PUBKEY" /telemetry/summary --hops "$RELAY_ADDR:$RELAY_PUBKEY"
```

### 4. Launch Kintsugi Browser
```bash
cd kintsugi
npm install
npm run dev
```
Open `http://localhost:5173` while `x9d` is running on `127.0.0.1:7980`, or visit the standalone [Kintsugi repository](https://github.com/xirtus/kintsugi).

---

## Polyglot SDKs, Reference Apps & Public Seed Docker

- **Python SDK ([sdk/python/](./sdk/python/README.md)):** Zero-dependency Python 3.9+ `SXP9` wire codec, `FLAG_COMPRESSED` LZ decoder, 64B `NodeStat`, hybrid URIs, and `X9BridgeClient` with BLAKE3 `ETag`/`304` caching (`python3 -m unittest discover -s sdk/python`).
- **TypeScript / Node SDK ([sdk/ts/](./sdk/ts/README.md)):** Zero-dependency ESM `@x9/client` with TypeScript `.d.ts` declarations and pipelined `X9WsClient` (`node --test sdk/ts/test.mjs`).
- **Zero-JS Reference Apps (`crates/x9-sdk/examples/`):**
  ```bash
  cargo run -p x9-sdk --example x9_chat       # Encrypted CRDT multiplayer chat
  cargo run -p x9-sdk --example x9_paste      # BLAKE3 content-addressed pastebin
  cargo run -p x9-sdk --example x9_ai_worker  # Distributed AI inference queue
  cargo run -p x9-sdk --example collab_board  # 2-node CRDT state convergence
  ```
- **Hardened Public Seed Node (Docker + Per-IP Rate Limiter):**
  ```bash
  docker compose -f deploy/docker-compose.seed.yml up -d
  # Or run directly: x9d --name public-seed --public-seed --http-bridge 0.0.0.0:7980
  ```

---

## Documentation

- [Fleet Deployment Kit (systemd & launchd)](./deploy/README.md)
- [Protocol Specification (RFC v1.0)](./docs/ARCHITECTURE.md)
- [X9 vs. HTTP/1.1 Benchmarks](./docs/BENCHMARKS.md)
- [Security Policy & Architecture](./SECURITY.md)
- [Contributing Guide](./CONTRIBUTING.md)
- [Kintsugi Mesh Browser](https://github.com/xirtus/kintsugi) ([local README](./kintsugi/README.md))

## License

Licensed under [GPL-3.0-or-later](./LICENSE).
