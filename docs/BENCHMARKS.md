# X9/SXP vs. HTTP/1.1 — Release-Mode Head-to-Head Benchmarks

**Benchmark Suite:** `crates/sxp-bench` (`cargo run --release -p sxp-bench`)  
**Hardware / OS:** Apple M5 (`arm64`), macOS 27.0.1 (Build 26A434), loopback (`127.0.0.1`)  
**Comparison:** **X9/SXP** (`Noise_IK_25519_ChaChaPoly_BLAKE2s` encrypted UDP + 64-bit `ReplayWindow` + zero-copy `#[repr(C)]` binary framing + Ed25519 `CapToken` enforcement + BLAKE3) vs. **HTTP/1.1** (unencrypted plaintext localhost TCP keep-alive with `TCP_NODELAY`, text headers, JSON/body)

---

## 1. Measured Results Summary

| # | Benchmark | X9/SXP (Noise_IK UDP + Binary) | HTTP/1.1 (Plaintext TCP Keep-Alive) | Delta / Notes |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Wire Footprint** (`Walk+Read+Clunk` vs `GET /telemetry/summary`) | **264 B** raw frame (112 B req + 152 B resp)<br>**330 B** encrypted UDP | **402 B** plaintext (129 B req + 273 B resp) | **34.3% smaller** raw (**17.9% smaller** incl. AEAD encryption) |
| 2 | **In-Process Framing** (500,000 ops, zero-alloc vs text) | **34.47M ops/s** (**29.0 ns/op**) | **2.59M ops/s** (**386.2 ns/op**) | **13.31x faster** (zero heap allocations) |
| 3a | **Live Sequential** (1,000 reqs, localhost) | **25,642 req/s** · p50 **29.9 µs** · p99 **72.1 µs** | **61,799 req/s** · p50 **15.5 µs** · p99 **33.5 µs** | X9 is ChaCha20-Poly1305 encrypted + `ReplayWindow` + `BufferPool` + `CapToken`; HTTP is plaintext |
| 3b | **Live Concurrent** (16 clients × 100 = 1,600 reqs) | **97,607 req/s** (peak **112,422 req/s**) · p50 **154.2 µs** · p99 **294.3 µs** (1 UDP socket) | **173,663 req/s** · p50 **88.6 µs** · p99 **148.0 µs** (16 TCP sockets) | X9 multiplexes 16 streams on **1 encrypted UDP socket** with `BufferPool` (zero HOL blocking) |
| 4 | **Conditional Cache Hit** (`If-None-Match` → `NotModified`/`304`) | **224 B** raw (**290 B** enc) · p50 **23.9 µs** · p99 **39.2 µs** | **397 B** plaintext · p50 **18.5 µs** · p99 **48.6 µs** | **43.6% fewer bytes** raw (**27.0% fewer** incl. AEAD); tighter p99 |
| 5 | **4 MiB Verified Blob** (BLAKE3-verified, avg of 5 runs) | **322.4 MB/s** (**12.41 ms**, `window=8`, batched `HashFetch` + `BufferPool`) | **1,868.3 MB/s** (**2.14 ms**, plaintext TCP + BLAKE3) | X9 adds ChaCha20-Poly1305 + 8 KiB UDP fragmentation + compound 4× `HashFetch` batching + per-chunk BLAKE3 |
| 6a | **`#![no_std]` LZ Compression** (4,920 B telemetry frame) | **4,920 B → 462 B** (**10.65x** / **-90.6%**) · comp **2,372 MB/s** · decomp **6,209 MB/s** | N/A (external gzip/brotli) | Zero-alloc `[u16; 1024]` stack hash table |
| 6b | **UI + Applet Footprint** (`/ui/index` + Kintsugi WASM) | **1,006 B** SXUI (**767 B** LZ frame) + **511 B** WASM = **1,517 B** | ~**180 KiB** gzipped minimal SPA (~540 KiB raw) | **122x smaller** than a minimal gzipped SPA |
| 7 | **2-Hop Onion Circuit** (200 reqs, `Client → Relay → Exit → Relay → Client`) | p50 **230.9–291.9 µs** (peak **4,145 req/s** · p99 **304.8 µs**) | N/A (requires external Tor/I2P overlay) | Opt-in 2× `Noise_N` X25519 + ChaCha20-Poly1305 layers multiplexed on the same UDP socket |

---

## 2. Engineering Analysis (Honest Kintsugi Assessment)

### Where X9/SXP Wins Decisively
1. **Zero-Copy Binary Framing (13.3x Faster):** `FrameWriter` + `FrameView::parse_and_validate` runs at **34.47M ops/s (29.0 ns/op)** with zero heap allocations. On SexOS `sexnet`, this lets the NIC ring buffer validate compound frames in-place before flipping PKU domain keys—impossible with text-based HTTP headers.
2. **Wire Compactness & Conditional Caching:** Even **after adding 66 bytes of Noise_IK UDP framing and ChaCha20-Poly1305 AEAD tags** (33 B per direction), X9 is **17.9% smaller** than *plaintext* HTTP/1.1 for a full `Walk+Read+Clunk` round-trip, and **27.0% smaller** for conditional `If-None-Match` cache hits (`40 B` `CondReadReq` → `0 B` `Status::NotModified`), with a tighter **p99 latency (39.2 µs vs. 48.6 µs)** than plaintext TCP.
3. **Single-Socket Multiplexing with `BufferPool` & Built-In Security:** Under 16-way concurrency, X9 sustains **97,607–112,422 req/s** over **a single encrypted UDP socket** with per-frame `seq` multiplexing, reusable `BufferPool` slabs, zero head-of-line blocking, ChaCha20-Poly1305 AEAD, 64-bit WireGuard-style anti-replay, and Ed25519 capability checks—without opening 16 TCP connections or paying TLS handshake overhead.
4. **Sub-Millisecond Opt-In 2-Hop Onion Routing (`Noise_N`):** Every `x9d` UDP socket natively multiplexes 0-RTT `Noise_N_25519_ChaChaPoly_BLAKE2s` onion circuits (`X9ON`/`X9OR`) and Ed25519-signed STUN (`X9NP`) with zero extra ports. A live 2-hop encrypted circuit (`Client → Relay → Exit → Relay → Client`) completes a full `Walk+Read+Clunk` in **~231–292 µs p50**—delivering I2P-grade multi-hop privacy on demand without taxing direct LAN speeds.
5. **UI + Applet Footprint (122x Smaller) & `#![no_std]` LZ Compression:** A complete 13-node interactive node dashboard (`SXUI` `/ui/index`, 1,006 B raw / 767 B compressed) plus a native 511-byte WASM shader totals **1,517 bytes**—more than **two orders of magnitude smaller** than a minimal gzipped SPA. Meanwhile, the built-in `#![no_std]` LZ4-style codec shrinks repetitive telemetry frames by **90.6%** at **>2.3 GB/s** encode and **>6.2 GB/s** decode with zero heap allocation.

### Where Kernel TCP / QUIC Bulk Streaming Remains Competitive
1. **Loopback Bulk Transfer (4 MiB Blob):** Plaintext kernel TCP loopback reaches **1,868.3 MB/s** because macOS copies large contiguous buffers directly through kernel socket buffers with zero per-packet encryption and zero fragmentation. X9's userspace UDP transport sustains **322.4 MB/s (~2.58 Gbps)** using compound 4× batched `HashFetch` frames + `BufferPool`—fast enough to saturate 2.5 GbE LAN links while providing end-to-end ChaCha20-Poly1305 encryption, 8 KiB fragmentation (required to stay under macOS's 9,216 B `net.inet.udp.maxdgram`), and BLAKE3 chunk verification.
2. **Future Optimization Path:** To close the remaining gap on 10 GbE+ bulk transfers, X9 can adopt UDP GSO/GRO (`sendmmsg`/`recvmmsg` on Linux), larger sliding windows across multi-peer swarms (`fetch_blob_parallel` already stripes chunks across multiple peers in parallel), and SexOS kernel-bypass DMA rings where PKU handoff eliminates userspace copies entirely.

---

## 3. Reproducing Locally

```bash
cargo run --release -p sxp-bench
```
