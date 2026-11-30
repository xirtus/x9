# X9/SXP vs. HTTP/1.1 — Release-Mode Head-to-Head Benchmarks

**Benchmark Suite:** `crates/sxp-bench` (`cargo run --release -p sxp-bench`)  
**Hardware / OS:** Apple M5 (`arm64`), macOS 27.0.1 (Build 26A434), loopback (`127.0.0.1`)  
**Comparison:** **X9/SXP** (`Noise_IK_25519_ChaChaPoly_BLAKE2s` encrypted UDP + 64-bit `ReplayWindow` + zero-copy `#[repr(C)]` binary framing + Ed25519 `CapToken` enforcement + BLAKE3) vs. **HTTP/1.1** (unencrypted plaintext localhost TCP keep-alive with `TCP_NODELAY`, text headers, JSON/body)

---

## 1. Measured Results Summary

| # | Benchmark | X9/SXP (Noise_IK UDP + Binary) | HTTP/1.1 (Plaintext TCP Keep-Alive) | Delta / Notes |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Wire Footprint** (`Walk+Read+Clunk` vs `GET /telemetry/summary`) | **264 B** raw frame (112 B req + 152 B resp)<br>**330 B** encrypted UDP | **402 B** plaintext (129 B req + 273 B resp) | **34.3% smaller** raw (**17.9% smaller** incl. AEAD encryption) |
| 2 | **In-Process Framing** (500,000 ops, zero-alloc vs text) | **32.02M ops/s** (**31.2 ns/op**) | **1.68M ops/s** (**593.7 ns/op**) | **19.01x faster** (zero heap allocations) |
| 3a | **Live Sequential** (1,000 reqs, localhost) | **24,962 req/s** · p50 **40.2 µs** · p99 **88.7 µs** | **33,999 req/s** · p50 **26.2 µs** · p99 **76.5 µs** | X9 is ChaCha20-Poly1305 encrypted + `ReplayWindow` + `CapToken`; HTTP is plaintext |
| 3b | **Live Concurrent** (16 clients × 100 = 1,600 reqs) | **97,860 req/s** · p50 **147.0 µs** · p99 **325.0 µs** (1 UDP socket) | **116,640 req/s** · p50 **127.8 µs** · p99 **250.9 µs** (16 TCP sockets) | X9 multiplexes 16 streams on **1 encrypted UDP socket** (no HOL blocking) |
| 4 | **Conditional Cache Hit** (`If-None-Match` → `NotModified`/`304`) | **224 B** raw (**290 B** enc) · p50 **22.3 µs** · p99 **83.8 µs** | **397 B** plaintext · p50 **24.3 µs** · p99 **47.8 µs** | **43.6% fewer bytes** raw (**27.0% fewer** incl. AEAD); faster p50 |
| 5 | **4 MiB Verified Blob** (BLAKE3-verified, avg of 5 runs) | **345.8 MB/s** (**11.57 ms**, `window=8`, encrypted UDP) | **1,446.0 MB/s** (**2.77 ms**, plaintext TCP + BLAKE3) | X9 adds ChaCha20-Poly1305 + 8 KiB UDP fragmentation + per-chunk BLAKE3 |
| 6a | **`#![no_std]` LZ Compression** (4,920 B telemetry frame) | **4,920 B → 462 B** (**10.65x** / **-90.6%**) · comp **2,073 MB/s** · decomp **6,874 MB/s** | N/A (external gzip/brotli) | Zero-alloc `[u16; 1024]` stack hash table |
| 6b | **UI + Applet Footprint** (`/ui/index` + Kintsugi WASM) | **1,006 B** SXUI (**767 B** LZ frame) + **511 B** WASM = **1,517 B** | ~**180 KiB** gzipped minimal SPA (~540 KiB raw) | **122x smaller** than a minimal gzipped SPA |

---

## 2. Engineering Analysis (Honest Kintsugi Assessment)

### Where X9/SXP Wins Decisively
1. **Zero-Copy Binary Framing (19.0x Faster):** `FrameWriter` + `FrameView::parse_and_validate` runs at **32.02M ops/s (31.2 ns/op)** with zero heap allocations. On SexOS `sexnet`, this lets the NIC ring buffer validate compound frames in-place before flipping PKU domain keys—impossible with text-based HTTP headers.
2. **Wire Compactness & Conditional Caching:** Even **after adding 66 bytes of Noise_IK UDP framing and ChaCha20-Poly1305 AEAD tags** (33 B per direction), X9 is **17.9% smaller** than *plaintext* HTTP/1.1 for a full `Walk+Read+Clunk` round-trip, and **27.0% smaller** for conditional `If-None-Match` cache hits (`40 B` `CondReadReq` → `0 B` `Status::NotModified`), while achieving a **faster p50 latency (22.3 µs vs. 24.3 µs)** than plaintext TCP.
3. **Single-Socket Multiplexing with Built-In Security:** Under 16-way concurrency, X9 sustains **97,860 req/s** over **a single encrypted UDP socket** with per-frame `seq` multiplexing, zero head-of-line blocking, ChaCha20-Poly1305 AEAD, 64-bit WireGuard-style anti-replay, and Ed25519 capability checks—reaching **84% of plaintext 16-socket HTTP/1.1 throughput** without opening 16 TCP connections or paying TLS handshake overhead.
4. **UI + Applet Footprint (122x Smaller) & `#![no_std]` LZ Compression:** A complete 13-node interactive node dashboard (`SXUI` `/ui/index`, 1,006 B raw / 767 B compressed) plus a native 511-byte WASM shader totals **1,517 bytes**—more than **two orders of magnitude smaller** than a minimal gzipped SPA. Meanwhile, the built-in `#![no_std]` LZ4-style codec shrinks repetitive telemetry frames by **90.6%** at **>2 GB/s** encode and **>6.8 GB/s** decode with zero heap allocation.

### Where Kernel TCP / QUIC Bulk Streaming Remains Competitive
1. **Loopback Bulk Transfer (4 MiB Blob):** Plaintext kernel TCP loopback reaches **1,446.0 MB/s** because macOS copies large contiguous buffers directly through kernel socket buffers with zero per-packet encryption and zero fragmentation. X9's userspace UDP transport sustains **345.8 MB/s (~2.77 Gbps)**—fast enough to saturate 2.5 GbE LAN links while providing end-to-end ChaCha20-Poly1305 encryption, 8 KiB fragmentation (required to stay under macOS's 9,216 B `net.inet.udp.maxdgram`), and BLAKE3 chunk verification.
2. **Future Optimization Path:** To close the remaining gap on 10 GbE+ bulk transfers, X9 can adopt UDP GSO/GRO (`sendmmsg`/`recvmmsg` on Linux), larger sliding windows across multi-peer swarms (`fetch_blob_parallel` already stripes chunks across multiple peers in parallel), and SexOS kernel-bypass DMA rings where PKU handoff eliminates userspace copies entirely.

---

## 3. Reproducing Locally

```bash
cargo run --release -p sxp-bench
```
