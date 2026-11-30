# Contributing to X9

Thank you for your interest in contributing to **X9 (SXP)**! We welcome bug reports, performance improvements, protocol tests, SDK enhancements, and documentation updates.

## Prerequisites

- **Rust** (stable toolchain, edition 2021) — install via [rustup](https://rustup.rs/).
- Optional for the Kintsugi browser frontend: **Node.js 20+** and `npm`.

## Development Workflow

### 1. Run the Full Test Suite
Before opening a pull request, verify that all workspace tests pass:
```bash
cargo test --workspace
```

### 2. Zero-Warning Gate (`-D warnings`)
CI enforces a strict zero-warning policy across all workspace targets (libraries, binaries, examples, and tests):
```bash
RUSTFLAGS="-D warnings" cargo test --workspace
RUSTFLAGS="-D warnings" cargo build --workspace
```

### 3. Run Benchmarks
If your change touches wire framing, compression, transport, `BufferPool`, onion routing, or blob transfer, run the release-mode benchmark suite and include before/after numbers in your PR:
```bash
cargo run --release -p sxp-bench
```

### 4. Smoke-Test the Live Mesh Showcase
Verify the self-contained 2-node encrypted mesh demo (`Noise_IK`, 2-hop E2E onion, Ed25519 STUN, BLAKE3 `HashFetch`):
```bash
cargo run -p sxp-cli --bin x9 -- demo
```

## `#![no_std]` Guidelines for Core Crates

The following five core protocol crates are designed to compile cleanly in `#![no_std]` microkernel environments (e.g., SexOS PKU/PDX zero-copy ring handoff):

- `crates/sxp-wire`
- `crates/sxp-cap`
- `crates/sxp-ui`
- `crates/sxp-ns`
- `crates/sxp-sexos`

When contributing to these crates:
1. **Do not add unconditional `std` dependencies.** Use `core::` (and `alloc::` only where already gated/permitted).
2. **Never panic on untrusted wire input.** Return typed `Result<_, WireError>` / `CapError` / `NsError` values; avoid `.unwrap()` or unchecked indexing on packet slices.
3. **Preserve `#[repr(C)]` wire layouts and alignment invariants.** Any change to `FrameHeader`, `OpHeader`, `CapToken`, or `SXUI` binary formats must update `docs/ARCHITECTURE.md` and round-trip tests.
4. **Verify `#![no_std]` compilation** when modifying core crates:
   ```bash
   cargo check -p sxp-wire -p sxp-cap -p sxp-ui -p sxp-ns -p sxp-sexos --no-default-features
   ```

## Pull Request Checklist

- [ ] `RUSTFLAGS="-D warnings" cargo test --workspace` passes with 0 warnings.
- [ ] `RUSTFLAGS="-D warnings" cargo build --workspace` passes with 0 warnings.
- [ ] New features and bug fixes include focused unit or integration tests.
- [ ] Core crate changes preserve `#![no_std]` compatibility and zero-panic parsing.
- [ ] Commit messages are concise and follow conventional prefixes (`feat:`, `fix:`, `perf:`, `docs:`, `test:`, `ci:`).

## License

By contributing to X9, you agree that your contributions will be licensed under the repository's [GPL-3.0-or-later](./LICENSE) license.
