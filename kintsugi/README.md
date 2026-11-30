# Kintsugi — X9 Mesh Browser

**Kintsugi** is the native browser and mesh control plane for the **X9 (SXP)** protocol, built with a Post-Apple Liquid Glass and Logic Noir aesthetic.

Instead of fetching multi-megabyte JavaScript bundles over HTTP, Kintsugi connects directly to a local or remote `lugosid` node (`127.0.0.1:7980`) and renders compact binary `SXUI` scene graphs (~1 KiB), executes capability-sandboxed `hash://` WASM applets, and inspects live Plan 9–style namespaces and encrypted UDP wire traffic.

## Key Features

- **Multi-Tab Mesh Workspace & `⌘K` Spotlight** — Instant navigation across `x9://`, `xp://`, `live://`, `hash://`, and `cap://` URIs, peer petnames, and synthetic paths.
- **Binary `SXUI` Renderer** — Native declarative UI rendering from compact `sxp-ui` binary payloads with real-time live-stream updates.
- **Capability-Sandboxed `hash://` WASM Runtime** — Content-addressed, BLAKE3-verified, fuel-metered WASM applets and shaders executed without ambient authority.
- **Plan 9 Namespace Finder** — Interactive explorer for synthetic files, live telemetry streams, mounts, and `Stat`/`Watch` subscriptions.
- **Trust & PKU Lab** — Mint, attenuate, inspect, and verify 208-byte Ed25519 `CapToken` delegations and PKU domain isolation boundaries.
- **Swarm Vault** — Push, pin, and inspect 64 KiB BLAKE3 content-addressed blobs across mesh peers.
- **Wire Inspector** — Live visibility into `SXP9` binary frames, compound op pipelines, LZ compression ratios, and `Noise_IK` transport metrics.

## Quickstart

Start an X9 node with the local bridge enabled from the repository root:

```bash
cargo run -p lugosid -- --name local --http-bridge 127.0.0.1:7980
```

Then start Kintsugi:

```bash
cd kintsugi
npm install
npm run dev
```

To create a production build:

```bash
npm run build
```
