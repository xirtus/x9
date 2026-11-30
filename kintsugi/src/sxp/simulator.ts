/**
 * Local Loopback SXP (9X) Simulator.
 *
 * Speaks genuine `SXP9` binary compound frames, enforces `CapToken` + PKU domain
 * checks identically to `crates/sxp-ns`, serves binary `SXUI` scene graphs via
 * `UiBuilder`, streams live `FLAG_STREAM_PUSH` telemetry, and hosts a BLAKE3
 * `hash://` chunk store.
 */

import { blake3, blake3Hex, bytesToHex } from './blake3';
import {
  attenuateCapToken,
  authorizeCapToken,
  CapError,
  CapToken,
  capTokenToUri,
  decodeCapToken,
  encodeCapToken,
  mintCapToken,
  Rights,
} from './cap';
import { NO_NODE, UiBuilder, UiKind, UiStyle } from './ui';
import { buildBuiltinShaderWasm } from './wasmRuntime';
import {
  COND_READ_LEN,
  decodeAttachBody,
  decodeCapGrantBody,
  decodeCondReadBody,
  decodeHashFetchBody,
  decodeHashPutBody,
  decodeReadBody,
  decodeWalkBody,
  encodeHashChunkBody,
  encodeNodeStat,
  encodeWriteResponse,
  FrameBuilder,
  FrameFlags,
  MimeType,
  NodeMode,
  Opcode,
  parseAndValidateFrame,
  Status,
  utf8Decode,
  utf8Encode,
} from './wire';

export const CHUNK_SIZE = 65536; // 64 KiB

export interface SwarmBlobMeta {
  digestHex: string;
  name: string;
  mime: string;
  size: number;
  chunks: number;
  peers: string[];
  pinnedAt: number;
}

interface StoredBlob {
  meta: SwarmBlobMeta;
  data: Uint8Array;
}

function buildLocalUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Kintsugi Fleet Control — xp://local', '', 0);

  // Header summary
  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'SexOS SASOS PDX Mesh · Zero-Copy SXP9 Binary Wire · 0 KB HTML/JS Shipped',
    '',
    0,
  );

  // KPI Grid
  const metricsGrid = b.add(root, UiKind.Grid, UiStyle.FILL, 'Live Mesh Telemetry', '', 0);
  b.add(
    metricsGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT,
    'Mesh Throughput',
    'live://local/telemetry/throughput',
    0,
  );
  b.add(
    metricsGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'RTX 5090 Temp',
    'live://beau-5090/telemetry/temp',
    0,
  );
  b.add(
    metricsGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'GPU0 VRAM Used',
    'live://beau-5090/gpu0/vram',
    0,
  );
  b.add(
    metricsGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'Inference Rate',
    'live://beau-5090/gpu0/tps',
    0,
  );

  // 3D Mesh Topology Visualizer
  b.add(
    root,
    UiKind.Canvas3D,
    UiStyle.BORDER | UiStyle.FILL,
    'Headscale + LAN SXP9 Mesh Topology (120fps Interactive)',
    'live://local/net/peers',
    0,
  );

  // Split row: Inference Dispatch + Live Token/Telemetry Stream
  const actionRow = b.add(root, UiKind.StackH, UiStyle.FILL, 'Compute & Streams', '', 0);

  const leftCol = b.add(actionRow, UiKind.StackV, UiStyle.BORDER | UiStyle.FILL, 'GPU0 Inference Pipe (/actions/infer)', '', 0);
  b.add(
    leftCol,
    UiKind.Input,
    UiStyle.MONO,
    'Prompt payload -> Write(/actions/infer)',
    '/actions/infer',
    101,
  );
  const btnRow = b.add(leftCol, UiKind.StackH, UiStyle.NONE, '', '', 0);
  b.add(btnRow, UiKind.Button, UiStyle.ACCENT, 'Dispatch Inference', '/actions/infer', 101);
  b.add(btnRow, UiKind.Button, UiStyle.BORDER, 'Rebalance Mesh', '/actions/rebalance', 102);
  b.add(btnRow, UiKind.Button, UiStyle.BORDER, 'Flush GPU Queue', '/actions/flush_queue', 103);

  const rightCol = b.add(actionRow, UiKind.StackV, UiStyle.BORDER | UiStyle.FILL, 'Live Stream Output', '', 0);
  b.add(
    rightCol,
    UiKind.StreamView,
    UiStyle.MONO | UiStyle.SCROLL,
    'live://local/telemetry/summary',
    'live://local/telemetry/summary',
    0,
  );

  // Peer quick-navigation links
  const peerList = b.add(root, UiKind.List, UiStyle.BORDER, 'Mounted Mesh Nodes & Native Apps (xp://)', '', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'apps/wasm — BLAKE3-Verified Interactive WASM Shader Applet', 'xp://local/apps/wasm', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'metaspace/xirtus — Spatial Profile, Media & Wasm Sandbox', 'xp://local/metaspace/xirtus', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'drive — Nextcloud-Style Content-Addressed P2P Drive', 'xp://local/drive', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'docs/manifesto — Google Docs-Style Live CRDT Editor', 'xp://local/docs/manifesto', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'sheets/nicholas-estate-strategies — Spread Eagle Portfolio & Mortgage Ledger', 'xp://local/sheets/nicholas-estate-strategies', 0);
  b.add(peerList, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, 'docs/assuit — Assuit Local-HTML Document Node (CRDT + BLAKE3)', 'xp://local/docs/assuit', 0);
  b.add(peerList, UiKind.Link, UiStyle.MONO, 'beau-5090 — RTX 5090 32GB Compute Node', 'xp://beau-5090', 0);
  b.add(peerList, UiKind.Link, UiStyle.MONO, 'zimacube — LAN BLAKE3 Swarm Storage', 'xp://zimacube', 0);
  b.add(peerList, UiKind.Link, UiStyle.MONO, 'macbook-m5 — Apple Silicon Edge Console', 'xp://macbook-m5', 0);

  return b.encode();
}

function buildBeauUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Beau-5090 Compute Node — xp://beau-5090', '', 0);
  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'NVIDIA RTX 5090 32GB GDDR7 · PKU Domain D7 · Direct PDX GPU Queue',
    '',
    0,
  );

  const grid = b.add(root, UiKind.Grid, UiStyle.FILL, 'GPU0 Hardware Telemetry', '', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'Die Temp', 'live://beau-5090/telemetry/temp', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'VRAM Footprint', 'live://beau-5090/gpu0/vram', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Board Power', 'live://beau-5090/gpu0/power', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Token Gen', 'live://beau-5090/gpu0/tps', 0);

  const controls = b.add(root, UiKind.StackH, UiStyle.BORDER, 'RTX 5090 Actions', '', 0);
  b.add(controls, UiKind.Input, UiStyle.MONO, 'Submit kernel/LLM prompt', '/actions/infer', 201);
  b.add(controls, UiKind.Button, UiStyle.ACCENT, 'Run Inference', '/actions/infer', 201);
  b.add(controls, UiKind.Button, UiStyle.BORDER, 'Boost Fan Curve', '/actions/boost_fans', 202);

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'live://beau-5090/gpu0/queue',
    'live://beau-5090/gpu0/queue',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Navigation', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '→ Inspect zimacube Swarm Cache', 'xp://zimacube', 0);
  return b.encode();
}

function buildZimaUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'ZimaCube Swarm Vault — xp://zimacube', '', 0);
  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'LAN Content-Addressed BLAKE3 Blob Mirror · 10GbE RDMA · Zero-DHT Latency',
    '',
    0,
  );

  const grid = b.add(root, UiKind.Grid, UiStyle.FILL, 'Storage & Swarm Metrics', '', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'LAN Cache Hit', 'live://zimacube/telemetry/cache_hit', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'NVMe Pool Temp', 'live://zimacube/telemetry/temp', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Mesh Bandwidth', 'live://local/telemetry/throughput', 0);

  const row = b.add(root, UiKind.StackH, UiStyle.NONE, '', '', 0);
  b.add(row, UiKind.Button, UiStyle.ACCENT, 'Verify BLAKE3 Scrub', '/actions/pin_shard', 301);
  b.add(row, UiKind.Link, UiStyle.BORDER | UiStyle.MONO, '← Return to xp://local', 'xp://local', 0);

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'live://zimacube/blobs/manifest',
    'live://zimacube/blobs/manifest',
    0,
  );
  return b.encode();
}

function buildMacbookUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'MacBook-M5 Edge Console — xp://macbook-m5', '', 0);
  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Apple Silicon Unified Memory · Local Factotum Keyring · WebGPU SXP Client',
    '',
    0,
  );

  const grid = b.add(root, UiKind.Grid, UiStyle.FILL, 'Edge Telemetry', '', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'Unified Mem', 'live://macbook-m5/gpu0/vram', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'SoC Thermal', 'live://macbook-m5/telemetry/temp', 0);
  b.add(grid, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Headscale RTT', 'live://local/telemetry/rtt', 0);

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Mesh Peers', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '← Return to xp://local', 'xp://local', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '→ Jump to xp://beau-5090', 'xp://beau-5090', 0);
  return b.encode();
}

function buildMetaspaceUi(hashes: {
  banner: string;
  video: string;
  audio: string;
  wasm: string;
}): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Xirtus Metaspace — xp://local/metaspace/xirtus', '', 0);

  b.add(
    root,
    UiKind.PresenceBar,
    UiStyle.BORDER,
    'Live Space Visitors',
    'live://local/metaspace/xirtus/presence',
    0,
  );

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Sovereign Personal Space · BLAKE3-Verified Media · Tier-2 PKU Wasm Sandbox · Zero HTML/JS',
    '',
    0,
  );

  const metrics = b.add(root, UiKind.Grid, UiStyle.FILL, 'Space Telemetry', '', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'Active Visitors', 'live://local/metaspace/xirtus/visitors', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Swarm Bandwidth', 'live://local/telemetry/throughput', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Wasm Fuel Pool', 'live://local/metaspace/xirtus/fuel', 0);

  const mediaGrid = b.add(root, UiKind.Grid, UiStyle.FILL, 'Content-Addressed Media & Sandboxed Apps', '', 0);
  b.add(
    mediaGrid,
    UiKind.Image,
    UiStyle.BORDER,
    'Xirtus Cyber-Minimalist Banner',
    `hash://blake3:${hashes.banner}`,
    0,
  );
  b.add(
    mediaGrid,
    UiKind.Video,
    UiStyle.BORDER,
    'Lugosi SXP9 120fps Demo Reel (AV1)',
    `hash://blake3:${hashes.video}`,
    0,
  );
  b.add(
    mediaGrid,
    UiKind.Audio,
    UiStyle.BORDER,
    'Midnight PDX Synth — Spatial Room (Opus)',
    `hash://blake3:${hashes.audio}`,
    0,
  );
  b.add(
    mediaGrid,
    UiKind.WasmApp,
    UiStyle.BORDER | UiStyle.ACCENT,
    'Collaborative Vector Whiteboard (wasm32-p2)',
    `hash://blake3:${hashes.wasm}`,
    401,
  );

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'Space Activity Stream',
    'live://local/metaspace/xirtus/feed',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Connected Sovereign Apps', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open P2P Drive Vault (xp://local/drive)', 'xp://local/drive', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open Live Manifesto CRDT Doc (xp://local/docs/manifesto)', 'xp://local/docs/manifesto', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function buildDriveUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Kintsugi P2P Drive — xp://local/drive', '', 0);

  b.add(
    root,
    UiKind.PresenceBar,
    UiStyle.BORDER,
    'Synced Vault Peers',
    'live://local/drive/presence',
    0,
  );

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Nextcloud-Style Content-Addressed P2P Drive · BLAKE3 Chunks · 1-Click Attenuated cap:// Sharing',
    '',
    0,
  );

  const stats = b.add(root, UiKind.Grid, UiStyle.FILL, 'Vault Metrics', '', 0);
  b.add(stats, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'Minted Cap Shares', 'live://local/drive/shares_count', 0);
  b.add(stats, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'LAN Cache Hit', 'live://zimacube/telemetry/cache_hit', 0);
  b.add(stats, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Swarm Throughput', 'live://local/telemetry/throughput', 0);

  b.add(
    root,
    UiKind.FileTree,
    UiStyle.BORDER | UiStyle.SCROLL | UiStyle.FILL,
    'Content-Addressed Drive Tree (/drive)',
    'live://local/drive/tree',
    501,
  );

  const actions = b.add(root, UiKind.StackH, UiStyle.NONE, '', '', 0);
  b.add(actions, UiKind.Button, UiStyle.ACCENT, 'Verify BLAKE3 Scrub', '/actions/pin_shard', 301);
  b.add(actions, UiKind.Button, UiStyle.BORDER, 'Mint Root Drive cap://', '/actions/drive_share', 502);

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Navigation', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open Spread Eagle Sheet (xp://local/sheets/nicholas-estate-strategies)', 'xp://local/sheets/nicholas-estate-strategies', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open Assuit Local-HTML Doc (xp://local/docs/assuit)', 'xp://local/docs/assuit', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Visit Xirtus Metaspace (xp://local/metaspace/xirtus)', 'xp://local/metaspace/xirtus', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Edit Live Manifesto (xp://local/docs/manifesto)', 'xp://local/docs/manifesto', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function buildDocsUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Kintsugi Live Docs — xp://local/docs/manifesto', '', 0);

  b.add(
    root,
    UiKind.PresenceBar,
    UiStyle.BORDER,
    'Active Collaborators',
    'live://local/docs/manifesto/presence',
    0,
  );

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Google Docs-Style Collaborative CRDT Editor · Real SXP9 Write(/docs/manifesto/ops) · Live BLAKE3 Snapshots',
    '',
    0,
  );

  b.add(
    root,
    UiKind.RichText,
    UiStyle.BORDER | UiStyle.FILL | UiStyle.SCROLL,
    'The Lugosi Post-Web Manifesto',
    'live://local/docs/manifesto/text',
    601,
  );

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'CRDT Op Log (/docs/manifesto/ops)',
    'live://local/docs/manifesto/ops',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Navigation', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Visit Xirtus Metaspace (xp://local/metaspace/xirtus)', 'xp://local/metaspace/xirtus', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open P2P Drive (xp://local/drive)', 'xp://local/drive', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function buildWasmAppUi(wasmHash: string): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(NO_NODE, UiKind.StackV, UiStyle.FILL, 'Kintsugi WASM Shader — xp://local/apps/wasm', '', 0);

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'First-Class hash://blake3 WebAssembly Applet · Bound to live://local/telemetry/cpu · PKU Capability Sandbox',
    '',
    0,
  );

  const metrics = b.add(root, UiKind.Grid, UiStyle.FILL, 'Live Host Telemetry Streams', '', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT, 'Host CPU Stream', 'live://local/telemetry/cpu', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Mesh Throughput', 'live://local/telemetry/throughput', 0);
  b.add(metrics, UiKind.Metric, UiStyle.BORDER | UiStyle.MONO, 'Gateway RTT', 'live://local/telemetry/rtt', 0);

  b.add(
    root,
    UiKind.WasmApp,
    UiStyle.BORDER | UiStyle.ACCENT | UiStyle.FILL,
    'Kintsugi Plasma Shader (lugosi-shader.wasm)',
    `hash://blake3:${wasmHash}`,
    701,
  );

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'Host Action Sink (/actions/ping)',
    'live://local/actions/ping',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Navigation', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Visit Xirtus Metaspace (xp://local/metaspace/xirtus)', 'xp://local/metaspace/xirtus', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open P2P Drive (xp://local/drive)', 'xp://local/drive', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function buildSpreadEagleUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(
    NO_NODE,
    UiKind.StackV,
    UiStyle.FILL,
    'Spread Eagle — xp://local/sheets/nicholas-estate-strategies',
    '',
    0,
  );

  b.add(
    root,
    UiKind.PresenceBar,
    UiStyle.BORDER,
    'Active Portfolio Sync Nodes',
    'live://local/sheets/nicholas-estate-strategies/presence',
    0,
  );

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Nicholas Estate Strategies · Native SXP9 Portfolio Sheet · Live Rent, Mortgage & Cashflow Rollup',
    '',
    0,
  );

  const kpis = b.add(root, UiKind.Grid, UiStyle.FILL, 'Portfolio KPIs', '', 0);
  b.add(
    kpis,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT,
    'Gross Monthly Rent',
    'live://local/sheets/nicholas-estate-strategies/kpis/gross_monthly_rent',
    0,
  );
  b.add(
    kpis,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'Active Mortgages',
    'live://local/sheets/nicholas-estate-strategies/kpis/active_mortgages',
    0,
  );
  b.add(
    kpis,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT,
    'Net Cashflow',
    'live://local/sheets/nicholas-estate-strategies/kpis/net_cashflow',
    0,
  );
  b.add(
    kpis,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'Portfolio Debt',
    'live://local/sheets/nicholas-estate-strategies/kpis/portfolio_debt',
    0,
  );

  const actions = b.add(root, UiKind.StackH, UiStyle.NONE, '', '', 0);
  b.add(actions, UiKind.Button, UiStyle.ACCENT, 'Recalculate Rollup', '/actions/sheet_recalc', 801);
  b.add(actions, UiKind.Button, UiStyle.BORDER, 'Mint Sheet cap://', '/actions/drive_share', 802);

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'Property & Debt Schedule (/sheets/nicholas-estate-strategies/ledger)',
    'live://local/sheets/nicholas-estate-strategies/ledger',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Quick Links', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open P2P Drive (xp://local/drive)', 'xp://local/drive', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open Assuit Local-HTML Doc (xp://local/docs/assuit)', 'xp://local/docs/assuit', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '→ Open Live Manifesto (xp://local/docs/manifesto)', 'xp://local/docs/manifesto', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function buildAssuitDocUi(): Uint8Array {
  const b = new UiBuilder();
  const root = b.add(
    NO_NODE,
    UiKind.StackV,
    UiStyle.FILL,
    'Assuit Local-HTML Doc — xp://local/docs/assuit',
    '',
    0,
  );

  b.add(
    root,
    UiKind.PresenceBar,
    UiStyle.BORDER,
    'Active Collaborators',
    'live://local/docs/assuit/presence',
    0,
  );

  b.add(
    root,
    UiKind.Text,
    UiStyle.MONO,
    'Assuit Interactive Local-HTML Document Node · SXP9 Write(/docs/assuit/ops) · Live CRDT + BLAKE3 Hash Verification',
    '',
    0,
  );

  const statusGrid = b.add(root, UiKind.Grid, UiStyle.FILL, 'CRDT & Content-Addressed Status', '', 0);
  b.add(
    statusGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.ACCENT,
    'CRDT Status',
    'live://local/docs/assuit/status',
    0,
  );
  b.add(
    statusGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'BLAKE3 Snapshot',
    'live://local/docs/assuit/hash',
    0,
  );
  b.add(
    statusGrid,
    UiKind.Metric,
    UiStyle.BORDER | UiStyle.MONO,
    'Document Payload',
    'live://local/docs/assuit/size',
    0,
  );

  b.add(
    root,
    UiKind.RichText,
    UiStyle.BORDER | UiStyle.FILL | UiStyle.SCROLL,
    'Assuit Local-HTML Document Source (/docs/assuit/text)',
    'live://local/docs/assuit/text',
    602,
  );

  b.add(
    root,
    UiKind.StreamView,
    UiStyle.BORDER | UiStyle.MONO | UiStyle.SCROLL,
    'CRDT Op Log (/docs/assuit/ops)',
    'live://local/docs/assuit/ops',
    0,
  );

  const links = b.add(root, UiKind.List, UiStyle.BORDER, 'Navigation', '', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open Spread Eagle Sheet (xp://local/sheets/nicholas-estate-strategies)', 'xp://local/sheets/nicholas-estate-strategies', 0);
  b.add(links, UiKind.Link, UiStyle.ACCENT | UiStyle.MONO, '→ Open P2P Drive (xp://local/drive)', 'xp://local/drive', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '→ Open Live Manifesto (xp://local/docs/manifesto)', 'xp://local/docs/manifesto', 0);
  b.add(links, UiKind.Link, UiStyle.MONO, '← Return to xp://local Control Plane', 'xp://local', 0);

  return b.encode();
}

function normalizePath(path: string): string {
  const trimmed = path.replace(/^\/+|\/+$/g, '');
  return trimmed ? `/${trimmed}` : '/';
}

function joinPath(base: string, rel: string): string {
  if (rel.startsWith('/')) return normalizePath(rel);
  const cleanBase = base.replace(/\/+$/, '');
  const cleanRel = rel.replace(/^\/+/, '');
  return normalizePath(`${cleanBase}/${cleanRel}`);
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength < 32 || b.byteLength < 32) return false;
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function inferMimeType(path: string, content: Uint8Array): MimeType {
  if (
    path.endsWith('/ui/index') ||
    (content.byteLength >= 4 &&
      content[0] === 0x53 &&
      content[1] === 0x58 &&
      content[2] === 0x55 &&
      content[3] === 0x49)
  ) {
    return MimeType.Sxui;
  }
  if (
    path.endsWith('.json') ||
    path.endsWith('/peers') ||
    path.endsWith('/metrics') ||
    path.endsWith('/presence') ||
    path.endsWith('/tree')
  ) {
    return MimeType.Json;
  }
  if (path.endsWith('.wasm')) return MimeType.Wasm;
  if (path.endsWith('.md')) return MimeType.Markdown;
  if (path.endsWith('.png')) return MimeType.Png;
  if (path.endsWith('.webp')) return MimeType.Webp;
  if (path.endsWith('.mp4')) return MimeType.Mp4;
  return MimeType.Utf8;
}

export class LocalLoopbackSimulator {
  private readonly files = new Map<string, Uint8Array>();
  private readonly fids = new Map<number, string>();
  private readonly blobs = new Map<string, StoredBlob>();
  private readonly pendingUploads = new Map<
    string,
    { totalChunks: number; chunks: Map<number, Uint8Array> }
  >();
  private readonly subscriptions = new Map<number, string>(); // fid -> livePath
  private activeCap: CapToken;
  private tickCount = 0;
  private streamTimer: ReturnType<typeof setInterval> | null = null;
  private pushHandler: ((frameBytes: Uint8Array) => void) | null = null;
  private sessionId = 0x5850_9a01_cafe_0001n;
  private pushSeq = 10_000n;

  // Dynamic simulated metrics
  private cpuPct = 34.2;
  private gpuTemp = 62.4;
  private vramGb = 21.6;
  private powerW = 342;
  private tps = 114.2;
  private throughputGbps = 4.82;
  private queueDepth = 3;
  private driveSharesCount = 2;
  private wasmFuel = 842_100;
  private sheetRollupCount = 1;
  private readonly crdtDocs = new Map<
    string,
    { text: string; revision: number; opsLog: string[]; mime: string }
  >([
    [
      '/docs/manifesto',
      {
        revision: 4,
        mime: 'text/markdown',
        text: [
          '# The Lugosi Post-Web Manifesto',
          '',
          '1. Zero HTML/CSS/JS bundles on the wire — every screen is a flat binary SXUI scene graph.',
          '2. Every byte of media and code is BLAKE3 content-addressed (hash://blake3:...) and verified before render.',
          '3. Every resource is governed by an attenuated 208-byte Ed25519 CapToken bound to a hardware PKU domain.',
          '4. Collaboration is native: editing this document streams real SXP9 Write(/docs/manifesto/ops) frames.',
          '',
          'Try editing this text live — watch the BLAKE3 snapshot hash and CRDT op log update in real time.',
        ].join('\n'),
        opsLog: [],
      },
    ],
    [
      '/docs/assuit',
      {
        revision: 3,
        mime: 'text/html',
        text: [
          '<!doctype html>',
          '<html lang="en" data-sxp-node="xp://local/docs/assuit">',
          '<head>',
          '  <meta charset="utf-8" />',
          '  <title>Assuit — Local-HTML Sovereign Document</title>',
          '</head>',
          '<body>',
          '  <main>',
          '    <h1>Assuit // Sovereign Local-HTML Node</h1>',
          '    <p>Mounted at <code>xp://local/docs/assuit</code> with live SXP9 CRDT sync and BLAKE3 content-addressed snapshots.</p>',
          '    <section id="linked-sheets">',
          '      <h2>Linked Portfolio Ledger</h2>',
          '      <a href="xp://local/sheets/nicholas-estate-strategies">Spread Eagle — Nicholas Estate Strategies</a>',
          '    </section>',
          '  </main>',
          '</body>',
          '</html>',
        ].join('\n'),
        opsLog: [],
      },
    ],
  ]);
  private mediaHashes = {
    banner: '0'.repeat(64),
    video: '0'.repeat(64),
    audio: '0'.repeat(64),
    wasm: '0'.repeat(64),
  };

  constructor() {
    this.fids.set(0, '/');
    const issuer = new Uint8Array(32);
    const subject = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      issuer[i] = (0xa1 + i * 7) & 0xff;
      subject[i] = (0x4b + i * 11) & 0xff;
    }
    this.activeCap = mintCapToken({
      issuer,
      subject,
      rights: Rights.ALL,
      pkuDomain: 7,
      expiresAt: BigInt(Math.floor(Date.now() / 1000) + 86400),
      pathPrefix: '/',
    });

    this.seedBlobs();
    this.seedNamespaces();
  }

  private seedNamespaces(): void {
    // Root / local node
    this.files.set('/ui/index', buildLocalUi());
    this.files.set('/telemetry/summary', utf8Encode(this.renderSummary()));
    this.files.set('/telemetry/cpu', utf8Encode(`${this.cpuPct.toFixed(1)}%`));
    this.files.set('/telemetry/temp', utf8Encode('62.4 °C'));
    this.files.set('/telemetry/throughput', utf8Encode('4.82 Gbps'));
    this.files.set('/telemetry/rtt', utf8Encode('0.42 ms'));
    this.files.set('/gpu0/metrics', utf8Encode(this.renderGpuMetrics()));
    this.files.set('/gpu0/queue', utf8Encode(this.renderGpuQueue()));
    this.files.set('/gpu0/vram', utf8Encode('21.6 / 32.0 GB'));
    this.files.set('/gpu0/power', utf8Encode('342 W'));
    this.files.set('/gpu0/tps', utf8Encode('114.2 tok/s'));
    this.files.set('/actions/infer', utf8Encode('READY: write prompt UTF-8 bytes to dispatch on GPU0'));
    this.files.set('/actions/rebalance', utf8Encode('READY: write "1" to rebalance SXP mesh routes'));
    this.files.set('/actions/flush_queue', utf8Encode('READY: write "1" to flush pending GPU0 queue'));
    this.files.set('/actions/boost_fans', utf8Encode('READY: write "1" to set RTX 5090 fans to 85%'));
    this.files.set('/actions/pin_shard', utf8Encode('READY: write "1" to run BLAKE3 integrity scrub'));
    this.files.set('/net/names', utf8Encode('local -> ed25519:a1a8afb6\nbeau-5090 -> ed25519:e94c10fa\nzimacube -> ed25519:7c22d019\nmacbook-m5 -> ed25519:33fe8b20\n'));
    this.files.set('/net/peers', utf8Encode(JSON.stringify(this.getMeshPeers(), null, 2)));

    // Mounted remote nodes under /net/<node>
    this.files.set('/net/beau-5090/ui/index', buildBeauUi());
    this.files.set('/net/beau-5090/telemetry/temp', utf8Encode('62.4 °C'));
    this.files.set('/net/beau-5090/gpu0/vram', utf8Encode('21.6 / 32.0 GB'));
    this.files.set('/net/beau-5090/gpu0/power', utf8Encode('342 W'));
    this.files.set('/net/beau-5090/gpu0/tps', utf8Encode('114.2 tok/s'));
    this.files.set('/net/beau-5090/gpu0/queue', utf8Encode(this.renderGpuQueue()));
    this.files.set('/net/beau-5090/actions/infer', utf8Encode('READY'));
    this.files.set('/net/beau-5090/actions/boost_fans', utf8Encode('READY'));

    this.files.set('/net/zimacube/ui/index', buildZimaUi());
    this.files.set('/net/zimacube/telemetry/cache_hit', utf8Encode('99.4%'));
    this.files.set('/net/zimacube/telemetry/temp', utf8Encode('38.1 °C'));
    this.files.set('/net/zimacube/actions/pin_shard', utf8Encode('READY'));

    this.files.set('/net/macbook-m5/ui/index', buildMacbookUi());
    this.files.set('/net/macbook-m5/telemetry/temp', utf8Encode('44.0 °C'));
    this.files.set('/net/macbook-m5/gpu0/vram', utf8Encode('14.2 / 48.0 GB'));

    // Metaspace (xp://local/metaspace/xirtus)
    this.files.set('/metaspace/xirtus/ui/index', buildMetaspaceUi(this.mediaHashes));
    this.files.set(
      '/metaspace/xirtus/presence',
      utf8Encode(
        JSON.stringify([
          { name: 'xirtus', node: 'macbook-m5', color: '#22d3ee', status: 'hosting space' },
          { name: 'beau-5090', node: 'beau-5090', color: '#10b981', status: 'streaming AV1' },
          { name: 'zima-vault', node: 'zimacube', color: '#a78bfa', status: 'seeding 6 blobs' },
        ]),
      ),
    );
    this.files.set('/metaspace/xirtus/visitors', utf8Encode('3 online'));
    this.files.set('/metaspace/xirtus/fuel', utf8Encode(`${this.wasmFuel.toLocaleString()} / 1,000,000`));
    this.files.set(
      '/metaspace/xirtus/feed',
      utf8Encode(
        [
          '[metaspace] xirtus pinned Banner SVG -> hash://blake3:' + this.mediaHashes.banner.slice(0, 16) + '…',
          '[metaspace] beau-5090 joined spatial audio room (Opus 48kHz)',
          '[wasm] Whiteboard component mounted in PKU:D7 capability sandbox',
        ].join('\n'),
      ),
    );

    // P2P Drive (xp://local/drive)
    this.files.set('/drive/ui/index', buildDriveUi());
    this.files.set(
      '/drive/presence',
      utf8Encode(
        JSON.stringify([
          { name: 'local-node', node: 'local', color: '#22d3ee', status: 'vault rw' },
          { name: 'zimacube', node: 'zimacube', color: '#10b981', status: '10GbE mirror synced' },
          { name: 'beau-5090', node: 'beau-5090', color: '#f59e0b', status: 'read-only shard' },
        ]),
      ),
    );
    this.files.set('/drive/shares_count', utf8Encode(`${this.driveSharesCount} active`));
    this.files.set('/actions/drive_share', utf8Encode('READY: write file path to mint attenuated cap:// share link'));
    this.files.set('/actions/wasm_step', utf8Encode('READY: write step payload to execute metered Wasm op'));
    this.files.set('/actions/ping', utf8Encode('READY: awaiting WASM sxp_host.emit_action(code)'));

    // First-Class WASM Applet (xp://local/apps/wasm)
    this.files.set('/apps/wasm/ui/index', buildWasmAppUi(this.mediaHashes.wasm));

    // Collaborative Docs (xp://local/docs/manifesto)
    const manifestoDoc = this.crdtDocs.get('/docs/manifesto')!;
    const initialDocHash = blake3Hex(utf8Encode(manifestoDoc.text));
    manifestoDoc.opsLog = [
      `[rev#1] xirtus · init manifesto · blake3:${initialDocHash.slice(0, 16)}…`,
      `[rev#2] beau-5090 · appended PKU CapToken clause`,
      `[rev#3] zimacube · pinned snapshot to LAN swarm`,
      `[rev#4] local · live CRDT stream attached (${manifestoDoc.text.length}B)`,
    ];
    this.files.set('/docs/manifesto/ui/index', buildDocsUi());
    this.files.set(
      '/docs/manifesto/presence',
      utf8Encode(
        JSON.stringify([
          { name: 'xirtus', node: 'macbook-m5', color: '#22d3ee', status: 'editing line 4' },
          { name: 'beau-5090', node: 'beau-5090', color: '#10b981', status: 'reviewing section 2' },
          { name: 'zimacube', node: 'zimacube', color: '#a78bfa', status: 'auto-pinning snapshots' },
        ]),
      ),
    );
    this.files.set('/docs/manifesto/text', utf8Encode(manifestoDoc.text));
    this.files.set('/docs/manifesto/ops', utf8Encode(manifestoDoc.opsLog.join('\n')));

    // Spread Eagle Portfolio Sheet (xp://local/sheets/nicholas-estate-strategies)
    this.files.set('/sheets/nicholas-estate-strategies/ui/index', buildSpreadEagleUi());
    this.files.set(
      '/sheets/nicholas-estate-strategies/presence',
      utf8Encode(
        JSON.stringify([
          { name: 'xirtus', node: 'macbook-m5', color: '#22d3ee', status: 'reconciling Q4 rent roll' },
          { name: 'zimacube', node: 'zimacube', color: '#10b981', status: 'blake3 ledger mirrored' },
          { name: 'local-node', node: 'local', color: '#f59e0b', status: 'formula engine ready' },
        ]),
      ),
    );
    this.files.set('/sheets/nicholas-estate-strategies/kpis/gross_monthly_rent', utf8Encode('$18,450 / mo'));
    this.files.set('/sheets/nicholas-estate-strategies/kpis/active_mortgages', utf8Encode('4 active · 5.62% avg'));
    this.files.set('/sheets/nicholas-estate-strategies/kpis/net_cashflow', utf8Encode('+$6,820 / mo'));
    this.files.set('/sheets/nicholas-estate-strategies/kpis/portfolio_debt', utf8Encode('$1,482,500'));
    this.files.set('/sheets/nicholas-estate-strategies/ledger', utf8Encode(this.renderSpreadEagleLedger()));
    this.files.set('/actions/sheet_recalc', utf8Encode('READY: write "1" to recalculate Spread Eagle portfolio rollup'));

    // Assuit Local-HTML Document Node (xp://local/docs/assuit)
    const assuitDoc = this.crdtDocs.get('/docs/assuit')!;
    const assuitBytes = utf8Encode(assuitDoc.text);
    const assuitHash = blake3Hex(assuitBytes);
    assuitDoc.opsLog = [
      `[rev#1] xirtus · mounted assuit.local.html -> /docs/assuit`,
      `[rev#2] zimacube · pinned snapshot blake3:${assuitHash.slice(0, 16)}…`,
      `[rev#3] local · CRDT live stream bound (${assuitBytes.byteLength}B · text/html)`,
    ];
    this.files.set('/docs/assuit/ui/index', buildAssuitDocUi());
    this.files.set(
      '/docs/assuit/presence',
      utf8Encode(
        JSON.stringify([
          { name: 'xirtus', node: 'macbook-m5', color: '#22d3ee', status: 'editing local-html' },
          { name: 'zimacube', node: 'zimacube', color: '#a78bfa', status: 'blake3 hash verified' },
          { name: 'local-node', node: 'local', color: '#10b981', status: 'CRDT synced' },
        ]),
      ),
    );
    this.files.set('/docs/assuit/status', utf8Encode(`SYNCED · rev#${assuitDoc.revision}`));
    this.files.set('/docs/assuit/hash', utf8Encode(`blake3:${assuitHash.slice(0, 16)}…`));
    this.files.set('/docs/assuit/size', utf8Encode(`${assuitBytes.byteLength} B · text/html`));
    this.files.set('/docs/assuit/text', assuitBytes);
    this.files.set('/docs/assuit/ops', utf8Encode(assuitDoc.opsLog.join('\n')));

    this.refreshBlobManifest();
  }

  private seedBlobs(): void {
    const samples: Array<{ name: string; mime: string; content: string; peers: string[] }> = [
      {
        name: 'lugosi-mesh-config.sxp',
        mime: 'text/plain',
        content: [
          '# Lugosi SXP9 Mesh Topology & PKU Policy',
          'protocol = "SXP9/v1"',
          'pku_default_domain = 7',
          'transport = "quic+noise_ik"',
          'swarm_chunk_bytes = 65536',
          'peers = ["local", "beau-5090", "zimacube", "macbook-m5"]',
        ].join('\n'),
        peers: ['local', 'zimacube', 'beau-5090', 'macbook-m5'],
      },
      {
        name: 'qwen3-32b-q4_k_m.shard0.meta',
        mime: 'application/json',
        content: JSON.stringify(
          {
            model: 'Qwen3-32B-Instruct-Q4_K_M',
            shard: 0,
            totalShards: 8,
            quantization: 'Q4_K_M',
            vramRequiredMb: 19400,
            preferredNode: 'beau-5090',
            cacheMirror: 'zimacube',
          },
          null,
          2,
        ),
        peers: ['zimacube', 'beau-5090'],
      },
      {
        name: 'sexdisplay-theme-aerospace.toml',
        mime: 'text/plain',
        content: [
          '[sexdisplay]',
          'fps_target = 120',
          'zero_copy_pdx = true',
          'bg_hex = "#05070B"',
          'accent_cyan = "#22D3EE"',
          'font_mono = "JetBrains Mono"',
        ].join('\n'),
        peers: ['local', 'macbook-m5'],
      },
      {
        name: 'xirtus-banner.svg',
        mime: 'image/svg+xml',
        content: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 220"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#05070b"/><stop offset="50%" stop-color="#0d1b2a"/><stop offset="100%" stop-color="#07131f"/></linearGradient></defs><rect width="640" height="220" fill="url(#g)"/><g stroke="#22d3ee" stroke-opacity="0.18"><path d="M0 40H640M0 80H640M0 120H640M0 160H640M80 0V220M160 0V220M240 0V220M320 0V220M400 0V220M480 0V220M560 0V220"/></g><circle cx="510" cy="110" r="68" fill="none" stroke="#22d3ee" stroke-opacity="0.4" stroke-width="1.5"/><circle cx="510" cy="110" r="42" fill="none" stroke="#a78bfa" stroke-opacity="0.55" stroke-width="1.5"/><text x="36" y="96" fill="#eef2f8" font-family="monospace" font-size="26" font-weight="700">XIRTUS // METASPACE</text><text x="36" y="130" fill="#22d3ee" font-family="monospace" font-size="13">SXP9 ZERO-COPY SCENE GRAPH · BLAKE3 VERIFIED</text></svg>',
        peers: ['local', 'zimacube', 'macbook-m5'],
      },
      {
        name: 'lugosi-demo-120fps.av1.meta',
        mime: 'video/av1',
        content: JSON.stringify({ codec: 'av1', fps: 120, resolution: '2560x1440', bitrateMbps: 18.4, durationSec: 42 }),
        peers: ['beau-5090', 'zimacube'],
      },
      {
        name: 'midnight-pdx-synth.opus.meta',
        mime: 'audio/opus',
        content: JSON.stringify({ codec: 'opus', sampleRate: 48000, channels: 2, bitrateKbps: 192, durationSec: 214 }),
        peers: ['local', 'zimacube'],
      },
      {
        name: 'nicholas-estate-strategies.sheet.json',
        mime: 'application/json',
        content: JSON.stringify(
          {
            app: 'Spread Eagle',
            uri: 'xp://local/sheets/nicholas-estate-strategies',
            kpis: {
              grossMonthlyRentUsd: 18450,
              activeMortgages: 4,
              weightedAvgRatePct: 5.62,
              netCashflowUsd: 6820,
              portfolioDebtUsd: 1482500,
            },
            properties: [
              { id: 'NES-01', name: 'Oakridge Duplex', rent: 4600, piti: 2890, balance: 368000 },
              { id: 'NES-02', name: 'Hawthorne Triplex', rent: 6450, piti: 4120, balance: 524500 },
              { id: 'NES-03', name: 'Cedar Court SFR', rent: 3200, piti: 1980, balance: 245000 },
              { id: 'NES-04', name: 'Belmont Loft 4B', rent: 4200, piti: 2640, balance: 345000 },
            ],
          },
          null,
          2,
        ),
        peers: ['local', 'zimacube', 'macbook-m5'],
      },
      {
        name: 'assuit.local.html',
        mime: 'text/html',
        content: this.crdtDocs.get('/docs/assuit')!.text,
        peers: ['local', 'zimacube', 'macbook-m5'],
      },
    ];

    for (const s of samples) {
      const meta = this.pinBlob(s.name, utf8Encode(s.content), s.mime, s.peers);
      if (s.name === 'xirtus-banner.svg') this.mediaHashes.banner = meta.digestHex;
      if (s.name === 'lugosi-demo-120fps.av1.meta') this.mediaHashes.video = meta.digestHex;
      if (s.name === 'midnight-pdx-synth.opus.meta') this.mediaHashes.audio = meta.digestHex;
    }

    // Pre-seed genuine WebAssembly 1.0 shader applet binary
    const shaderWasmMeta = this.pinBlob(
      'lugosi-shader.wasm',
      buildBuiltinShaderWasm(),
      'application/wasm',
      ['local', 'beau-5090', 'macbook-m5'],
    );
    this.mediaHashes.wasm = shaderWasmMeta.digestHex;
  }

  private refreshBlobManifest(): void {
    const blobs = this.listBlobs();
    const manifest = blobs
      .map((b) => `hash://blake3:${b.digestHex}  ${b.size}B  [${b.peers.join(',')}]  ${b.name}`)
      .join('\n');
    const bytes = utf8Encode(manifest + '\n');
    this.files.set('/blobs/manifest', bytes);
    this.files.set('/net/zimacube/blobs/manifest', bytes);

    const driveTree = blobs.map((b) => ({
      path: `/drive/${b.name}`,
      name: b.name,
      size: b.size,
      hash: `hash://blake3:${b.digestHex}`,
      mime: b.mime,
      peers: b.peers,
    }));
    this.files.set('/drive/tree', utf8Encode(JSON.stringify(driveTree, null, 2)));
  }

  getActiveCap(): CapToken {
    return this.activeCap;
  }

  setActiveCap(cap: CapToken): void {
    this.activeCap = cap;
  }

  getSessionId(): bigint {
    return this.sessionId;
  }

  listPaths(): string[] {
    return Array.from(this.files.keys()).sort();
  }

  listBlobs(): SwarmBlobMeta[] {
    return Array.from(this.blobs.values())
      .map((b) => b.meta)
      .sort((a, b) => b.pinnedAt - a.pinnedAt);
  }

  pinBlob(name: string, data: Uint8Array, mime = 'application/octet-stream', peers = ['local', 'zimacube']): SwarmBlobMeta {
    const digestHex = blake3Hex(data);
    const chunks = Math.max(1, Math.ceil(data.byteLength / CHUNK_SIZE));
    const meta: SwarmBlobMeta = {
      digestHex,
      name,
      mime,
      size: data.byteLength,
      chunks,
      peers,
      pinnedAt: Date.now(),
    };
    this.blobs.set(digestHex, { meta, data: data.slice() });
    this.refreshBlobManifest();
    return meta;
  }

  getBlobMeta(digestHex: string): SwarmBlobMeta | undefined {
    return this.blobs.get(digestHex.toLowerCase())?.meta;
  }

  getMeshPeers() {
    return [
      { id: 'local', role: 'Control Plane (SexOS PDX)', rttMs: 0.08, pku: 7, status: 'online', load: 0.24 },
      { id: 'beau-5090', role: 'RTX 5090 32GB Compute', rttMs: 0.42, pku: 7, status: 'online', load: 0.78 },
      { id: 'zimacube', role: 'LAN BLAKE3 Vault (10GbE)', rttMs: 0.31, pku: 4, status: 'online', load: 0.35 },
      { id: 'macbook-m5', role: 'Apple Silicon Edge', rttMs: 1.15, pku: 7, status: 'online', load: 0.41 },
    ];
  }

  private renderSummary(): string {
    const ts = new Date().toISOString().slice(11, 23);
    return [
      `[${ts}] SXP9/v1 PKU:D${this.activeCap.pkuDomain} · 4 peers online`,
      `  beau-5090 : ${this.gpuTemp.toFixed(1)}°C | ${this.vramGb.toFixed(1)}/32GB VRAM | ${this.powerW}W | ${this.tps.toFixed(1)} tok/s`,
      `  zimacube  : 99.4% BLAKE3 LAN hit | ${this.blobs.size} pinned blobs | 10GbE ready`,
      `  mesh      : ${this.throughputGbps.toFixed(2)} Gbps aggregate | queue_depth=${this.queueDepth}`,
    ].join('\n');
  }

  private renderGpuMetrics(): string {
    return JSON.stringify(
      {
        device: 'NVIDIA GeForce RTX 5090',
        temp_c: Number(this.gpuTemp.toFixed(1)),
        vram_used_gb: Number(this.vramGb.toFixed(2)),
        vram_total_gb: 32.0,
        power_w: this.powerW,
        tokens_per_sec: Number(this.tps.toFixed(1)),
        queue_depth: this.queueDepth,
        pku_domain: 7,
      },
      null,
      2,
    );
  }

  private renderGpuQueue(): string {
    const ts = new Date().toISOString().slice(11, 19);
    return [
      `[${ts}] gpu0/queue depth=${this.queueDepth} · PDX ring 0x7f00_4000`,
      `  #01 [RUNNING]  qwen3-32b-q4_k_m   ${this.tps.toFixed(1)} tok/s  (pku=D7)`,
      `  #02 [QUEUED ]  sxp-embed-batch    256 seqs`,
      `  #03 [QUEUED ]  sexdisplay-sdf     120fps frame`,
    ].join('\n');
  }

  private renderSpreadEagleLedger(): string {
    const ts = new Date().toISOString().slice(11, 19);
    return [
      `[${ts}] Spread Eagle Rollup #${this.sheetRollupCount} · xp://local/sheets/nicholas-estate-strategies`,
      `  UNIT      PROPERTY              RENT/MO    DEBT SVC    NET CF      BALANCE`,
      `  NES-01    Oakridge Duplex       $4,600     $2,890      +$1,710     $368,000`,
      `  NES-02    Hawthorne Triplex     $6,450     $4,120      +$2,330     $524,500`,
      `  NES-03    Cedar Court SFR       $3,200     $1,980      +$1,220     $245,000`,
      `  NES-04    Belmont Loft 4B       $4,200     $2,640      +$1,560     $345,000`,
      `  ---------------------------------------------------------------------------`,
      `  TOTAL     4 Active Mortgages    $18,450    $11,630     +$6,820   $1,482,500`,
    ].join('\n');
  }

  startStreaming(onPush: (frameBytes: Uint8Array) => void): void {
    this.pushHandler = onPush;
    if (this.streamTimer) return;
    this.streamTimer = setInterval(() => this.tickStreams(), 1200);
  }

  stopStreaming(): void {
    if (this.streamTimer) {
      clearInterval(this.streamTimer);
      this.streamTimer = null;
    }
    this.pushHandler = null;
  }

  private tickStreams(): void {
    this.tickCount++;
    // Smooth realistic telemetry drift
    this.cpuPct = Math.max(8, Math.min(96, this.cpuPct + (Math.random() - 0.49) * 5.2));
    this.gpuTemp = Math.max(54, Math.min(79, this.gpuTemp + (Math.random() - 0.49) * 1.4));
    this.vramGb = Math.max(18.2, Math.min(29.8, this.vramGb + (Math.random() - 0.5) * 0.4));
    this.powerW = Math.round(Math.max(240, Math.min(510, this.powerW + (Math.random() - 0.5) * 18)));
    this.tps = Math.max(88, Math.min(142, this.tps + (Math.random() - 0.48) * 4.5));
    this.throughputGbps = Math.max(2.1, Math.min(9.4, this.throughputGbps + (Math.random() - 0.5) * 0.35));

    // Update synthetic files
    const tempStr = `${this.gpuTemp.toFixed(1)} °C`;
    const vramStr = `${this.vramGb.toFixed(1)} / 32.0 GB`;
    const powerStr = `${this.powerW} W`;
    const tpsStr = `${this.tps.toFixed(1)} tok/s`;
    const thrStr = `${this.throughputGbps.toFixed(2)} Gbps`;
    const rttStr = `${(0.32 + Math.random() * 0.18).toFixed(2)} ms`;

    this.files.set('/telemetry/summary', utf8Encode(this.renderSummary()));
    this.files.set('/telemetry/cpu', utf8Encode(`${this.cpuPct.toFixed(1)}%`));
    this.files.set('/telemetry/temp', utf8Encode(tempStr));
    this.files.set('/telemetry/throughput', utf8Encode(thrStr));
    this.files.set('/telemetry/rtt', utf8Encode(rttStr));
    this.files.set('/gpu0/metrics', utf8Encode(this.renderGpuMetrics()));
    this.files.set('/gpu0/queue', utf8Encode(this.renderGpuQueue()));
    this.files.set('/net/beau-5090/telemetry/temp', utf8Encode(tempStr));
    this.files.set('/net/beau-5090/gpu0/vram', utf8Encode(vramStr));
    this.files.set('/net/beau-5090/gpu0/power', utf8Encode(powerStr));
    this.files.set('/net/beau-5090/gpu0/tps', utf8Encode(tpsStr));
    this.files.set('/net/beau-5090/gpu0/queue', utf8Encode(this.renderGpuQueue()));
    this.files.set('/net/macbook-m5/telemetry/temp', utf8Encode(`${(42 + Math.sin(this.tickCount * 0.3) * 2.5).toFixed(1)} °C`));

    if (!this.pushHandler || this.subscriptions.size === 0) return;

    // Emit a single compound STREAM_PUSH frame containing updates for all active subscriptions
    const builder = new FrameBuilder(
      this.sessionId,
      ++this.pushSeq,
      this.activeCap.pkuDomain,
      FrameFlags.STREAM_PUSH | FrameFlags.PKU_HANDOFF,
    );
    let pushed = 0;
    for (const [fid, path] of this.subscriptions.entries()) {
      const data = this.files.get(path);
      if (data) {
        builder.pushOp(Opcode.StreamData, fid, Status.Ok, data);
        pushed++;
      }
    }
    if (pushed > 0) {
      this.pushHandler(builder.finish());
    }
  }

  private mapCapErrorToStatus(err: unknown): Status {
    if (err instanceof CapError) {
      if (err.code === 'Expired') return Status.CapExpired;
      if (err.code === 'PkuMismatch') return Status.PkuViolation;
      return Status.PermissionDenied;
    }
    return Status.PermissionDenied;
  }

  /**
   * Execute a raw binary `SXP9` request frame and return a raw binary `SXP9` response frame.
   */
  dispatch(reqBytes: Uint8Array): Uint8Array {
    const req = parseAndValidateFrame(reqBytes);
    const resp = new FrameBuilder(
      req.header.sessionId,
      req.header.seq,
      req.header.pkuDomain,
      FrameFlags.RESPONSE | FrameFlags.PKU_HANDOFF,
    );

    const nowSecs = BigInt(Math.floor(Date.now() / 1000));

    for (const op of req.ops) {
      const fid = op.header.fid;
      switch (op.header.opcode) {
        case Opcode.Attach: {
          try {
            const tokenBytes = decodeAttachBody(op.body);
            const token = decodeCapToken(tokenBytes);
            if (token.expiresAt !== 0n && nowSecs > token.expiresAt) {
              resp.pushOp(Opcode.Attach, fid, Status.CapExpired);
              break;
            }
            this.activeCap = token;
            this.fids.clear();
            this.fids.set(0, '/');
            this.subscriptions.clear();
            const pkuBytes = new Uint8Array(4);
            new DataView(pkuBytes.buffer).setUint32(0, token.pkuDomain, true);
            resp.pushOp(Opcode.Attach, fid, Status.Ok, pkuBytes);
          } catch {
            resp.pushOp(Opcode.Attach, fid, Status.InvalidFrame);
          }
          break;
        }

        case Opcode.CapGrant: {
          let grantReq: ReturnType<typeof decodeCapGrantBody>;
          try {
            grantReq = decodeCapGrantBody(op.body);
          } catch {
            resp.pushOp(Opcode.CapGrant, fid, Status.InvalidFrame);
            break;
          }
          if (this.activeCap.expiresAt !== 0n && nowSecs > this.activeCap.expiresAt) {
            resp.pushOp(Opcode.CapGrant, fid, Status.CapExpired);
            break;
          }
          if (this.activeCap.pkuDomain !== 0 && this.activeCap.pkuDomain !== req.header.pkuDomain) {
            resp.pushOp(Opcode.CapGrant, fid, Status.PkuViolation);
            break;
          }
          try {
            const child = attenuateCapToken(this.activeCap, {
              newSubject: grantReq.subject,
              newRights: grantReq.rights,
              newExpiresAt: grantReq.expiresAt,
              newPrefix: grantReq.prefix,
            });
            resp.pushOp(Opcode.CapGrant, fid, Status.Ok, encodeCapToken(child));
          } catch (e) {
            resp.pushOp(Opcode.CapGrant, fid, this.mapCapErrorToStatus(e));
          }
          break;
        }

        case Opcode.Walk: {
          try {
            const { newFid, path } = decodeWalkBody(op.body);
            const base = this.fids.get(fid);
            if (!base) {
              resp.pushOp(Opcode.Walk, newFid, Status.InvalidFid);
              break;
            }
            const target = joinPath(base, path);
            try {
              authorizeCapToken(this.activeCap, target, Rights.READ, req.header.pkuDomain, nowSecs);
            } catch (e) {
              resp.pushOp(Opcode.Walk, newFid, this.mapCapErrorToStatus(e));
              break;
            }
            if (!this.files.has(target)) {
              resp.pushOp(Opcode.Walk, newFid, Status.NotFound);
              break;
            }
            this.fids.set(newFid, target);
            resp.pushOp(Opcode.Walk, newFid, Status.Ok);
          } catch {
            resp.pushOp(Opcode.Walk, fid, Status.InvalidFrame);
          }
          break;
        }

        case Opcode.Read: {
          let offset: number;
          let maxLen: number;
          let ifNoneMatch: Uint8Array | undefined;
          if (op.body.byteLength === COND_READ_LEN) {
            const cond = decodeCondReadBody(op.body);
            offset = cond.offset;
            maxLen = cond.maxLen;
            ifNoneMatch = cond.ifNoneMatch;
          } else if (op.body.byteLength >= 8) {
            const reqRead = decodeReadBody(op.body);
            offset = reqRead.offset;
            maxLen = reqRead.maxLen;
          } else {
            resp.pushOp(Opcode.Read, fid, Status.InvalidFrame);
            break;
          }
          const path = this.fids.get(fid);
          if (!path) {
            resp.pushOp(Opcode.Read, fid, Status.InvalidFid);
            break;
          }
          try {
            authorizeCapToken(this.activeCap, path, Rights.READ, req.header.pkuDomain, nowSecs);
          } catch (e) {
            resp.pushOp(Opcode.Read, fid, this.mapCapErrorToStatus(e));
            break;
          }
          const content = this.files.get(path);
          if (!content) {
            resp.pushOp(Opcode.Read, fid, Status.NotFound);
            break;
          }
          if (ifNoneMatch) {
            const etag = blake3(content);
            if (bytesEqual32(etag, ifNoneMatch)) {
              resp.pushOp(Opcode.Read, fid, Status.NotModified);
              break;
            }
          }
          const slice = offset >= content.byteLength
            ? new Uint8Array(0)
            : content.subarray(offset, Math.min(offset + maxLen, content.byteLength));
          resp.pushOp(Opcode.Read, fid, Status.Ok, slice);
          break;
        }

        case Opcode.Stat: {
          const path = this.fids.get(fid);
          if (!path) {
            resp.pushOp(Opcode.Stat, fid, Status.InvalidFid);
            break;
          }
          try {
            authorizeCapToken(this.activeCap, path, Rights.READ, req.header.pkuDomain, nowSecs);
          } catch (e) {
            resp.pushOp(Opcode.Stat, fid, this.mapCapErrorToStatus(e));
            break;
          }
          const content = this.files.get(path);
          if (!content) {
            resp.pushOp(Opcode.Stat, fid, Status.NotFound);
            break;
          }
          const isWritable = path.includes('/actions/') || path.endsWith('/ops');
          const encoded = encodeNodeStat({
            size: BigInt(content.byteLength),
            mtime: nowSecs,
            etag: blake3(content),
            mime: inferMimeType(path, content),
            mode:
              NodeMode.READABLE |
              NodeMode.STREAMABLE |
              (isWritable ? NodeMode.WRITABLE : 0),
          });
          resp.pushOp(Opcode.Stat, fid, Status.Ok, encoded);
          break;
        }

        case Opcode.Write: {
          const path = this.fids.get(fid);
          if (!path) {
            resp.pushOp(Opcode.Write, fid, Status.InvalidFid);
            break;
          }
          try {
            authorizeCapToken(this.activeCap, path, Rights.WRITE, req.header.pkuDomain, nowSecs);
          } catch (e) {
            resp.pushOp(Opcode.Write, fid, this.mapCapErrorToStatus(e));
            break;
          }
          const payloadText = utf8Decode(op.body);
          const ts = new Date().toISOString().slice(11, 23);
          let responseMsg = `ACK [${ts}] wrote ${op.body.byteLength}B to ${path}`;

          if (path.endsWith('/actions/infer')) {
            this.queueDepth = Math.min(12, this.queueDepth + 1);
            this.tps = Math.min(145, this.tps + 6.4);
            responseMsg = `[${ts}] DISPATCHED on beau-5090 GPU0: "${payloadText || 'default_kernel'}" -> stream active (${this.tps.toFixed(1)} tok/s)`;
            this.files.set('/telemetry/summary', utf8Encode(`${this.renderSummary()}\n  [ACTION] ${responseMsg}`));
          } else if (path.endsWith('/actions/flush_queue')) {
            this.queueDepth = 1;
            responseMsg = `[${ts}] FLUSHED GPU0 queue -> depth=1`;
            this.files.set('/gpu0/queue', utf8Encode(this.renderGpuQueue()));
          } else if (path.endsWith('/actions/rebalance')) {
            this.throughputGbps = Math.min(9.6, this.throughputGbps + 0.9);
            responseMsg = `[${ts}] REBALANCED Headscale+LAN mesh -> ${this.throughputGbps.toFixed(2)} Gbps`;
          } else if (path.endsWith('/actions/boost_fans')) {
            this.gpuTemp = Math.max(52, this.gpuTemp - 4.2);
            responseMsg = `[${ts}] RTX 5090 fan curve boosted -> ${this.gpuTemp.toFixed(1)}°C`;
          } else if (path.endsWith('/actions/pin_shard')) {
            responseMsg = `[${ts}] BLAKE3 scrub verified ${this.blobs.size} blobs (0 corrupt chunks)`;
          } else if (path.endsWith('/actions/drive_share')) {
            const rawTarget = payloadText.trim();
            const sharePath = rawTarget.startsWith('/drive')
              ? rawTarget.slice(0, 64)
              : '/drive';
            let shareCap: CapToken;
            try {
              shareCap = attenuateCapToken(this.activeCap, {
                newRights: Rights.READ | Rights.STREAM,
                newExpiresAt: BigInt(Math.floor(Date.now() / 1000) + 3600),
                newPrefix: sharePath,
              });
            } catch {
              shareCap = mintCapToken({
                issuer: this.activeCap.issuer,
                subject: this.activeCap.subject,
                rights: Rights.READ | Rights.STREAM,
                pkuDomain: this.activeCap.pkuDomain,
                expiresAt: BigInt(Math.floor(Date.now() / 1000) + 3600),
                pathPrefix: sharePath,
              });
            }
            this.driveSharesCount += 1;
            this.files.set('/drive/shares_count', utf8Encode(`${this.driveSharesCount} active`));
            responseMsg = capTokenToUri(shareCap);
          } else if (path.endsWith('/actions/wasm_step')) {
            this.wasmFuel = Math.max(50_000, this.wasmFuel - 12_400);
            this.files.set('/metaspace/xirtus/fuel', utf8Encode(`${this.wasmFuel.toLocaleString()} / 1,000,000`));
            responseMsg = `[${ts}] WASM step OK · fuel remaining: ${this.wasmFuel.toLocaleString()} · PKU:D${this.activeCap.pkuDomain}`;
          } else if (path.endsWith('/actions/ping')) {
            responseMsg = `[${ts}] WASM HOST PING OK · payload="${payloadText}" · PKU:D${this.activeCap.pkuDomain}`;
          } else if (path.endsWith('/actions/sheet_recalc')) {
            this.sheetRollupCount += 1;
            this.files.set(
              '/sheets/nicholas-estate-strategies/ledger',
              utf8Encode(this.renderSpreadEagleLedger()),
            );
            responseMsg = `[${ts}] Spread Eagle rollup #${this.sheetRollupCount} reconciled · Net Cashflow +$6,820/mo · Portfolio Debt $1,482,500`;
          } else if (path.endsWith('/ops')) {
            let nextText = payloadText;
            try {
              const parsed = JSON.parse(payloadText);
              if (parsed && typeof parsed.text === 'string') {
                nextText = parsed.text;
              }
            } catch {
              // raw UTF-8 document text
            }
            const basePath = path.replace(/\/ops$/, '');
            let doc = this.crdtDocs.get(basePath);
            if (!doc) {
              doc = { text: '', revision: 0, opsLog: [], mime: 'text/plain' };
              this.crdtDocs.set(basePath, doc);
            }
            doc.text = nextText;
            doc.revision += 1;
            const nextBytes = utf8Encode(doc.text);
            const snapHash = blake3Hex(nextBytes);
            this.files.set(`${basePath}/text`, nextBytes);
            if (this.files.has(`${basePath}/status`)) {
              this.files.set(`${basePath}/status`, utf8Encode(`SYNCED · rev#${doc.revision}`));
            }
            if (this.files.has(`${basePath}/hash`)) {
              this.files.set(`${basePath}/hash`, utf8Encode(`blake3:${snapHash.slice(0, 16)}…`));
            }
            if (this.files.has(`${basePath}/size`)) {
              this.files.set(`${basePath}/size`, utf8Encode(`${nextBytes.byteLength} B · ${doc.mime}`));
            }
            doc.opsLog.push(
              `[${ts}] rev#${doc.revision} local · write ${op.body.byteLength}B · blake3:${snapHash.slice(0, 16)}…`,
            );
            if (doc.opsLog.length > 24) {
              doc.opsLog.shift();
            }
            this.files.set(path, utf8Encode(doc.opsLog.join('\n')));
          } else {
            this.files.set(path, op.body.slice());
          }

          if (path.includes('/actions/')) {
            this.files.set(path, utf8Encode(responseMsg));
          }
          resp.pushOp(Opcode.Write, fid, Status.Ok, encodeWriteResponse(op.body.byteLength));
          break;
        }

        case Opcode.StreamSub: {
          const requestedPath = normalizePath(utf8Decode(op.body));
          try {
            authorizeCapToken(this.activeCap, requestedPath, Rights.STREAM, req.header.pkuDomain, nowSecs);
          } catch (e) {
            resp.pushOp(Opcode.StreamSub, fid, this.mapCapErrorToStatus(e));
            break;
          }
          const initial = this.files.get(requestedPath);
          if (!initial) {
            resp.pushOp(Opcode.StreamSub, fid, Status.NotFound);
            break;
          }
          this.subscriptions.set(fid, requestedPath);
          resp.pushOp(Opcode.StreamSub, fid, Status.Ok, initial);
          break;
        }

        case Opcode.HashFetch: {
          if (op.body.byteLength < 36) {
            resp.pushOp(Opcode.HashChunk, fid, Status.InvalidFrame);
            break;
          }
          const { digest, chunkIndex } = decodeHashFetchBody(op.body);
          const hex = bytesToHex(digest);
          const stored = this.blobs.get(hex);
          if (!stored) {
            resp.pushOp(Opcode.HashChunk, fid, Status.NotFound);
            break;
          }
          const start = chunkIndex * CHUNK_SIZE;
          if (start >= stored.data.byteLength && !(chunkIndex === 0 && stored.data.byteLength === 0)) {
            resp.pushOp(Opcode.HashChunk, fid, Status.NotFound);
            break;
          }
          const slice = stored.data.subarray(start, Math.min(start + CHUNK_SIZE, stored.data.byteLength));
          resp.pushOp(
            Opcode.HashChunk,
            fid,
            Status.Ok,
            encodeHashChunkBody(chunkIndex, stored.meta.chunks, slice),
          );
          break;
        }

        case Opcode.HashPut: {
          let putReq: ReturnType<typeof decodeHashPutBody>;
          try {
            putReq = decodeHashPutBody(op.body);
          } catch {
            resp.pushOp(Opcode.HashPut, fid, Status.InvalidFrame);
            break;
          }
          try {
            authorizeCapToken(this.activeCap, '/blobs', Rights.WRITE, req.header.pkuDomain, nowSecs);
          } catch (e) {
            resp.pushOp(Opcode.HashPut, fid, this.mapCapErrorToStatus(e));
            break;
          }
          if (putReq.totalChunks === 0 || putReq.chunkIndex >= putReq.totalChunks) {
            resp.pushOp(Opcode.HashPut, fid, Status.InvalidFrame);
            break;
          }
          const hex = bytesToHex(putReq.digest);
          let entry = this.pendingUploads.get(hex);
          if (!entry || entry.totalChunks !== putReq.totalChunks) {
            entry = { totalChunks: putReq.totalChunks, chunks: new Map() };
            this.pendingUploads.set(hex, entry);
          }
          entry.chunks.set(putReq.chunkIndex, putReq.data.slice());

          if (entry.chunks.size === entry.totalChunks) {
            let totalLen = 0;
            for (let i = 0; i < entry.totalChunks; i++) {
              totalLen += entry.chunks.get(i)?.byteLength ?? 0;
            }
            const assembled = new Uint8Array(totalLen);
            let off = 0;
            for (let i = 0; i < entry.totalChunks; i++) {
              const c = entry.chunks.get(i);
              if (c) {
                assembled.set(c, off);
                off += c.byteLength;
              }
            }
            this.pendingUploads.delete(hex);
            if (blake3Hex(assembled) !== hex) {
              resp.pushOp(Opcode.HashPut, fid, Status.InvalidFrame);
              break;
            }
            if (!this.blobs.has(hex)) {
              this.pinBlob(`blob-${hex.slice(0, 12)}`, assembled);
            }
            resp.pushOp(Opcode.HashPut, fid, Status.Ok, new Uint8Array([1]));
          } else {
            resp.pushOp(Opcode.HashPut, fid, Status.Ok, new Uint8Array([0]));
          }
          break;
        }

        case Opcode.Clunk: {
          this.fids.delete(fid);
          this.subscriptions.delete(fid);
          resp.pushOp(Opcode.Clunk, fid, Status.Ok);
          break;
        }

        default: {
          resp.pushOp(op.header.opcode, fid, Status.Unsupported);
          break;
        }
      }
    }

    return resp.finish();
  }
}
