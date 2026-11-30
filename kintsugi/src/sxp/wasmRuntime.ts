/**
 * Capability-sandboxed WebAssembly applet runtime for `hash://blake3:<hex>` blobs.
 *
 * - Fetches `.wasm` binaries over SXP9 (`HashFetch` -> `HashChunk`) via `SxpClient`.
 * - Verifies BLAKE3-256 digest BEFORE calling `WebAssembly.compile`.
 * - Caches compiled `WebAssembly.Module` instances by BLAKE3 hex digest for instant re-boot.
 * - Ships a minimal, spec-valid WebAssembly 1.0 shader binary (`buildBuiltinShaderWasm`)
 *   for the Local Loopback Simulator so `xp://local/apps/wasm` runs genuine WASM offline.
 */

import { blake3Hex } from './blake3';
import type { SxpClient } from './client';
import { Status, statusName } from './wire';

interface CachedWasmEntry {
  module: WebAssembly.Module;
  bytes: number;
}

const moduleCache = new Map<string, CachedWasmEntry>();

export interface VerifiedWasmModule {
  module: WebAssembly.Module;
  bytes: number;
  digestHex: string;
  fromCache: boolean;
}

export interface WasmAppletExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  render_frame: (w: number, h: number, tick: number, mx: number, my: number) => number;
  trigger_ping: (code: number) => void;
}

/** Extract and validate a 64-char lowercase BLAKE3 hex digest from a `hash://blake3:` URI or bare hex. */
export function parseHashDigestHex(hashUri: string): string {
  const trimmed = hashUri.trim();
  const hex = trimmed.startsWith('hash://blake3:')
    ? trimmed.slice('hash://blake3:'.length)
    : trimmed;
  const normalized = hex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error(`Invalid BLAKE3 hash URI: "${hashUri}"`);
  }
  return normalized;
}

/**
 * Fetch, BLAKE3-verify, compile, and cache a WebAssembly module by `hash://blake3:<hex>`.
 * Throws on transport failure, missing blob, or any 1-bit cryptographic digest mismatch.
 */
export async function loadVerifiedWasmModule(
  client: SxpClient,
  hashUri: string,
): Promise<VerifiedWasmModule> {
  const digestHex = parseHashDigestHex(hashUri);
  const cached = moduleCache.get(digestHex);
  if (cached) {
    return {
      module: cached.module,
      bytes: cached.bytes,
      digestHex,
      fromCache: true,
    };
  }

  const res = await client.fetchHashBlob(digestHex);
  if (res.status !== Status.Ok || res.data.byteLength === 0) {
    throw new Error(`Failed to fetch WASM blob (${statusName(res.status)})`);
  }

  const computedHex = blake3Hex(res.data);
  if (computedHex !== digestHex) {
    throw new Error(
      `BLAKE3 integrity violation: expected ${digestHex.slice(0, 16)}…, got ${computedHex.slice(0, 16)}…`,
    );
  }

  // Copy into a guaranteed ArrayBuffer-backed Uint8Array for WebAssembly.compile
  const wasmBytes = new Uint8Array(res.data.byteLength);
  wasmBytes.set(res.data);

  const module = await WebAssembly.compile(wasmBytes);
  moduleCache.set(digestHex, { module, bytes: wasmBytes.byteLength });

  return {
    module,
    bytes: wasmBytes.byteLength,
    digestHex,
    fromCache: false,
  };
}

export function clearWasmModuleCache(): void {
  moduleCache.clear();
}

// ---------------------------------------------------------------------------
// Minimal WebAssembly 1.0 binary encoder for the built-in interactive shader
// ---------------------------------------------------------------------------

function encodeUleb128(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return out;
}

function encodeSleb128(value: number): number[] {
  const out: number[] = [];
  let v = value | 0;
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    const signBit = (byte & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function encodeString(str: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < str.length; i++) {
    bytes.push(str.charCodeAt(i) & 0x7f);
  }
  return [...encodeUleb128(bytes.length), ...bytes];
}

function encodeSection(id: number, payload: number[]): number[] {
  return [id, ...encodeUleb128(payload.length), ...payload];
}

function encodeVec(items: number[][]): number[] {
  const out = [...encodeUleb128(items.length)];
  for (const item of items) {
    out.push(...item);
  }
  return out;
}

// WebAssembly 1.0 opcodes
const OP = {
  block: 0x02,
  loop: 0x03,
  br: 0x0c,
  br_if: 0x0d,
  return: 0x0f,
  call: 0x10,
  select: 0x1b,
  local_get: 0x20,
  local_set: 0x21,
  local_tee: 0x22,
  i32_store: 0x36,
  i32_const: 0x41,
  i32_le_s: 0x4c,
  i32_lt_s: 0x48,
  i32_gt_s: 0x4a,
  i32_ge_s: 0x4e,
  i32_add: 0x6a,
  i32_sub: 0x6b,
  i32_mul: 0x6c,
  i32_and: 0x71,
  i32_or: 0x72,
  i32_xor: 0x73,
  i32_shl: 0x74,
  i32_shr_u: 0x76,
  end: 0x0b,
} as const;

const VAL_I32 = 0x7f;
const BLOCK_VOID = 0x40;

let cachedBuiltinShader: Uint8Array | null = null;

/**
 * Builds a 100% spec-valid WebAssembly 1.0 binary implementing the SXP applet ABI:
 *
 * Imports:
 *   - `sxp_host.read_metric() -> i32`
 *   - `sxp_host.emit_action(code: i32) -> ()`
 *
 * Exports:
 *   - `memory`: linear memory (initial 4 pages = 256 KiB, max 16 pages = 1 MiB)
 *   - `render_frame(w: i32, h: i32, tick: i32, mx: i32, my: i32) -> i32`
 *       Renders a Logic Noir + Kintsugi gold interactive plasma field into RGBA linear
 *       memory at offset 0 and returns `w * h * 4`.
 *   - `trigger_ping(code: i32) -> ()`
 *       Forwards `code` to `sxp_host.emit_action(code)`.
 */
export function buildBuiltinShaderWasm(): Uint8Array {
  if (cachedBuiltinShader) {
    return cachedBuiltinShader.slice();
  }

  // Section 1: Type section
  // type 0: () -> i32
  // type 1: (i32) -> ()
  // type 2: (i32, i32, i32, i32, i32) -> i32
  const typeSection = encodeSection(
    1,
    encodeVec([
      [0x60, 0x00, 0x01, VAL_I32],
      [0x60, 0x01, VAL_I32, 0x00],
      [0x60, 0x05, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, 0x01, VAL_I32],
    ]),
  );

  // Section 2: Import section
  // func 0: sxp_host.read_metric (type 0)
  // func 1: sxp_host.emit_action (type 1)
  const importSection = encodeSection(
    2,
    encodeVec([
      [...encodeString('sxp_host'), ...encodeString('read_metric'), 0x00, 0x00],
      [...encodeString('sxp_host'), ...encodeString('emit_action'), 0x00, 0x01],
    ]),
  );

  // Section 3: Function section
  // func 2: render_frame (type 2)
  // func 3: trigger_ping (type 1)
  const functionSection = encodeSection(3, encodeVec([[0x02], [0x01]]));

  // Section 5: Memory section (initial 4 pages = 256 KiB, max 16 pages = 1 MiB)
  const memorySection = encodeSection(5, encodeVec([[0x01, ...encodeUleb128(4), ...encodeUleb128(16)]]));

  // Section 7: Export section
  const exportSection = encodeSection(
    7,
    encodeVec([
      [...encodeString('memory'), 0x02, 0x00],
      [...encodeString('render_frame'), 0x00, 0x02],
      [...encodeString('trigger_ping'), 0x00, 0x03],
    ]),
  );

  // Helper to emit i32.const
  const i32Const = (n: number) => [OP.i32_const, ...encodeSleb128(n)];
  // Clamp top-of-stack i32 into [0, 255] using local `tmp`
  const clamp255 = (valLocal: number): number[] => [
    // val = val > 255 ? 255 : val
    ...i32Const(255),
    OP.local_get, valLocal,
    OP.local_get, valLocal,
    ...i32Const(255),
    OP.i32_gt_s,
    OP.select,
    OP.local_set, valLocal,
    // val = val < 0 ? 0 : val
    ...i32Const(0),
    OP.local_get, valLocal,
    OP.local_get, valLocal,
    ...i32Const(0),
    OP.i32_lt_s,
    OP.select,
    OP.local_set, valLocal,
  ];

  // render_frame params:
  //   0: w, 1: h, 2: tick, 3: mx, 4: my
  // locals (11 i32s -> indices 5..15):
  //   5: metric
  //   6: y
  //   7: x
  //   8: ptr
  //   9: dx
  //  10: dy
  //  11: glow
  //  12: band
  //  13: r
  //  14: g
  //  15: b
  const L_W = 0;
  const L_H = 1;
  const L_TICK = 2;
  const L_MX = 3;
  const L_MY = 4;
  const L_METRIC = 5;
  const L_Y = 6;
  const L_X = 7;
  const L_PTR = 8;
  const L_DX = 9;
  const L_DY = 10;
  const L_GLOW = 11;
  const L_BAND = 12;
  const L_R = 13;
  const L_G = 14;
  const L_B = 15;

  const renderExpr: number[] = [
    // Guard: if w <= 0 || h <= 0 return 0
    OP.block, BLOCK_VOID,
      OP.local_get, L_W,
      ...i32Const(0),
      OP.i32_le_s,
      OP.br_if, 0,
      OP.local_get, L_H,
      ...i32Const(0),
      OP.i32_le_s,
      OP.br_if, 0,

      // metric = sxp_host.read_metric()
      OP.call, 0,
      OP.local_set, L_METRIC,

      // ptr = 0, y = 0
      ...i32Const(0),
      OP.local_set, L_PTR,
      ...i32Const(0),
      OP.local_set, L_Y,

      // Outer loop over y
      OP.block, BLOCK_VOID,
        OP.loop, BLOCK_VOID,
          // if y >= h break outer
          OP.local_get, L_Y,
          OP.local_get, L_H,
          OP.i32_ge_s,
          OP.br_if, 1,

          // x = 0
          ...i32Const(0),
          OP.local_set, L_X,

          // Inner loop over x
          OP.block, BLOCK_VOID,
            OP.loop, BLOCK_VOID,
              // if x >= w break inner
              OP.local_get, L_X,
              OP.local_get, L_W,
              OP.i32_ge_s,
              OP.br_if, 1,

              // dx = x - mx, dy = y - my
              OP.local_get, L_X,
              OP.local_get, L_MX,
              OP.i32_sub,
              OP.local_set, L_DX,

              OP.local_get, L_Y,
              OP.local_get, L_MY,
              OP.i32_sub,
              OP.local_set, L_DY,

              // glow = 255 - ((dx*dx + dy*dy) >> 4), clamped to [0, 255]
              ...i32Const(255),
              OP.local_get, L_DX,
              OP.local_get, L_DX,
              OP.i32_mul,
              OP.local_get, L_DY,
              OP.local_get, L_DY,
              OP.i32_mul,
              OP.i32_add,
              ...i32Const(4),
              OP.i32_shr_u,
              OP.i32_sub,
              OP.local_set, L_GLOW,
              ...clamp255(L_GLOW),

              // band = (((x * 2 + tick) ^ (y * 2 - tick)) + metric * 2) & 127
              OP.local_get, L_X,
              ...i32Const(1),
              OP.i32_shl,
              OP.local_get, L_TICK,
              OP.i32_add,
              OP.local_get, L_Y,
              ...i32Const(1),
              OP.i32_shl,
              OP.local_get, L_TICK,
              OP.i32_sub,
              OP.i32_xor,
              OP.local_get, L_METRIC,
              ...i32Const(1),
              OP.i32_shl,
              OP.i32_add,
              ...i32Const(127),
              OP.i32_and,
              OP.local_set, L_BAND,

              // Logic Noir + Kintsugi gold palette:
              // r = 12 + (band >> 2) + ((glow * 218) >> 8)
              ...i32Const(12),
              OP.local_get, L_BAND,
              ...i32Const(2),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_get, L_GLOW,
              ...i32Const(218),
              OP.i32_mul,
              ...i32Const(8),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_set, L_R,
              ...clamp255(L_R),

              // g = 16 + (band >> 1) + ((glow * 168) >> 8)
              ...i32Const(16),
              OP.local_get, L_BAND,
              ...i32Const(1),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_get, L_GLOW,
              ...i32Const(168),
              OP.i32_mul,
              ...i32Const(8),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_set, L_G,
              ...clamp255(L_G),

              // b = 26 + band + ((glow * 64) >> 8) + ((metric & 63) >> 1)
              ...i32Const(26),
              OP.local_get, L_BAND,
              OP.i32_add,
              OP.local_get, L_GLOW,
              ...i32Const(64),
              OP.i32_mul,
              ...i32Const(8),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_get, L_METRIC,
              ...i32Const(63),
              OP.i32_and,
              ...i32Const(1),
              OP.i32_shr_u,
              OP.i32_add,
              OP.local_set, L_B,
              ...clamp255(L_B),

              // i32.store(ptr, r | (g << 8) | (b << 16) | (0xff << 24))
              OP.local_get, L_PTR,
              OP.local_get, L_R,
              OP.local_get, L_G,
              ...i32Const(8),
              OP.i32_shl,
              OP.i32_or,
              OP.local_get, L_B,
              ...i32Const(16),
              OP.i32_shl,
              OP.i32_or,
              ...i32Const(-16777216), // 0xff000000 as signed i32
              OP.i32_or,
              OP.i32_store, 0x02, 0x00, // align=4 (2^2), offset=0

              // ptr += 4
              OP.local_get, L_PTR,
              ...i32Const(4),
              OP.i32_add,
              OP.local_set, L_PTR,

              // x += 1
              OP.local_get, L_X,
              ...i32Const(1),
              OP.i32_add,
              OP.local_set, L_X,

              OP.br, 0,
            OP.end,
          OP.end,

          // y += 1
          OP.local_get, L_Y,
          ...i32Const(1),
          OP.i32_add,
          OP.local_set, L_Y,

          OP.br, 0,
        OP.end,
      OP.end,

      OP.local_get, L_PTR,
      OP.return,
    OP.end,

    ...i32Const(0),
    OP.end,
  ];

  // Locals declaration: 1 group of 11 i32 locals (indices 5..15)
  const renderBodyInner = [0x01, 11, VAL_I32, ...renderExpr];
  const renderBody = [...encodeUleb128(renderBodyInner.length), ...renderBodyInner];

  // trigger_ping(code: i32) -> ()
  const pingBodyInner = [
    0x00, // 0 locals
    OP.local_get, 0,
    OP.call, 1, // sxp_host.emit_action
    OP.end,
  ];
  const pingBody = [...encodeUleb128(pingBodyInner.length), ...pingBodyInner];

  // Section 10: Code section
  const codeSection = encodeSection(10, encodeVec([renderBody, pingBody]));

  const binary = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, // \0asm
    0x01, 0x00, 0x00, 0x00, // version 1
    ...typeSection,
    ...importSection,
    ...functionSection,
    ...memorySection,
    ...exportSection,
    ...codeSection,
  ]);

  cachedBuiltinShader = binary;
  return binary.slice();
}
