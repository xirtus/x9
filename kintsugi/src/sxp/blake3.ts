/**
 * Pure TypeScript BLAKE3-256 implementation (official BLAKE3 spec).
 * Produces exact 256-bit digests matching Rust's `blake3` crate for `hash://blake3:<hex>`.
 */

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;

const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function round(state: Uint32Array, m: Uint32Array): void {
  // Columns
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  // Diagonals
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m: Uint32Array): void {
  const copy = new Uint32Array(m);
  for (let i = 0; i < 16; i++) {
    m[i] = copy[MSG_PERM[i]];
  }
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3],
    cv[4], cv[5], cv[6], cv[7],
    IV[0], IV[1], IV[2], IV[3],
    Number(counter & 0xffffffffn),
    Number((counter >> 32n) & 0xffffffffn),
    blockLen >>> 0,
    flags >>> 0,
  ]);
  const block = new Uint32Array(blockWords);

  for (let r = 0; r < 7; r++) {
    round(state, block);
    if (r < 6) permute(block);
  }

  for (let i = 0; i < 8; i++) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return state;
}

function wordsFromLittleEndianBytes(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  const padded = new Uint8Array(64);
  padded.set(bytes.subarray(0, Math.min(64, bytes.byteLength)));
  const view = new DataView(padded.buffer);
  for (let i = 0; i < 16; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

interface Output {
  inputCv: Uint32Array;
  blockWords: Uint32Array;
  counter: bigint;
  blockLen: number;
  flags: number;
}

function chainingValue(out: Output): Uint32Array {
  return compress(out.inputCv, out.blockWords, out.counter, out.blockLen, out.flags).subarray(0, 8);
}

function rootOutputBytes(out: Output, len = 32): Uint8Array {
  const result = new Uint8Array(len);
  const words = compress(
    out.inputCv,
    out.blockWords,
    0n,
    out.blockLen,
    out.flags | ROOT,
  );
  const view = new DataView(result.buffer);
  for (let i = 0; i < Math.min(8, len / 4); i++) {
    view.setUint32(i * 4, words[i], true);
  }
  return result;
}

function parentOutput(leftCv: Uint32Array, rightCv: Uint32Array): Output {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return {
    inputCv: new Uint32Array(IV),
    blockWords,
    counter: 0n,
    blockLen: BLOCK_LEN,
    flags: PARENT,
  };
}

function compressChunk(chunk: Uint8Array, chunkCounter: bigint): Output {
  let cv: Uint32Array = new Uint32Array(IV);
  const totalLen = chunk.byteLength;
  let offset = 0;
  let blocksCompressed = 0;

  if (totalLen === 0) {
    return {
      inputCv: cv,
      blockWords: new Uint32Array(16),
      counter: chunkCounter,
      blockLen: 0,
      flags: CHUNK_START | CHUNK_END,
    };
  }

  while (totalLen - offset > BLOCK_LEN) {
    const blockWords = wordsFromLittleEndianBytes(chunk.subarray(offset, offset + BLOCK_LEN));
    const flags = blocksCompressed === 0 ? CHUNK_START : 0;
    cv = compress(cv, blockWords, chunkCounter, BLOCK_LEN, flags).subarray(0, 8);
    offset += BLOCK_LEN;
    blocksCompressed++;
  }

  const remaining = chunk.subarray(offset);
  const blockWords = wordsFromLittleEndianBytes(remaining);
  const flags = (blocksCompressed === 0 ? CHUNK_START : 0) | CHUNK_END;
  return {
    inputCv: cv,
    blockWords,
    counter: chunkCounter,
    blockLen: remaining.byteLength,
    flags,
  };
}

/** Compute 32-byte BLAKE3-256 digest of `input`. */
export function blake3(input: Uint8Array): Uint8Array {
  const cvStack: Uint32Array[] = [];
  let chunkCounter = 0n;
  let offset = 0;

  if (input.byteLength <= CHUNK_LEN) {
    const out = compressChunk(input, 0n);
    return rootOutputBytes(out, 32);
  }

  while (input.byteLength - offset > CHUNK_LEN) {
    const chunk = input.subarray(offset, offset + CHUNK_LEN);
    let newCv = chainingValue(compressChunk(chunk, chunkCounter));
    chunkCounter += 1n;
    let totalChunks = chunkCounter;
    while ((totalChunks & 1n) === 0n) {
      const left = cvStack.pop()!;
      newCv = chainingValue(parentOutput(left, newCv));
      totalChunks >>= 1n;
    }
    cvStack.push(newCv);
    offset += CHUNK_LEN;
  }

  let output = compressChunk(input.subarray(offset), chunkCounter);
  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    output = parentOutput(left, chainingValue(output));
  }

  return rootOutputBytes(output, 32);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    const byte = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    out[i] = byte;
  }
  return out;
}

export function blake3Hex(input: Uint8Array): string {
  return bytesToHex(blake3(input));
}
