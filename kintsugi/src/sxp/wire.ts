/**
 * Zero-copy little-endian binary wire framing for SXP (9X).
 * Byte-for-byte compatible with `crates/sxp-wire/src/lib.rs`.
 */

/** Magic number "SXP9" in little-endian (0x3950_5853). */
export const SXP_MAGIC = 0x39505853;
export const SXP_VERSION = 1;
export const FRAME_HEADER_LEN = 32;
export const OP_HEADER_LEN = 16;

export const FrameFlags = {
  NONE: 0x00,
  /** Payload contains op_count pipelined operations back-to-back. */
  COMPOUND: 0x01,
  /** Frame is a response corresponding to seq. */
  RESPONSE: 0x02,
  /** Payload is aligned for direct SexOS PKU domain key handoff. */
  PKU_HANDOFF: 0x04,
  /** Unsolicited server-pushed stream frame (live:// subscription). */
  STREAM_PUSH: 0x08,
  /** Transport encryption (Noise/AEAD) active; cleared on local PDX IPC. */
  ENCRYPTED: 0x10,
  /** Frame payload is compressed using LZ4-style block compression (`sxp_wire::compress`). */
  COMPRESSED: 0x20,
} as const;

export const enum Opcode {
  Attach = 0x01,
  Walk = 0x02,
  Mount = 0x03,
  Read = 0x04,
  Write = 0x05,
  StreamSub = 0x06,
  StreamData = 0x07,
  CapGrant = 0x08,
  HashFetch = 0x09,
  HashChunk = 0x0a,
  Clunk = 0x0b,
  Stat = 0x0c,
  HashPut = 0x0d,
  Error = 0xff,
}

export const OPCODE_NAMES: Record<number, string> = {
  [Opcode.Attach]: 'Attach',
  [Opcode.Walk]: 'Walk',
  [Opcode.Mount]: 'Mount',
  [Opcode.Read]: 'Read',
  [Opcode.Write]: 'Write',
  [Opcode.StreamSub]: 'StreamSub',
  [Opcode.StreamData]: 'StreamData',
  [Opcode.CapGrant]: 'CapGrant',
  [Opcode.HashFetch]: 'HashFetch',
  [Opcode.HashChunk]: 'HashChunk',
  [Opcode.Clunk]: 'Clunk',
  [Opcode.Stat]: 'Stat',
  [Opcode.HashPut]: 'HashPut',
  [Opcode.Error]: 'Error',
};

export function isValidOpcode(v: number): v is Opcode {
  return v in OPCODE_NAMES;
}

export const enum Status {
  Ok = 0,
  NotFound = 1,
  PermissionDenied = 2,
  InvalidFid = 3,
  InvalidFrame = 4,
  CapExpired = 5,
  PkuViolation = 6,
  Busy = 7,
  Unsupported = 8,
  NotModified = 9,
  Revoked = 10,
  Internal = 255,
}

export const STATUS_NAMES: Record<number, string> = {
  [Status.Ok]: 'Ok',
  [Status.NotFound]: 'NotFound',
  [Status.PermissionDenied]: 'PermissionDenied',
  [Status.InvalidFid]: 'InvalidFid',
  [Status.InvalidFrame]: 'InvalidFrame',
  [Status.CapExpired]: 'CapExpired',
  [Status.PkuViolation]: 'PkuViolation',
  [Status.Busy]: 'Busy',
  [Status.Unsupported]: 'Unsupported',
  [Status.NotModified]: 'NotModified',
  [Status.Revoked]: 'Revoked',
  [Status.Internal]: 'Internal',
};

export function statusName(code: number): string {
  return STATUS_NAMES[code] ?? `Internal(${code})`;
}

/** Canonical MIME content type identifiers stored in `NodeStat.mime`. */
export const enum MimeType {
  Unknown = 0,
  OctetStream = 1,
  Utf8 = 2,
  Sxui = 3,
  Wasm = 4,
  Png = 5,
  Webp = 6,
  Mp4 = 7,
  Audio = 8,
  Json = 9,
  Markdown = 10,
}

export const MIME_NAMES: Record<number, string> = {
  [MimeType.Unknown]: 'application/octet-stream',
  [MimeType.OctetStream]: 'application/octet-stream',
  [MimeType.Utf8]: 'text/plain; charset=utf-8',
  [MimeType.Sxui]: 'application/vnd.sxp.ui',
  [MimeType.Wasm]: 'application/wasm',
  [MimeType.Png]: 'image/png',
  [MimeType.Webp]: 'image/webp',
  [MimeType.Mp4]: 'video/mp4',
  [MimeType.Audio]: 'audio/mpeg',
  [MimeType.Json]: 'application/json',
  [MimeType.Markdown]: 'text/markdown',
};

export function mimeName(id: number): string {
  return MIME_NAMES[id] ?? 'application/octet-stream';
}

/** Node access/capability mode bitflags stored in `NodeStat.mode`. */
export const NodeMode = {
  READABLE: 0x01,
  WRITABLE: 0x02,
  STREAMABLE: 0x04,
  IMMUTABLE: 0x08,
} as const;

export const NODE_STAT_LEN = 64;

/** Fixed 64-byte synthetic node metadata returned by `Opcode.Stat`. */
export interface NodeStat {
  size: bigint;
  mtime: bigint;
  etag: Uint8Array;
  mime: number;
  mode: number;
}

export class WireError extends Error {
  constructor(
    public readonly code:
      | 'BufferTooSmall'
      | 'BadMagic'
      | 'UnsupportedVersion'
      | 'ZeroOpCount'
      | 'TruncatedPayload'
      | 'UnknownOpcode'
      | 'OpCountMismatch'
      | 'CorruptCompressedData',
    message?: string,
  ) {
    super(message ?? code);
    this.name = 'WireError';
  }
}

export interface FrameHeader {
  magic: number;
  version: number;
  flags: number;
  opCount: number;
  payloadLen: number;
  pkuDomain: number;
  sessionId: bigint;
  seq: bigint;
}

export interface OpHeader {
  opcode: Opcode;
  opFlags: number;
  status: Status;
  fid: number;
  bodyLen: number;
  reserved: number;
}

export interface OpView {
  header: OpHeader;
  body: Uint8Array;
}

export interface DecodedFrame {
  header: FrameHeader;
  ops: OpView[];
  rawBytes: Uint8Array;
  compressedBytes?: number;
  uncompressedBytes?: number;
}

/** Round length up to the next 8-byte alignment boundary. */
export function align8(len: number): number {
  return (len + 7) & ~7;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function utf8Encode(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/** Read and validate a 32-byte FrameHeader from `src`. */
export function readFrameHeader(src: Uint8Array): FrameHeader {
  if (src.byteLength < FRAME_HEADER_LEN) {
    throw new WireError('BufferTooSmall', `Need ${FRAME_HEADER_LEN}B, got ${src.byteLength}B`);
  }
  const view = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const magic = view.getUint32(0, true);
  if (magic !== SXP_MAGIC) {
    throw new WireError('BadMagic', `Expected 0x${SXP_MAGIC.toString(16)}, got 0x${magic.toString(16)}`);
  }
  const version = view.getUint8(4);
  if (version !== SXP_VERSION) {
    throw new WireError('UnsupportedVersion', `Unsupported SXP version ${version}`);
  }
  const flags = view.getUint8(5);
  const opCount = view.getUint16(6, true);
  if (opCount === 0) {
    throw new WireError('ZeroOpCount');
  }
  const payloadLen = view.getUint32(8, true);
  const pkuDomain = view.getUint32(12, true);
  const sessionId = view.getBigUint64(16, true);
  const seq = view.getBigUint64(24, true);

  return {
    magic,
    version,
    flags,
    opCount,
    payloadLen,
    pkuDomain,
    sessionId,
    seq,
  };
}

/** Read a 16-byte OpHeader at `offset`. */
export function readOpHeader(src: Uint8Array, offset: number): OpHeader {
  if (src.byteLength - offset < OP_HEADER_LEN) {
    throw new WireError('BufferTooSmall');
  }
  const view = new DataView(src.buffer, src.byteOffset + offset, OP_HEADER_LEN);
  const opcode = view.getUint8(0);
  if (!isValidOpcode(opcode)) {
    throw new WireError('UnknownOpcode', `Unknown opcode 0x${opcode.toString(16)}`);
  }
  return {
    opcode,
    opFlags: view.getUint8(1),
    status: view.getUint16(2, true) as Status,
    fid: view.getUint32(4, true),
    bodyLen: view.getUint32(8, true),
    reserved: view.getUint32(12, true),
  };
}

const MIN_MATCH = 4;
const MAX_DECOMPRESSED_LEN = 64 * 1024 * 1024;

/**
 * Decompress an LZ4-style block produced by `sxp_wire::compress::compress_block`,
 * matching `crates/sxp-wire/src/lib.rs`'s `compress::decompress_block` byte-for-byte.
 *
 * Wire format:
 * - Bytes `0..4`: `uncompressed_len: u32 LE`
 * - Sequence of tokens:
 *   - `token: u8` (high nibble = literal length, low nibble = match length - 4)
 *   - extended literal length bytes (if high nibble === 15)
 *   - `litLen` literal bytes
 *   - if not at end of input:
 *     - `offset: u16 LE` (1..=65535 back-reference into already-written output)
 *     - extended match length bytes (if low nibble === 15)
 *     - overlapping byte-by-byte copy of `matchLen` bytes from `outPos - offset`
 */
export function decompressBlock(input: Uint8Array): Uint8Array {
  if (input.byteLength < 4) {
    throw new WireError('TruncatedPayload', `Compressed block < 4 bytes (${input.byteLength}B)`);
  }

  const expectedLen = new DataView(input.buffer, input.byteOffset, 4).getUint32(0, true);
  if (expectedLen > MAX_DECOMPRESSED_LEN) {
    throw new WireError(
      'CorruptCompressedData',
      `Declared uncompressed length ${expectedLen} exceeds limit ${MAX_DECOMPRESSED_LEN}`,
    );
  }
  if (expectedLen === 0) {
    if (input.byteLength !== 4) {
      throw new WireError('CorruptCompressedData', 'Non-empty stream for 0-byte compressed block');
    }
    return new Uint8Array(0);
  }

  const out = new Uint8Array(expectedLen);
  let inPos = 4;
  let outPos = 0;

  while (inPos < input.byteLength) {
    const token = input[inPos++];

    let litLen = token >>> 4;
    if (litLen === 15) {
      for (;;) {
        if (inPos >= input.byteLength) {
          throw new WireError('TruncatedPayload', 'Truncated extended literal length');
        }
        const extra = input[inPos++];
        litLen += extra;
        if (litLen > expectedLen - outPos) {
          throw new WireError('CorruptCompressedData', 'Literal length exceeds uncompressed size');
        }
        if (extra < 255) {
          break;
        }
      }
    }

    if (inPos + litLen > input.byteLength) {
      throw new WireError('TruncatedPayload', 'Truncated literal bytes');
    }
    if (outPos + litLen > expectedLen) {
      throw new WireError('CorruptCompressedData', 'Literals overflow uncompressed buffer');
    }
    out.set(input.subarray(inPos, inPos + litLen), outPos);
    inPos += litLen;
    outPos += litLen;

    if (inPos === input.byteLength) {
      if ((token & 0x0f) !== 0) {
        throw new WireError('CorruptCompressedData', 'Trailing sequence has non-zero match nibble');
      }
      break;
    }

    if (inPos + 2 > input.byteLength) {
      throw new WireError('TruncatedPayload', 'Truncated match offset');
    }
    const offset = input[inPos] | (input[inPos + 1] << 8);
    inPos += 2;
    if (offset === 0 || offset > outPos) {
      throw new WireError(
        'CorruptCompressedData',
        `Invalid match offset ${offset} at output pos ${outPos}`,
      );
    }

    const mlNibble = token & 0x0f;
    let matchLen = mlNibble + MIN_MATCH;
    if (mlNibble === 15) {
      for (;;) {
        if (inPos >= input.byteLength) {
          throw new WireError('TruncatedPayload', 'Truncated extended match length');
        }
        const extra = input[inPos++];
        matchLen += extra;
        if (matchLen > expectedLen - outPos) {
          throw new WireError('CorruptCompressedData', 'Match length exceeds uncompressed size');
        }
        if (extra < 255) {
          break;
        }
      }
    }

    if (outPos + matchLen > expectedLen) {
      throw new WireError('CorruptCompressedData', 'Match copy overflows uncompressed buffer');
    }

    // Byte-by-byte copy handles overlapping matches (e.g. offset === 1 RLE) safely.
    let srcPos = outPos - offset;
    for (let i = 0; i < matchLen; i++) {
      out[outPos++] = out[srcPos++];
    }
  }

  if (outPos !== expectedLen) {
    throw new WireError(
      'CorruptCompressedData',
      `Decompressed length mismatch: got ${outPos}B, expected ${expectedLen}B`,
    );
  }

  return out;
}

/**
 * Parse and validate an entire SXP compound frame in-place, matching
 * Rust `FrameView::parse_and_validate`. Transparently decompresses
 * payloads when `FrameFlags.COMPRESSED` is set.
 */
export function parseAndValidateFrame(buf: Uint8Array): DecodedFrame {
  const header = readFrameHeader(buf);
  const total = FRAME_HEADER_LEN + header.payloadLen;
  if (buf.byteLength < total) {
    throw new WireError('TruncatedPayload', `Expected ${total}B, got ${buf.byteLength}B`);
  }

  const rawPayload = buf.subarray(FRAME_HEADER_LEN, total);
  let payload = rawPayload;
  let compressedBytes: number | undefined;
  let uncompressedBytes: number | undefined;

  if ((header.flags & FrameFlags.COMPRESSED) !== 0) {
    payload = decompressBlock(rawPayload);
    compressedBytes = rawPayload.byteLength;
    uncompressedBytes = payload.byteLength;
  }

  const ops: OpView[] = [];
  let cursor = 0;

  for (let seen = 0; seen < header.opCount; seen++) {
    if (cursor + OP_HEADER_LEN > payload.byteLength) {
      throw new WireError('TruncatedPayload');
    }
    const opHeader = readOpHeader(payload, cursor);
    cursor += OP_HEADER_LEN;
    const padded = align8(opHeader.bodyLen);
    if (cursor + padded > payload.byteLength) {
      throw new WireError('TruncatedPayload');
    }
    const body = payload.subarray(cursor, cursor + opHeader.bodyLen);
    cursor += padded;
    ops.push({ header: opHeader, body });
  }

  if (cursor !== payload.byteLength) {
    throw new WireError('OpCountMismatch', `Cursor ${cursor} !== payloadLen ${payload.byteLength}`);
  }

  return {
    header,
    ops,
    rawBytes: buf.subarray(0, total),
    compressedBytes,
    uncompressedBytes,
  };
}

interface PendingOp {
  opcode: Opcode;
  fid: number;
  status: Status;
  opFlags: number;
  body: Uint8Array;
}

/**
 * Compound SXP frame encoder mirroring Rust `FrameWriter`.
 */
export class FrameBuilder {
  private readonly ops: PendingOp[] = [];
  private flags: number;

  constructor(
    private readonly sessionId: bigint,
    private readonly seq: bigint,
    private readonly pkuDomain: number,
    flags: number = FrameFlags.NONE,
  ) {
    this.flags = flags;
  }

  pushOp(
    opcode: Opcode,
    fid: number,
    status: Status = Status.Ok,
    body: Uint8Array = new Uint8Array(0),
    opFlags = 0,
  ): this {
    this.ops.push({ opcode, fid, status, opFlags, body });
    if (this.ops.length > 1) {
      this.flags |= FrameFlags.COMPOUND;
    }
    return this;
  }

  finish(): Uint8Array {
    if (this.ops.length === 0) {
      throw new WireError('ZeroOpCount');
    }
    let payloadLen = 0;
    for (const op of this.ops) {
      payloadLen += OP_HEADER_LEN + align8(op.body.byteLength);
    }

    const total = FRAME_HEADER_LEN + payloadLen;
    const out = new Uint8Array(total);
    const view = new DataView(out.buffer);

    // 32-byte FrameHeader
    view.setUint32(0, SXP_MAGIC, true);
    view.setUint8(4, SXP_VERSION);
    view.setUint8(5, this.flags);
    view.setUint16(6, this.ops.length, true);
    view.setUint32(8, payloadLen, true);
    view.setUint32(12, this.pkuDomain, true);
    view.setBigUint64(16, this.sessionId, true);
    view.setBigUint64(24, this.seq, true);

    let cursor = FRAME_HEADER_LEN;
    for (const op of this.ops) {
      view.setUint8(cursor, op.opcode);
      view.setUint8(cursor + 1, op.opFlags);
      view.setUint16(cursor + 2, op.status, true);
      view.setUint32(cursor + 4, op.fid, true);
      view.setUint32(cursor + 8, op.body.byteLength, true);
      view.setUint32(cursor + 12, 0, true);
      cursor += OP_HEADER_LEN;

      out.set(op.body, cursor);
      // Trailing padding bytes are already zero-initialized in Uint8Array.
      cursor += align8(op.body.byteLength);
    }

    return out;
  }
}

/** Encode Walk body: [new_fid: u32 LE][utf8 path...] */
export function encodeWalkBody(newFid: number, path: string): Uint8Array {
  const pathBytes = utf8Encode(path);
  const out = new Uint8Array(4 + pathBytes.byteLength);
  new DataView(out.buffer).setUint32(0, newFid, true);
  out.set(pathBytes, 4);
  return out;
}

export function decodeWalkBody(body: Uint8Array): { newFid: number; path: string } {
  if (body.byteLength < 4) {
    throw new WireError('InvalidFrame' as never, 'Walk body < 4 bytes');
  }
  const newFid = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, true);
  const path = utf8Decode(body.subarray(4));
  return { newFid, path };
}

/** Encode Read body: [offset: u32 LE][max_len: u32 LE] */
export function encodeReadBody(offset: number, maxLen: number): Uint8Array {
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setUint32(0, offset, true);
  view.setUint32(4, maxLen, true);
  return out;
}

export function decodeReadBody(body: Uint8Array): { offset: number; maxLen: number } {
  const view = new DataView(body.buffer, body.byteOffset, 8);
  return {
    offset: view.getUint32(0, true),
    maxLen: view.getUint32(4, true),
  };
}

/** Encode Write response: [written: u32 LE] */
export function encodeWriteResponse(written: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, written, true);
  return out;
}

export function decodeWriteResponse(body: Uint8Array): number {
  if (body.byteLength < 4) return 0;
  return new DataView(body.buffer, body.byteOffset, 4).getUint32(0, true);
}

/** Encode StreamSub body: [utf8 live path...] */
export function encodeStreamSubBody(path: string): Uint8Array {
  return utf8Encode(path);
}

/** Encode HashFetch body: [blake3_digest: 32B][chunk_index: u32 LE] */
export function encodeHashFetchBody(digest: Uint8Array, chunkIndex: number): Uint8Array {
  const out = new Uint8Array(36);
  out.set(digest.subarray(0, 32), 0);
  new DataView(out.buffer).setUint32(32, chunkIndex, true);
  return out;
}

export function decodeHashFetchBody(body: Uint8Array): { digest: Uint8Array; chunkIndex: number } {
  const digest = body.subarray(0, 32);
  const chunkIndex = new DataView(body.buffer, body.byteOffset + 32, 4).getUint32(0, true);
  return { digest, chunkIndex };
}

/** Encode HashChunk body: [chunk_index: u32 LE][total_chunks: u32 LE][chunk_bytes...] */
export function encodeHashChunkBody(
  chunkIndex: number,
  totalChunks: number,
  data: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(8 + data.byteLength);
  const view = new DataView(out.buffer);
  view.setUint32(0, chunkIndex, true);
  view.setUint32(4, totalChunks, true);
  out.set(data, 8);
  return out;
}

export function decodeHashChunkBody(body: Uint8Array): {
  chunkIndex: number;
  totalChunks: number;
  data: Uint8Array;
} {
  const view = new DataView(body.buffer, body.byteOffset, 8);
  return {
    chunkIndex: view.getUint32(0, true),
    totalChunks: view.getUint32(4, true),
    data: body.subarray(8),
  };
}

export const ATTACH_TOKEN_LEN = 208;
export const CAP_GRANT_HEADER_LEN = 44;

/**
 * Encode Attach body: exact 208-byte canonical serialized `CapToken`
 * matching `sxp_wire::payload::AttachReq`.
 */
export function encodeAttachBody(tokenBytes: Uint8Array): Uint8Array {
  if (tokenBytes.byteLength !== ATTACH_TOKEN_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `AttachReq requires exact ${ATTACH_TOKEN_LEN}-byte CapToken, got ${tokenBytes.byteLength}B`,
    );
  }
  return tokenBytes.slice();
}

export function decodeAttachBody(body: Uint8Array): Uint8Array {
  if (body.byteLength !== ATTACH_TOKEN_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `AttachReq requires exact ${ATTACH_TOKEN_LEN}-byte CapToken, got ${body.byteLength}B`,
    );
  }
  return body.subarray(0, ATTACH_TOKEN_LEN);
}

/** Decode Attach Ok response body: `[pku_domain: u32 LE]`. */
export function decodeAttachResponse(body: Uint8Array): number | undefined {
  if (body.byteLength < 4) return undefined;
  return new DataView(body.buffer, body.byteOffset, 4).getUint32(0, true);
}

/**
 * Encode CapGrant body:
 * `[subject: 32B][rights: u16 LE][expires_at: u64 LE][prefix_len: u16 LE][utf8 prefix...]`
 * matching `sxp_wire::payload::CapGrantReq` byte-for-byte.
 */
export function encodeCapGrantBody(
  subject: Uint8Array,
  rights: number,
  expiresAt: bigint,
  prefix: string,
): Uint8Array {
  if (subject.byteLength !== 32) {
    throw new WireError(
      'TruncatedPayload',
      `CapGrantReq requires 32-byte subject, got ${subject.byteLength}B`,
    );
  }
  const prefixBytes = utf8Encode(prefix);
  if (prefixBytes.byteLength > 0xffff) {
    throw new WireError(
      'BufferTooSmall',
      `CapGrantReq prefix exceeds u16 max length (${prefixBytes.byteLength}B)`,
    );
  }
  const out = new Uint8Array(CAP_GRANT_HEADER_LEN + prefixBytes.byteLength);
  const view = new DataView(out.buffer);
  out.set(subject, 0);
  view.setUint16(32, rights & 0xffff, true);
  view.setBigUint64(34, expiresAt, true);
  view.setUint16(42, prefixBytes.byteLength, true);
  out.set(prefixBytes, CAP_GRANT_HEADER_LEN);
  return out;
}

export function decodeCapGrantBody(body: Uint8Array): {
  subject: Uint8Array;
  rights: number;
  expiresAt: bigint;
  prefix: string;
} {
  if (body.byteLength < CAP_GRANT_HEADER_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `CapGrantReq header < ${CAP_GRANT_HEADER_LEN}B`,
    );
  }
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const subject = body.slice(0, 32);
  const rights = view.getUint16(32, true);
  const expiresAt = view.getBigUint64(34, true);
  const prefixLen = view.getUint16(42, true);
  const end = CAP_GRANT_HEADER_LEN + prefixLen;
  if (body.byteLength < end) {
    throw new WireError(
      'TruncatedPayload',
      `CapGrantReq prefix truncated: need ${end}B, got ${body.byteLength}B`,
    );
  }
  const prefix = utf8Decode(body.subarray(CAP_GRANT_HEADER_LEN, end));
  return { subject, rights, expiresAt, prefix };
}

export const COND_READ_LEN = 40;
export const HASH_PUT_HEADER_LEN = 40;

/**
 * Encode a 64-byte `NodeStat` matching `#[repr(C)] sxp_wire::NodeStat` byte-for-byte:
 * `[size: u64 LE][mtime: u64 LE][etag: 32B][mime: u16 LE][mode: u16 LE][reserved: 12B]`.
 */
export function encodeNodeStat(stat: NodeStat): Uint8Array {
  const out = new Uint8Array(NODE_STAT_LEN);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, stat.size, true);
  view.setBigUint64(8, stat.mtime, true);
  out.set(stat.etag.subarray(0, 32), 16);
  view.setUint16(48, stat.mime & 0xffff, true);
  view.setUint16(50, stat.mode & 0xffff, true);
  return out;
}

/**
 * Decode a 64-byte `NodeStat` matching `#[repr(C)] sxp_wire::NodeStat` byte-for-byte.
 */
export function decodeNodeStat(body: Uint8Array): NodeStat {
  if (body.byteLength < NODE_STAT_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `NodeStat requires ${NODE_STAT_LEN}B, got ${body.byteLength}B`,
    );
  }
  const view = new DataView(body.buffer, body.byteOffset, NODE_STAT_LEN);
  return {
    size: view.getBigUint64(0, true),
    mtime: view.getBigUint64(8, true),
    etag: body.slice(16, 48),
    mime: view.getUint16(48, true),
    mode: view.getUint16(50, true),
  };
}

/**
 * Encode conditional Read body (40 bytes) matching `sxp_wire::payload::CondReadReq`:
 * `[offset: u32 LE][max_len: u32 LE][if_none_match: 32B]`.
 */
export function encodeCondReadBody(
  offset: number,
  maxLen: number,
  ifNoneMatch: Uint8Array,
): Uint8Array {
  if (ifNoneMatch.byteLength !== 32) {
    throw new WireError(
      'TruncatedPayload',
      `CondReadReq requires 32-byte ifNoneMatch ETag, got ${ifNoneMatch.byteLength}B`,
    );
  }
  const out = new Uint8Array(COND_READ_LEN);
  const view = new DataView(out.buffer);
  view.setUint32(0, offset, true);
  view.setUint32(4, maxLen, true);
  out.set(ifNoneMatch, 8);
  return out;
}

export function decodeCondReadBody(body: Uint8Array): {
  offset: number;
  maxLen: number;
  ifNoneMatch: Uint8Array;
} {
  if (body.byteLength < COND_READ_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `CondReadReq requires ${COND_READ_LEN}B, got ${body.byteLength}B`,
    );
  }
  const view = new DataView(body.buffer, body.byteOffset, COND_READ_LEN);
  return {
    offset: view.getUint32(0, true),
    maxLen: view.getUint32(4, true),
    ifNoneMatch: body.subarray(8, 40),
  };
}

/**
 * Encode HashPut body (40B header + data) matching `sxp_wire::payload::HashPutReq`:
 * `[digest: 32B][chunk_index: u32 LE][total_chunks: u32 LE][data...]`.
 */
export function encodeHashPutBody(
  digest: Uint8Array,
  chunkIndex: number,
  totalChunks: number,
  data: Uint8Array,
): Uint8Array {
  if (digest.byteLength !== 32) {
    throw new WireError(
      'TruncatedPayload',
      `HashPutReq requires 32-byte BLAKE3 digest, got ${digest.byteLength}B`,
    );
  }
  const out = new Uint8Array(HASH_PUT_HEADER_LEN + data.byteLength);
  const view = new DataView(out.buffer);
  out.set(digest, 0);
  view.setUint32(32, chunkIndex, true);
  view.setUint32(36, totalChunks, true);
  out.set(data, HASH_PUT_HEADER_LEN);
  return out;
}

export function decodeHashPutBody(body: Uint8Array): {
  digest: Uint8Array;
  chunkIndex: number;
  totalChunks: number;
  data: Uint8Array;
} {
  if (body.byteLength < HASH_PUT_HEADER_LEN) {
    throw new WireError(
      'TruncatedPayload',
      `HashPutReq header < ${HASH_PUT_HEADER_LEN}B`,
    );
  }
  const view = new DataView(body.buffer, body.byteOffset, HASH_PUT_HEADER_LEN);
  return {
    digest: body.subarray(0, 32),
    chunkIndex: view.getUint32(32, true),
    totalChunks: view.getUint32(36, true),
    data: body.subarray(HASH_PUT_HEADER_LEN),
  };
}

/** Format raw bytes as a classic hex + ASCII dump for wire/namespace inspection. */
export function formatHexDump(bytes: Uint8Array, maxBytes = 2048): string {
  const len = Math.min(bytes.byteLength, maxBytes);
  const lines: string[] = [];
  for (let off = 0; off < len; off += 16) {
    const addr = off.toString(16).padStart(6, '0');
    let hex = '';
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i === 8) hex += ' ';
      if (off + i < len) {
        const b = bytes[off + i];
        hex += b.toString(16).padStart(2, '0') + ' ';
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        hex += '   ';
      }
    }
    lines.push(`${addr}  ${hex} |${ascii}|`);
  }
  if (bytes.byteLength > maxBytes) {
    lines.push(`... (${bytes.byteLength - maxBytes} more bytes truncated)`);
  }
  return lines.join('\n');
}
