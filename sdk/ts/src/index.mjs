// Zero-dependency ESM SDK for the X9 (SXP9) binary wire protocol and WebSocket gateway.
// Runs directly in Node, Deno, Bun, and Browsers with zero build step.

export const SXP_MAGIC = 0x39505853; // "SXP9" little-endian
export const SXP_VERSION = 1;
export const FRAME_HEADER_LEN = 32;
export const OP_HEADER_LEN = 16;
export const NODE_STAT_LEN = 64;

export const Flags = Object.freeze({
  NONE: 0x00,
  COMPOUND: 0x01,
  RESPONSE: 0x02,
  PKU_HANDOFF: 0x04,
  STREAM_PUSH: 0x08,
  ENCRYPTED: 0x10,
  COMPRESSED: 0x20,
});

export const Opcode = Object.freeze({
  Attach: 0x01,
  Walk: 0x02,
  Mount: 0x03,
  Read: 0x04,
  Write: 0x05,
  StreamSub: 0x06,
  StreamData: 0x07,
  CapGrant: 0x08,
  HashFetch: 0x09,
  HashChunk: 0x0a,
  Clunk: 0x0b,
  Stat: 0x0c,
  HashPut: 0x0d,
  Error: 0xff,
});

const VALID_OPCODES = new Set(Object.values(Opcode));

export const Status = Object.freeze({
  Ok: 0,
  NotFound: 1,
  PermissionDenied: 2,
  InvalidFid: 3,
  InvalidFrame: 4,
  CapExpired: 5,
  PkuViolation: 6,
  Busy: 7,
  Unsupported: 8,
  NotModified: 9,
  Revoked: 10,
  Internal: 255,
});

export const MimeType = Object.freeze({
  Unknown: 0,
  OctetStream: 1,
  Utf8: 2,
  Sxui: 3,
  Wasm: 4,
  Png: 5,
  Webp: 6,
  Mp4: 7,
  Audio: 8,
  Json: 9,
  Markdown: 10,
});

export const MIME_STRINGS = Object.freeze({
  [MimeType.Unknown]: "application/octet-stream",
  [MimeType.OctetStream]: "application/octet-stream",
  [MimeType.Utf8]: "text/plain; charset=utf-8",
  [MimeType.Sxui]: "application/vnd.sxp.ui",
  [MimeType.Wasm]: "application/wasm",
  [MimeType.Png]: "image/png",
  [MimeType.Webp]: "image/webp",
  [MimeType.Mp4]: "video/mp4",
  [MimeType.Audio]: "audio/mpeg",
  [MimeType.Json]: "application/json",
  [MimeType.Markdown]: "text/markdown",
});

export const NodeMode = Object.freeze({
  READABLE: 0x01,
  WRITABLE: 0x02,
  STREAMABLE: 0x04,
  IMMUTABLE: 0x08,
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class WireError extends Error {
  constructor(message) {
    super(message);
    this.name = "WireError";
  }
}

/**
 * Round `len` up to the next 8-byte alignment boundary.
 */
export function align8(len) {
  return (len + 7) & ~7;
}

function toUint8Array(buf) {
  if (buf instanceof Uint8Array) return buf;
  if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
  if (ArrayBuffer.isView(buf)) {
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  throw new WireError("expected Uint8Array or ArrayBuffer");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new WireError(`invalid hex string: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ---------------------------------------------------------------------------
// LZ4-style block compression / decompression (exact match to sxp_wire::compress)
// ---------------------------------------------------------------------------

const HASH_LOG = 10;
const HASH_SIZE = 1 << HASH_LOG;
const MIN_MATCH = 4;
const MAX_OFFSET = 65535;

function hash4(data, pos) {
  const v =
    (data[pos] |
      (data[pos + 1] << 8) |
      (data[pos + 2] << 16) |
      (data[pos + 3] << 24)) >>>
    0;
  return (Math.imul(v, 2654435761) >>> 0) >>> (32 - HASH_LOG);
}

function pushExtLen(out, rem) {
  while (rem >= 255) {
    out.push(255);
    rem -= 255;
  }
  out.push(rem);
}

/**
 * Compress a byte slice using the exact SXP9 LZ4-style block format.
 */
export function compressBlock(input) {
  const data = toUint8Array(input);
  const n = data.length;
  const out = [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];

  if (n === 0) {
    return new Uint8Array(out);
  }

  const table = new Uint16Array(HASH_SIZE);
  let anchor = 0;
  let ip = 0;

  if (n >= MIN_MATCH) {
    const matchLimit = n - MIN_MATCH;
    while (ip <= matchLimit) {
      const h = hash4(data, ip);
      const stored = table[h];
      table[h] = ip & 0xffff;

      let cand = -1;
      if ((ip & 0xffff) >= stored) {
        cand = (ip & ~0xffff) | stored;
      } else if (ip >= 0x10000) {
        cand = ((ip - 0x10000) & ~0xffff) | stored;
      }

      if (
        cand >= 0 &&
        cand < ip &&
        ip - cand <= MAX_OFFSET &&
        data[cand] === data[ip] &&
        data[cand + 1] === data[ip + 1] &&
        data[cand + 2] === data[ip + 2] &&
        data[cand + 3] === data[ip + 3]
      ) {
        let matchLen = MIN_MATCH;
        while (ip + matchLen < n && data[cand + matchLen] === data[ip + matchLen]) {
          matchLen++;
        }

        const litLen = ip - anchor;
        const mlCode = matchLen - MIN_MATCH;
        const token = (Math.min(litLen, 15) << 4) | Math.min(mlCode, 15);
        out.push(token);
        if (litLen >= 15) {
          pushExtLen(out, litLen - 15);
        }
        for (let i = anchor; i < ip; i++) {
          out.push(data[i]);
        }

        const offset = ip - cand;
        out.push(offset & 0xff, (offset >>> 8) & 0xff);
        if (mlCode >= 15) {
          pushExtLen(out, mlCode - 15);
        }

        ip += matchLen;
        anchor = ip;
      } else {
        ip++;
      }
    }
  }

  if (anchor < n) {
    const litLen = n - anchor;
    out.push(Math.min(litLen, 15) << 4);
    if (litLen >= 15) {
      pushExtLen(out, litLen - 15);
    }
    for (let i = anchor; i < n; i++) {
      out.push(data[i]);
    }
  }

  return new Uint8Array(out);
}

/**
 * Decompress a block produced by `sxp_wire::compress::compress_block`.
 * Supports overlapping RLE copies (e.g. `offset === 1`) and validates all bounds.
 */
export function decompressBlock(input) {
  const src = toUint8Array(input);
  if (src.length < 4) {
    throw new WireError("truncated compressed block header");
  }
  const view = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const expectedLen = view.getUint32(0, true);

  if (expectedLen === 0) {
    if (src.length !== 4) {
      throw new WireError("corrupt compressed data: trailing bytes after empty block");
    }
    return new Uint8Array(0);
  }

  const out = new Uint8Array(expectedLen);
  let inPos = 4;
  let outPos = 0;

  while (inPos < src.length) {
    const token = src[inPos++];

    let litLen = token >>> 4;
    if (litLen === 15) {
      while (true) {
        if (inPos >= src.length) {
          throw new WireError("truncated literal length extension");
        }
        const extra = src[inPos++];
        litLen += extra;
        if (litLen > expectedLen - outPos) {
          throw new WireError("corrupt compressed data: literal overflow");
        }
        if (extra < 255) break;
      }
    }

    if (inPos + litLen > src.length) {
      throw new WireError("truncated literal bytes");
    }
    if (outPos + litLen > expectedLen) {
      throw new WireError("corrupt compressed data: literal write overflow");
    }
    out.set(src.subarray(inPos, inPos + litLen), outPos);
    inPos += litLen;
    outPos += litLen;

    if (inPos === src.length) {
      if ((token & 0x0f) !== 0) {
        throw new WireError("corrupt compressed data: non-zero match nibble at EOF");
      }
      break;
    }

    if (inPos + 2 > src.length) {
      throw new WireError("truncated match offset");
    }
    const offset = src[inPos] | (src[inPos + 1] << 8);
    inPos += 2;
    if (offset === 0 || offset > outPos) {
      throw new WireError("corrupt compressed data: invalid match offset");
    }

    const mlNibble = token & 0x0f;
    let matchLen = mlNibble + MIN_MATCH;
    if (mlNibble === 15) {
      while (true) {
        if (inPos >= src.length) {
          throw new WireError("truncated match length extension");
        }
        const extra = src[inPos++];
        matchLen += extra;
        if (matchLen > expectedLen - outPos) {
          throw new WireError("corrupt compressed data: match overflow");
        }
        if (extra < 255) break;
      }
    }

    if (outPos + matchLen > expectedLen) {
      throw new WireError("corrupt compressed data: match write overflow");
    }

    // Byte-by-byte copy handles overlapping matches (e.g. offset === 1 RLE) safely.
    let srcPos = outPos - offset;
    for (let i = 0; i < matchLen; i++) {
      out[outPos++] = out[srcPos++];
    }
  }

  if (outPos !== expectedLen) {
    throw new WireError(
      `corrupt compressed data: expected ${expectedLen} bytes, got ${outPos}`
    );
  }

  return out;
}

// ---------------------------------------------------------------------------
// Payload codecs & 64-byte NodeStat
// ---------------------------------------------------------------------------

export function encodeWalkReq(newFid, path) {
  const pathBytes = textEncoder.encode(path);
  const buf = new Uint8Array(4 + pathBytes.length);
  new DataView(buf.buffer).setUint32(0, newFid >>> 0, true);
  buf.set(pathBytes, 4);
  return buf;
}

export function encodeReadReq(offset = 0, maxLen = 65536) {
  const buf = new Uint8Array(8);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, offset >>> 0, true);
  dv.setUint32(4, maxLen >>> 0, true);
  return buf;
}

export function encodeCondReadReq(ifNoneMatch, offset = 0, maxLen = 65536) {
  const digest =
    typeof ifNoneMatch === "string"
      ? hexToBytes(ifNoneMatch)
      : toUint8Array(ifNoneMatch);
  if (digest.length !== 32) {
    throw new WireError("ifNoneMatch digest must be 32 bytes");
  }
  const buf = new Uint8Array(40);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, offset >>> 0, true);
  dv.setUint32(4, maxLen >>> 0, true);
  buf.set(digest, 8);
  return buf;
}

export function decodeNodeStat(buf) {
  const src = toUint8Array(buf);
  if (src.length < NODE_STAT_LEN) {
    throw new WireError("truncated 64-byte NodeStat payload");
  }
  const dv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const size = dv.getBigUint64(0, true);
  const mtime = dv.getBigUint64(8, true);
  const etag = src.slice(16, 48);
  const etagHex = bytesToHex(etag);
  const mime = dv.getUint16(48, true);
  const mode = dv.getUint16(50, true);
  const mimeType = MIME_STRINGS[mime] ?? MIME_STRINGS[MimeType.Unknown];
  return { size, mtime, etag, etagHex, mime, mimeType, mode };
}

export function encodeNodeStat(stat) {
  const etag =
    stat.etag instanceof Uint8Array
      ? stat.etag
      : typeof stat.etagHex === "string"
        ? hexToBytes(stat.etagHex)
        : new Uint8Array(32);
  if (etag.length !== 32) {
    throw new WireError("NodeStat etag must be 32 bytes");
  }
  const out = new Uint8Array(NODE_STAT_LEN);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(0, BigInt(stat.size), true);
  dv.setBigUint64(8, BigInt(stat.mtime), true);
  out.set(etag, 16);
  dv.setUint16(48, stat.mime & 0xffff, true);
  dv.setUint16(50, stat.mode & 0xffff, true);
  return out;
}

// ---------------------------------------------------------------------------
// FrameBuilder & parseFrame
// ---------------------------------------------------------------------------

export class FrameBuilder {
  constructor({ sessionId = 0n, seq = 1n, pkuDomain = 0, flags = 0 } = {}) {
    this.sessionId = BigInt(sessionId);
    this.seq = BigInt(seq);
    this.pkuDomain = pkuDomain >>> 0;
    this.flags = flags & 0xff;
    this._ops = [];
    this._payloadLen = 0;
  }

  pushOp(opcode, fid, body = new Uint8Array(0), status = Status.Ok, opFlags = 0) {
    const bodyBytes =
      typeof body === "string" ? textEncoder.encode(body) : toUint8Array(body);
    const padded = align8(bodyBytes.length);
    this._ops.push({
      opcode: opcode & 0xff,
      opFlags: opFlags & 0xff,
      status: status & 0xffff,
      fid: fid >>> 0,
      body: bodyBytes,
      padded,
    });
    this._payloadLen += OP_HEADER_LEN + padded;
    if (this._ops.length > 1) {
      this.flags |= Flags.COMPOUND;
    }
    return this;
  }

  build({ compress = false } = {}) {
    if (this._ops.length === 0) {
      throw new WireError("cannot build frame with zero operations");
    }

    const rawPayload = new Uint8Array(this._payloadLen);
    const pdv = new DataView(rawPayload.buffer);
    let cursor = 0;

    for (const op of this._ops) {
      pdv.setUint8(cursor, op.opcode);
      pdv.setUint8(cursor + 1, op.opFlags);
      pdv.setUint16(cursor + 2, op.status, true);
      pdv.setUint32(cursor + 4, op.fid, true);
      pdv.setUint32(cursor + 8, op.body.length, true);
      pdv.setUint32(cursor + 12, 0, true);
      cursor += OP_HEADER_LEN;
      rawPayload.set(op.body, cursor);
      cursor += op.padded;
    }

    let flags = this.flags;
    let payload = rawPayload;
    if (compress) {
      payload = compressBlock(rawPayload);
      flags |= Flags.COMPRESSED;
    }

    const out = new Uint8Array(FRAME_HEADER_LEN + payload.length);
    const hdv = new DataView(out.buffer);
    hdv.setUint32(0, SXP_MAGIC, true);
    hdv.setUint8(4, SXP_VERSION);
    hdv.setUint8(5, flags);
    hdv.setUint16(6, this._ops.length, true);
    hdv.setUint32(8, payload.length, true);
    hdv.setUint32(12, this.pkuDomain, true);
    hdv.setBigUint64(16, this.sessionId, true);
    hdv.setBigUint64(24, this.seq, true);
    out.set(payload, FRAME_HEADER_LEN);
    return out;
  }
}

export function parseFrame(buf) {
  const src = toUint8Array(buf);
  if (src.length < FRAME_HEADER_LEN) {
    throw new WireError("buffer too small for 32-byte FrameHeader");
  }
  const hdv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const magic = hdv.getUint32(0, true);
  if (magic !== SXP_MAGIC) {
    throw new WireError(`bad SXP9 magic: 0x${magic.toString(16)}`);
  }
  const version = hdv.getUint8(4);
  if (version !== SXP_VERSION) {
    throw new WireError(`unsupported SXP version: ${version}`);
  }
  const flags = hdv.getUint8(5);
  const opCount = hdv.getUint16(6, true);
  if (opCount === 0) {
    throw new WireError("frame op_count must be > 0");
  }
  const payloadLen = hdv.getUint32(8, true);
  const pkuDomain = hdv.getUint32(12, true);
  const sessionId = hdv.getBigUint64(16, true);
  const seq = hdv.getBigUint64(24, true);

  const total = FRAME_HEADER_LEN + payloadLen;
  if (src.length < total) {
    throw new WireError(`truncated frame payload: need ${total} bytes, got ${src.length}`);
  }

  const rawPayload = src.subarray(FRAME_HEADER_LEN, total);
  const isCompressed = (flags & Flags.COMPRESSED) !== 0;
  const payload = isCompressed ? decompressBlock(rawPayload) : rawPayload;
  const pdv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);

  const ops = [];
  let cursor = 0;

  for (let i = 0; i < opCount; i++) {
    if (cursor + OP_HEADER_LEN > payload.length) {
      throw new WireError("truncated OpHeader in frame payload");
    }
    const opcode = pdv.getUint8(cursor);
    if (!VALID_OPCODES.has(opcode)) {
      throw new WireError(`unknown SXP opcode: 0x${opcode.toString(16)}`);
    }
    const opFlags = pdv.getUint8(cursor + 1);
    const status = pdv.getUint16(cursor + 2, true);
    const fid = pdv.getUint32(cursor + 4, true);
    const bodyLen = pdv.getUint32(cursor + 8, true);
    const reserved = pdv.getUint32(cursor + 12, true);
    cursor += OP_HEADER_LEN;

    const padded = align8(bodyLen);
    if (cursor + padded > payload.length) {
      throw new WireError("truncated operation body in frame payload");
    }
    const body = payload.slice(cursor, cursor + bodyLen);
    cursor += padded;

    ops.push({
      header: { opcode, opFlags, status, fid, bodyLen, reserved },
      opcode,
      status,
      fid,
      body,
    });
  }

  if (cursor !== payload.length) {
    throw new WireError(
      `op_count mismatch: parsed ${cursor} payload bytes of ${payload.length}`
    );
  }

  return {
    header: {
      magic,
      version,
      flags,
      opCount,
      payloadLen,
      pkuDomain,
      sessionId,
      seq,
      isCompressed,
    },
    ops,
  };
}

// ---------------------------------------------------------------------------
// Hybrid URI parser
// ---------------------------------------------------------------------------

const SUPPORTED_SCHEMES = new Set(["x9", "xp", "x", "sex", "live", "hash", "cap"]);

export function parseX9Uri(uri) {
  if (typeof uri !== "string" || !uri.includes("://")) {
    throw new Error(`invalid X9 URI: ${uri}`);
  }
  const sep = uri.indexOf("://");
  const scheme = uri.slice(0, sep).toLowerCase();
  if (!SUPPORTED_SCHEMES.has(scheme)) {
    throw new Error(`unsupported X9 URI scheme: ${scheme}`);
  }

  let rest = uri.slice(sep + 3);
  let fragment = "";
  const hashIdx = rest.indexOf("#");
  if (hashIdx !== -1) {
    fragment = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
  }

  let query = "";
  const queryIdx = rest.indexOf("?");
  if (queryIdx !== -1) {
    query = rest.slice(queryIdx + 1);
    rest = rest.slice(0, queryIdx);
  }

  if (scheme === "hash") {
    if (!rest.toLowerCase().startsWith("blake3:")) {
      throw new Error(`hash:// URI must start with 'blake3:': ${uri}`);
    }
    const digest = rest.slice("blake3:".length);
    if (!/^[0-9a-fA-F]{64}$/.test(digest)) {
      throw new Error(`invalid 64-char BLAKE3 hex digest in URI: ${uri}`);
    }
    return {
      scheme: "hash",
      raw: uri,
      authority: "blake3",
      path: "",
      query,
      fragment,
      digestHex: digest.toLowerCase(),
      capIssuer: null,
      capToken: null,
      isLive: false,
      isHash: true,
      isCap: false,
    };
  }

  if (scheme === "cap") {
    const slashIdx = rest.indexOf("/");
    const issuer = slashIdx === -1 ? "" : rest.slice(0, slashIdx);
    const token = slashIdx === -1 ? rest : rest.slice(slashIdx + 1);
    if (!token) {
      throw new Error(`cap:// URI missing capability token: ${uri}`);
    }
    return {
      scheme: "cap",
      raw: uri,
      authority: issuer,
      path: `/${token}`,
      query,
      fragment,
      digestHex: null,
      capIssuer: issuer || null,
      capToken: token,
      isLive: false,
      isHash: false,
      isCap: true,
    };
  }

  const slashIdx = rest.indexOf("/");
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const path = slashIdx === -1 ? "/" : `/${rest.slice(slashIdx + 1)}`;
  if (!authority) {
    throw new Error(`${scheme}:// URI missing authority/host: ${uri}`);
  }

  return {
    scheme,
    raw: uri,
    authority,
    path,
    query,
    fragment,
    digestHex: null,
    capIssuer: null,
    capToken: null,
    isLive: scheme === "live",
    isHash: false,
    isCap: false,
  };
}

// ---------------------------------------------------------------------------
// Binary WebSocket client with pipelined Walk + Op + Clunk
// ---------------------------------------------------------------------------

function normalizePathForWalk(path) {
  return path.replace(/^\/+/, "");
}

export class X9WsClient {
  constructor(url, { WebSocketImpl = globalThis.WebSocket, sessionId = 0n, onStreamPush = null } = {}) {
    this.url = url;
    this._WebSocketImpl = WebSocketImpl;
    this.sessionId = BigInt(sessionId);
    this.onStreamPush = onStreamPush;
    this._ws = null;
    this._nextSeq = 1n;
    this._nextFid = 2;
    this._pending = new Map();
  }

  async connect() {
    if (this._ws && this._ws.readyState === 1) return this;
    if (typeof this._WebSocketImpl !== "function") {
      throw new Error("WebSocket implementation not available in this runtime");
    }

    await new Promise((resolve, reject) => {
      const ws = new this._WebSocketImpl(this.url);
      ws.binaryType = "arraybuffer";

      const onOpen = () => {
        ws.removeEventListener("error", onError);
        this._ws = ws;
        resolve();
      };
      const onError = (err) => {
        reject(err instanceof Error ? err : new Error("WebSocket connection failed"));
      };

      ws.addEventListener("open", onOpen, { once: true });
      ws.addEventListener("error", onError, { once: true });
      ws.addEventListener("message", (event) => this._handleMessage(event));
      ws.addEventListener("close", () => this._handleClose());
    });

    return this;
  }

  close() {
    if (this._ws) {
      this._ws.close();
      this._ws = null;
    }
  }

  _allocSeq() {
    const seq = this._nextSeq;
    this._nextSeq += 1n;
    return seq;
  }

  _allocFid() {
    const fid = this._nextFid;
    this._nextFid = this._nextFid >= 0x7fffffff ? 2 : this._nextFid + 1;
    return fid;
  }

  async _handleMessage(event) {
    let bytes;
    if (event.data instanceof ArrayBuffer) {
      bytes = new Uint8Array(event.data);
    } else if (ArrayBuffer.isView(event.data)) {
      bytes = new Uint8Array(
        event.data.buffer,
        event.data.byteOffset,
        event.data.byteLength
      );
    } else if (typeof Blob !== "undefined" && event.data instanceof Blob) {
      bytes = new Uint8Array(await event.data.arrayBuffer());
    } else {
      return;
    }

    let frame;
    try {
      frame = parseFrame(bytes);
    } catch {
      return;
    }

    if ((frame.header.flags & Flags.STREAM_PUSH) !== 0) {
      if (typeof this.onStreamPush === "function") {
        this.onStreamPush(frame);
      }
      return;
    }

    const waiter = this._pending.get(frame.header.seq);
    if (waiter) {
      this._pending.delete(frame.header.seq);
      waiter.resolve(frame);
    }
  }

  _handleClose() {
    const err = new Error("WebSocket closed before response arrived");
    for (const waiter of this._pending.values()) {
      waiter.reject(err);
    }
    this._pending.clear();
  }

  sendFrame(frameBytes, seq) {
    if (!this._ws || this._ws.readyState !== 1) {
      return Promise.reject(new Error("X9WsClient is not connected"));
    }
    return new Promise((resolve, reject) => {
      this._pending.set(seq, { resolve, reject });
      this._ws.send(frameBytes);
    });
  }

  /**
   * Pipelined 1-RTT `Walk + Read + Clunk` over a single binary SXP9 frame.
   */
  async readPath(path, { offset = 0, maxLen = 65536 } = {}) {
    const seq = this._allocSeq();
    const fid = this._allocFid();
    const frameBytes = new FrameBuilder({ sessionId: this.sessionId, seq })
      .pushOp(Opcode.Walk, 0, encodeWalkReq(fid, normalizePathForWalk(path)))
      .pushOp(Opcode.Read, fid, encodeReadReq(offset, maxLen))
      .pushOp(Opcode.Clunk, fid)
      .build();

    const resp = await this.sendFrame(frameBytes, seq);
    const walkOp = resp.ops[0];
    const readOp = resp.ops[1];
    if (!walkOp || walkOp.status !== Status.Ok) {
      throw new WireError(`Walk failed for ${path}: status=${walkOp?.status}`);
    }
    if (!readOp || readOp.status !== Status.Ok) {
      throw new WireError(`Read failed for ${path}: status=${readOp?.status}`);
    }
    return readOp.body;
  }

  /**
   * Pipelined 1-RTT `Walk + Stat + Clunk` returning a decoded 64-byte `NodeStat`.
   */
  async statPath(path) {
    const seq = this._allocSeq();
    const fid = this._allocFid();
    const frameBytes = new FrameBuilder({ sessionId: this.sessionId, seq })
      .pushOp(Opcode.Walk, 0, encodeWalkReq(fid, normalizePathForWalk(path)))
      .pushOp(Opcode.Stat, fid)
      .pushOp(Opcode.Clunk, fid)
      .build();

    const resp = await this.sendFrame(frameBytes, seq);
    const walkOp = resp.ops[0];
    const statOp = resp.ops[1];
    if (!walkOp || walkOp.status !== Status.Ok) {
      throw new WireError(`Walk failed for ${path}: status=${walkOp?.status}`);
    }
    if (!statOp || statOp.status !== Status.Ok) {
      throw new WireError(`Stat failed for ${path}: status=${statOp?.status}`);
    }
    return decodeNodeStat(statOp.body);
  }

  /**
   * Pipelined 1-RTT `Walk + Write + Clunk` writing `data` (string or Uint8Array).
   */
  async writePath(path, data) {
    const seq = this._allocSeq();
    const fid = this._allocFid();
    const payload =
      typeof data === "string" ? textEncoder.encode(data) : toUint8Array(data);
    const frameBytes = new FrameBuilder({ sessionId: this.sessionId, seq })
      .pushOp(Opcode.Walk, 0, encodeWalkReq(fid, normalizePathForWalk(path)))
      .pushOp(Opcode.Write, fid, payload)
      .pushOp(Opcode.Clunk, fid)
      .build();

    const resp = await this.sendFrame(frameBytes, seq);
    const walkOp = resp.ops[0];
    const writeOp = resp.ops[1];
    if (!walkOp || walkOp.status !== Status.Ok) {
      throw new WireError(`Walk failed for ${path}: status=${walkOp?.status}`);
    }
    if (!writeOp || writeOp.status !== Status.Ok) {
      throw new WireError(`Write failed for ${path}: status=${writeOp?.status}`);
    }
    return writeOp.body;
  }

  /**
   * Convenience helper to decode UTF-8 bytes returned by `readPath`.
   */
  async readText(path, opts) {
    const bytes = await this.readPath(path, opts);
    return textDecoder.decode(bytes);
  }
}
