export const SXP_MAGIC: 0x39505853;
export const SXP_VERSION: 1;
export const FRAME_HEADER_LEN: 32;
export const OP_HEADER_LEN: 16;
export const NODE_STAT_LEN: 64;

export const Flags: Readonly<{
  NONE: 0x00;
  COMPOUND: 0x01;
  RESPONSE: 0x02;
  PKU_HANDOFF: 0x04;
  STREAM_PUSH: 0x08;
  ENCRYPTED: 0x10;
  COMPRESSED: 0x20;
}>;

export const Opcode: Readonly<{
  Attach: 0x01;
  Walk: 0x02;
  Mount: 0x03;
  Read: 0x04;
  Write: 0x05;
  StreamSub: 0x06;
  StreamData: 0x07;
  CapGrant: 0x08;
  HashFetch: 0x09;
  HashChunk: 0x0a;
  Clunk: 0x0b;
  Stat: 0x0c;
  HashPut: 0x0d;
  Error: 0xff;
}>;

export const Status: Readonly<{
  Ok: 0;
  NotFound: 1;
  PermissionDenied: 2;
  InvalidFid: 3;
  InvalidFrame: 4;
  CapExpired: 5;
  PkuViolation: 6;
  Busy: 7;
  Unsupported: 8;
  NotModified: 9;
  Revoked: 10;
  Internal: 255;
}>;

export const MimeType: Readonly<{
  Unknown: 0;
  OctetStream: 1;
  Utf8: 2;
  Sxui: 3;
  Wasm: 4;
  Png: 5;
  Webp: 6;
  Mp4: 7;
  Audio: 8;
  Json: 9;
  Markdown: 10;
}>;

export const MIME_STRINGS: Readonly<Record<number, string>>;

export const NodeMode: Readonly<{
  READABLE: 0x01;
  WRITABLE: 0x02;
  STREAMABLE: 0x04;
  IMMUTABLE: 0x08;
}>;

export type BinaryInput = Uint8Array | ArrayBuffer | ArrayBufferView;

export class WireError extends Error {
  constructor(message: string);
}

export function align8(len: number): number;
export function compressBlock(input: BinaryInput): Uint8Array;
export function decompressBlock(input: BinaryInput): Uint8Array;

export function encodeWalkReq(newFid: number, path: string): Uint8Array;
export function encodeReadReq(offset?: number, maxLen?: number): Uint8Array;
export function encodeCondReadReq(
  ifNoneMatch: BinaryInput | string,
  offset?: number,
  maxLen?: number
): Uint8Array;

export interface NodeStat {
  size: bigint;
  mtime: bigint;
  etag: Uint8Array;
  etagHex: string;
  mime: number;
  mimeType: string;
  mode: number;
}

export function decodeNodeStat(buf: BinaryInput): NodeStat;
export function encodeNodeStat(stat: {
  size: bigint | number;
  mtime: bigint | number;
  etag?: Uint8Array;
  etagHex?: string;
  mime: number;
  mode: number;
}): Uint8Array;

export interface FrameHeader {
  magic: number;
  version: number;
  flags: number;
  opCount: number;
  payloadLen: number;
  pkuDomain: number;
  sessionId: bigint;
  seq: bigint;
  isCompressed: boolean;
}

export interface OpHeader {
  opcode: number;
  opFlags: number;
  status: number;
  fid: number;
  bodyLen: number;
  reserved: number;
}

export interface ParsedOp {
  header: OpHeader;
  opcode: number;
  status: number;
  fid: number;
  body: Uint8Array;
}

export interface ParsedFrame {
  header: FrameHeader;
  ops: ParsedOp[];
}

export interface FrameBuilderOptions {
  sessionId?: bigint | number;
  seq?: bigint | number;
  pkuDomain?: number;
  flags?: number;
}

export class FrameBuilder {
  sessionId: bigint;
  seq: bigint;
  pkuDomain: number;
  flags: number;

  constructor(options?: FrameBuilderOptions);
  pushOp(
    opcode: number,
    fid: number,
    body?: BinaryInput | string,
    status?: number,
    opFlags?: number
  ): this;
  build(options?: { compress?: boolean }): Uint8Array;
}

export function parseFrame(buf: BinaryInput): ParsedFrame;

export type X9UriScheme = "x9" | "xp" | "x" | "sex" | "live" | "hash" | "cap";

export interface ParsedX9Uri {
  scheme: X9UriScheme;
  raw: string;
  authority: string;
  path: string;
  query: string;
  fragment: string;
  digestHex: string | null;
  capIssuer: string | null;
  capToken: string | null;
  isLive: boolean;
  isHash: boolean;
  isCap: boolean;
}

export function parseX9Uri(uri: string): ParsedX9Uri;

export interface X9WsClientOptions {
  WebSocketImpl?: typeof WebSocket;
  sessionId?: bigint | number;
  onStreamPush?: ((frame: ParsedFrame) => void) | null;
}

export class X9WsClient {
  url: string;
  sessionId: bigint;
  onStreamPush: ((frame: ParsedFrame) => void) | null;

  constructor(url: string, options?: X9WsClientOptions);
  connect(): Promise<this>;
  close(): void;
  sendFrame(frameBytes: Uint8Array, seq: bigint): Promise<ParsedFrame>;
  readPath(
    path: string,
    options?: { offset?: number; maxLen?: number }
  ): Promise<Uint8Array>;
  statPath(path: string): Promise<NodeStat>;
  writePath(path: string, data: BinaryInput | string): Promise<Uint8Array>;
  readText(
    path: string,
    options?: { offset?: number; maxLen?: number }
  ): Promise<string>;
}
