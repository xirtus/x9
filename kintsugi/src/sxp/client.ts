/**
 * SXP (9X) Binary WebSocket Client (`ws://127.0.0.1:7979/sxp`)
 * with automatic seamless fallback to the Local Loopback SXP Simulator.
 */

import { blake3, blake3Hex, hexToBytes } from './blake3';
import { CapToken, decodeCapToken, encodeCapToken } from './cap';
import { CHUNK_SIZE, LocalLoopbackSimulator, SwarmBlobMeta } from './simulator';
import {
  DecodedFrame,
  decodeAttachResponse,
  decodeHashChunkBody,
  decodeNodeStat,
  decodeWriteResponse,
  encodeAttachBody,
  encodeCapGrantBody,
  encodeCondReadBody,
  encodeHashFetchBody,
  encodeHashPutBody,
  encodeReadBody,
  encodeStreamSubBody,
  encodeWalkBody,
  FrameBuilder,
  FrameFlags,
  NODE_STAT_LEN,
  NodeStat,
  Opcode,
  OPCODE_NAMES,
  parseAndValidateFrame,
  Status,
  statusName,
  utf8Encode,
} from './wire';

export const DEFAULT_GATEWAY_URL = 'ws://127.0.0.1:7979/sxp';

export type TransportMode = 'connecting' | 'gateway' | 'loopback';

export interface WireLogEntry {
  id: number;
  direction: 'TX' | 'RX' | 'PUSH';
  timestamp: number;
  seq: bigint;
  bytes: number;
  rttMs?: number;
  ops: string[];
  statuses: string[];
  pkuDomain: number;
  raw: Uint8Array;
}

export interface ClientMetrics {
  mode: TransportMode;
  gatewayUrl: string;
  sessionId: bigint;
  pkuDomain: number;
  lastRttMs: number;
  lastFrameBytes: number;
  totalFramesTx: number;
  totalFramesRx: number;
  totalBytesTransferred: number;
  compoundOpsSaved: number;
  cacheHits: number;
  compressionBytesSaved: number;
}

type StreamCallback = (data: Uint8Array) => void;
type StateListener = () => void;

export class SxpClient {
  public readonly simulator = new LocalLoopbackSimulator();
  private ws: WebSocket | null = null;
  private mode: TransportMode = 'connecting';
  private gatewayUrl = DEFAULT_GATEWAY_URL;
  private seq = 0n;
  private nextFid = 10;
  private logCounter = 0;

  private readonly pending = new Map<
    bigint,
    {
      resolve: (frame: DecodedFrame) => void;
      reject: (err: Error) => void;
      sentAt: number;
    }
  >();

  private readonly streamListeners = new Map<number, StreamCallback>();
  private readonly streamPaths = new Map<string, number>(); // livePath -> fid
  private readonly stateListeners = new Set<StateListener>();
  private readonly wireLog: WireLogEntry[] = [];
  private readonly readCache = new Map<string, { etag: Uint8Array; data: Uint8Array }>();

  private metrics: ClientMetrics;

  constructor(gatewayUrl = DEFAULT_GATEWAY_URL) {
    this.gatewayUrl = gatewayUrl;
    this.metrics = {
      mode: 'connecting',
      gatewayUrl,
      sessionId: this.simulator.getSessionId(),
      pkuDomain: this.simulator.getActiveCap().pkuDomain,
      lastRttMs: 0.18,
      lastFrameBytes: 0,
      totalFramesTx: 0,
      totalFramesRx: 0,
      totalBytesTransferred: 0,
      compoundOpsSaved: 0,
      cacheHits: 0,
      compressionBytesSaved: 0,
    };
  }

  subscribeState(fn: StateListener): () => void {
    this.stateListeners.add(fn);
    return () => this.stateListeners.delete(fn);
  }

  private emitState(): void {
    for (const fn of this.stateListeners) fn();
  }

  getMetrics(): ClientMetrics {
    return { ...this.metrics };
  }

  getWireLog(): WireLogEntry[] {
    return this.wireLog.slice();
  }

  getActiveCap(): CapToken {
    return this.simulator.getActiveCap();
  }

  setActiveCap(cap: CapToken): void {
    this.simulator.setActiveCap(cap);
    this.metrics.pkuDomain = cap.pkuDomain;
    this.emitState();
  }

  /** Attempt connection to live `lugosid` WebSocket gateway; fall back cleanly to loopback simulator. */
  connect(url = this.gatewayUrl): void {
    this.gatewayUrl = url;
    this.metrics.gatewayUrl = url;
    this.disconnectWsOnly();
    this.mode = 'connecting';
    this.metrics.mode = 'connecting';
    this.emitState();

    let settled = false;
    const fallbackTimer = setTimeout(() => {
      if (!settled) {
        settled = true;
        this.activateLoopback();
      }
    }, 900);

    try {
      const ws = new WebSocket(url);
      ws.binaryType = 'arraybuffer';

      ws.onopen = () => {
        if (settled) {
          ws.close();
          return;
        }
        settled = true;
        clearTimeout(fallbackTimer);
        this.simulator.stopStreaming();
        this.readCache.clear();
        this.ws = ws;
        this.mode = 'gateway';
        this.metrics.mode = 'gateway';
        this.emitState();
      };

      ws.onmessage = (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        this.handleIncomingFrame(new Uint8Array(ev.data));
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          clearTimeout(fallbackTimer);
          this.activateLoopback();
        }
      };

      ws.onclose = () => {
        if (this.mode === 'gateway') {
          this.activateLoopback();
        }
      };
    } catch {
      clearTimeout(fallbackTimer);
      this.activateLoopback();
    }
  }

  private disconnectWsOnly(): void {
    if (this.ws) {
      this.ws.onopen = null;
      this.ws.onmessage = null;
      this.ws.onerror = null;
      this.ws.onclose = null;
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
  }

  private activateLoopback(): void {
    this.disconnectWsOnly();
    this.readCache.clear();
    this.mode = 'loopback';
    this.metrics.mode = 'loopback';
    this.simulator.startStreaming((pushBytes) => {
      this.handleIncomingFrame(pushBytes);
    });
    this.emitState();
  }

  private pushWireLog(
    direction: 'TX' | 'RX' | 'PUSH',
    frame: DecodedFrame,
    rttMs?: number,
  ): void {
    const entry: WireLogEntry = {
      id: ++this.logCounter,
      direction,
      timestamp: Date.now(),
      seq: frame.header.seq,
      bytes: frame.rawBytes.byteLength,
      rttMs,
      ops: frame.ops.map((o) => OPCODE_NAMES[o.header.opcode] ?? `0x${o.header.opcode.toString(16)}`),
      statuses: frame.ops.map((o) => statusName(o.header.status)),
      pkuDomain: frame.header.pkuDomain,
      raw: frame.rawBytes.slice(),
    };
    this.wireLog.unshift(entry);
    if (this.wireLog.length > 60) {
      this.wireLog.length = 60;
    }
  }

  private handleIncomingFrame(bytes: Uint8Array): void {
    let decoded: DecodedFrame;
    try {
      decoded = parseAndValidateFrame(bytes);
    } catch {
      return;
    }

    this.metrics.totalFramesRx++;
    this.metrics.totalBytesTransferred += bytes.byteLength;
    this.metrics.lastFrameBytes = bytes.byteLength;
    if (
      decoded.compressedBytes !== undefined &&
      decoded.uncompressedBytes !== undefined &&
      decoded.uncompressedBytes > decoded.compressedBytes
    ) {
      this.metrics.compressionBytesSaved += decoded.uncompressedBytes - decoded.compressedBytes;
    }

    if ((decoded.header.flags & FrameFlags.STREAM_PUSH) !== 0) {
      this.pushWireLog('PUSH', decoded);
      for (const op of decoded.ops) {
        if (op.header.opcode === Opcode.StreamData) {
          const cb = this.streamListeners.get(op.header.fid);
          if (cb) cb(op.body);
        }
      }
      this.emitState();
      return;
    }

    const waiter = this.pending.get(decoded.header.seq);
    if (waiter) {
      this.pending.delete(decoded.header.seq);
      const rtt = Math.max(0.05, performance.now() - waiter.sentAt);
      this.metrics.lastRttMs = rtt;
      this.pushWireLog('RX', decoded, rtt);
      this.emitState();
      waiter.resolve(decoded);
    } else {
      this.pushWireLog('RX', decoded);
      this.emitState();
    }
  }

  private async sendFrame(frameBytes: Uint8Array, seq: bigint, opCount: number): Promise<DecodedFrame> {
    const decodedTx = parseAndValidateFrame(frameBytes);
    this.pushWireLog('TX', decodedTx);
    this.metrics.totalFramesTx++;
    this.metrics.totalBytesTransferred += frameBytes.byteLength;
    if (opCount > 1) {
      this.metrics.compoundOpsSaved += opCount - 1;
    }
    this.emitState();

    const sentAt = performance.now();

    if (this.mode === 'gateway' && this.ws && this.ws.readyState === WebSocket.OPEN) {
      return new Promise<DecodedFrame>((resolve, reject) => {
        const timeout = setTimeout(() => {
          this.pending.delete(seq);
          reject(new Error('SXP gateway timeout'));
        }, 5000);
        this.pending.set(seq, {
          sentAt,
          resolve: (frame) => {
            clearTimeout(timeout);
            resolve(frame);
          },
          reject: (err) => {
            clearTimeout(timeout);
            reject(err);
          },
        });
        this.ws!.send(frameBytes);
      });
    }

    // Loopback binary dispatch
    const respBytes = this.simulator.dispatch(frameBytes);
    const respFrame = parseAndValidateFrame(respBytes);
    const rtt = Math.max(0.08, performance.now() - sentAt + 0.14);
    this.metrics.totalFramesRx++;
    this.metrics.totalBytesTransferred += respBytes.byteLength;
    this.metrics.lastFrameBytes = respBytes.byteLength;
    this.metrics.lastRttMs = rtt;
    if (
      respFrame.compressedBytes !== undefined &&
      respFrame.uncompressedBytes !== undefined &&
      respFrame.uncompressedBytes > respFrame.compressedBytes
    ) {
      this.metrics.compressionBytesSaved += respFrame.uncompressedBytes - respFrame.compressedBytes;
    }
    this.pushWireLog('RX', respFrame, rtt);
    this.emitState();
    return respFrame;
  }

  private allocFid(): number {
    return this.nextFid++;
  }

  private nextSeq(): bigint {
    this.seq += 1n;
    return this.seq;
  }

  /**
   * Pipelined single-RTT `Walk + Stat + Clunk` compound SXP frame returning 64-byte `NodeStat`.
   */
  async statPath(
    path: string,
    pkuDomainOverride?: number,
  ): Promise<{
    status: Status;
    stat?: NodeStat;
    frameBytes: number;
    rttMs: number;
  }> {
    const fid = this.allocFid();
    const seq = this.nextSeq();
    const pku = pkuDomainOverride ?? this.metrics.pkuDomain;
    const cleanRel = path.replace(/^\/+/, '');

    const reqBytes = new FrameBuilder(this.metrics.sessionId, seq, pku, FrameFlags.PKU_HANDOFF)
      .pushOp(Opcode.Walk, 0, Status.Ok, encodeWalkBody(fid, cleanRel))
      .pushOp(Opcode.Stat, fid, Status.Ok)
      .pushOp(Opcode.Clunk, fid, Status.Ok)
      .finish();

    const t0 = performance.now();
    const resp = await this.sendFrame(reqBytes, seq, 3);
    const rttMs = Math.max(0.08, performance.now() - t0);

    const walkOp = resp.ops[0];
    const statOp = resp.ops[1];
    const walkStatus = walkOp ? walkOp.header.status : Status.Internal;
    const statStatus = statOp ? statOp.header.status : walkStatus;
    const status = walkStatus !== Status.Ok ? walkStatus : statStatus;

    let stat: NodeStat | undefined;
    if (status === Status.Ok && statOp && statOp.body.byteLength >= NODE_STAT_LEN) {
      stat = decodeNodeStat(statOp.body);
    }

    return {
      status,
      stat,
      frameBytes: resp.rawBytes.byteLength,
      rttMs,
    };
  }

  /**
   * Pipelined single-RTT `Walk + Read + Clunk` compound SXP frame with
   * BLAKE3 ETag conditional read (`Status.NotModified`) caching.
   */
  async readPath(
    path: string,
    maxLen = 262144,
    pkuDomainOverride?: number,
  ): Promise<{
    status: Status;
    data: Uint8Array;
    frameBytes: number;
    rttMs: number;
    walkStatus: Status;
  }> {
    const fid = this.allocFid();
    const seq = this.nextSeq();
    const pku = pkuDomainOverride ?? this.metrics.pkuDomain;
    const cleanRel = path.replace(/^\/+/, '');
    const cacheKey = `/${cleanRel}`;
    const cached = pkuDomainOverride === undefined ? this.readCache.get(cacheKey) : undefined;
    const readBody = cached
      ? encodeCondReadBody(0, maxLen, cached.etag)
      : encodeReadBody(0, maxLen);

    const reqBytes = new FrameBuilder(this.metrics.sessionId, seq, pku, FrameFlags.PKU_HANDOFF)
      .pushOp(Opcode.Walk, 0, Status.Ok, encodeWalkBody(fid, cleanRel))
      .pushOp(Opcode.Read, fid, Status.Ok, readBody)
      .pushOp(Opcode.Clunk, fid, Status.Ok)
      .finish();

    const t0 = performance.now();
    const resp = await this.sendFrame(reqBytes, seq, 3);
    const rttMs = Math.max(0.08, performance.now() - t0);

    const walkOp = resp.ops[0];
    const readOp = resp.ops[1];
    const walkStatus = walkOp ? walkOp.header.status : Status.Internal;
    const readStatus = readOp ? readOp.header.status : walkStatus;

    if (walkStatus === Status.Ok && readStatus === Status.NotModified && cached) {
      this.metrics.cacheHits++;
      this.emitState();
      return {
        status: Status.Ok,
        walkStatus,
        data: cached.data,
        frameBytes: resp.rawBytes.byteLength,
        rttMs,
      };
    }

    if (walkStatus === Status.Ok && readStatus === Status.Ok && readOp) {
      this.readCache.set(cacheKey, {
        etag: blake3(readOp.body),
        data: readOp.body.slice(),
      });
      return {
        status: Status.Ok,
        walkStatus,
        data: readOp.body,
        frameBytes: resp.rawBytes.byteLength,
        rttMs,
      };
    }

    return {
      status: walkStatus !== Status.Ok ? walkStatus : readStatus,
      walkStatus,
      data: new Uint8Array(0),
      frameBytes: resp.rawBytes.byteLength,
      rttMs,
    };
  }

  /**
   * Pipelined single-RTT `Walk + Write + Clunk` compound SXP frame.
   */
  async writePath(
    path: string,
    payload: Uint8Array | string,
    pkuDomainOverride?: number,
  ): Promise<{ status: Status; written: number; frameBytes: number }> {
    const fid = this.allocFid();
    const seq = this.nextSeq();
    const pku = pkuDomainOverride ?? this.metrics.pkuDomain;
    const cleanRel = path.replace(/^\/+/, '');
    const body = typeof payload === 'string' ? utf8Encode(payload) : payload;

    const reqBytes = new FrameBuilder(this.metrics.sessionId, seq, pku, FrameFlags.PKU_HANDOFF)
      .pushOp(Opcode.Walk, 0, Status.Ok, encodeWalkBody(fid, cleanRel))
      .pushOp(Opcode.Write, fid, Status.Ok, body)
      .pushOp(Opcode.Clunk, fid, Status.Ok)
      .finish();

    const resp = await this.sendFrame(reqBytes, seq, 3);
    const walkOp = resp.ops[0];
    const writeOp = resp.ops[1];
    const status = walkOp && walkOp.header.status !== Status.Ok
      ? walkOp.header.status
      : (writeOp?.header.status ?? Status.Internal);

    return {
      status,
      written: writeOp && writeOp.header.status === Status.Ok ? decodeWriteResponse(writeOp.body) : 0,
      frameBytes: resp.rawBytes.byteLength,
    };
  }

  /**
   * Subscribe to a `live://` stream path via `StreamSub`.
   * Returns an unsubscribe function that sends `Clunk` to cancel the server push.
   */
  async subscribeStream(
    liveUriOrPath: string,
    onData: StreamCallback,
  ): Promise<() => void> {
    const nsPath = liveUriToNamespacePath(liveUriOrPath);
    const fid = this.allocFid();
    const seq = this.nextSeq();

    this.streamListeners.set(fid, onData);
    this.streamPaths.set(nsPath, fid);

    const reqBytes = new FrameBuilder(
      this.metrics.sessionId,
      seq,
      this.metrics.pkuDomain,
      FrameFlags.PKU_HANDOFF,
    )
      .pushOp(Opcode.StreamSub, fid, Status.Ok, encodeStreamSubBody(nsPath))
      .finish();

    const resp = await this.sendFrame(reqBytes, seq, 1);
    const op = resp.ops[0];
    if (op && op.header.status === Status.Ok && op.body.byteLength > 0) {
      onData(op.body);
    }

    return () => {
      this.streamListeners.delete(fid);
      if (this.streamPaths.get(nsPath) === fid) {
        this.streamPaths.delete(nsPath);
      }
      const clunkSeq = this.nextSeq();
      const clunkBytes = new FrameBuilder(
        this.metrics.sessionId,
        clunkSeq,
        this.metrics.pkuDomain,
        FrameFlags.PKU_HANDOFF,
      )
        .pushOp(Opcode.Clunk, fid, Status.Ok)
        .finish();
      void this.sendFrame(clunkBytes, clunkSeq, 1).catch(() => {});
    };
  }

  /**
   * Fetch and cryptographically verify a `hash://blake3:<hex>` blob via `HashFetch` -> `HashChunk`.
   */
  async fetchHashBlob(digestHex: string): Promise<{
    status: Status;
    data: Uint8Array;
    verified: boolean;
    computedHex: string;
    chunksFetched: number;
  }> {
    const digest = hexToBytes(digestHex);
    if (!digest || digest.byteLength !== 32) {
      return {
        status: Status.InvalidFrame,
        data: new Uint8Array(0),
        verified: false,
        computedHex: '',
        chunksFetched: 0,
      };
    }

    const chunks: Uint8Array[] = [];
    let chunkIndex = 0;
    let totalChunks = 1;

    while (chunkIndex < totalChunks) {
      const seq = this.nextSeq();
      const reqBytes = new FrameBuilder(
        this.metrics.sessionId,
        seq,
        this.metrics.pkuDomain,
        FrameFlags.PKU_HANDOFF,
      )
        .pushOp(Opcode.HashFetch, 0, Status.Ok, encodeHashFetchBody(digest, chunkIndex))
        .finish();

      const resp = await this.sendFrame(reqBytes, seq, 1);
      const op = resp.ops[0];
      if (!op || op.header.status !== Status.Ok) {
        // If a remote gateway doesn't hold a locally-pinned/builtin blob (e.g. during
        // connecting -> gateway handoff), fall back to the local simulator blob store.
        if (this.mode === 'gateway' && chunkIndex === 0) {
          const simResp = parseAndValidateFrame(this.simulator.dispatch(reqBytes));
          const simOp = simResp.ops[0];
          if (simOp && simOp.header.status === Status.Ok) {
            const simChunk = decodeHashChunkBody(simOp.body);
            const simTotal = Math.max(1, simChunk.totalChunks);
            const simChunks: Uint8Array[] = [simChunk.data];
            for (let idx = 1; idx < simTotal; idx++) {
              const nextReq = new FrameBuilder(
                this.metrics.sessionId,
                this.nextSeq(),
                this.metrics.pkuDomain,
                FrameFlags.PKU_HANDOFF,
              )
                .pushOp(Opcode.HashFetch, 0, Status.Ok, encodeHashFetchBody(digest, idx))
                .finish();
              const nextOp = parseAndValidateFrame(this.simulator.dispatch(nextReq)).ops[0];
              if (nextOp && nextOp.header.status === Status.Ok) {
                simChunks.push(decodeHashChunkBody(nextOp.body).data);
              }
            }
            const simLen = simChunks.reduce((acc, c) => acc + c.byteLength, 0);
            const simMerged = new Uint8Array(simLen);
            let simOff = 0;
            for (const c of simChunks) {
              simMerged.set(c, simOff);
              simOff += c.byteLength;
            }
            const simHex = blake3Hex(simMerged);
            return {
              status: Status.Ok,
              data: simMerged,
              verified: simHex === digestHex.toLowerCase(),
              computedHex: simHex,
              chunksFetched: simChunks.length,
            };
          }
        }
        return {
          status: op?.header.status ?? Status.NotFound,
          data: new Uint8Array(0),
          verified: false,
          computedHex: '',
          chunksFetched: chunks.length,
        };
      }
      const chunk = decodeHashChunkBody(op.body);
      totalChunks = Math.max(1, chunk.totalChunks);
      chunks.push(chunk.data);
      chunkIndex++;
    }

    const totalLen = chunks.reduce((acc, c) => acc + c.byteLength, 0);
    const merged = new Uint8Array(totalLen);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }

    const computedHex = blake3Hex(merged);
    return {
      status: Status.Ok,
      data: merged,
      verified: computedHex === digestHex.toLowerCase(),
      computedHex,
      chunksFetched: chunks.length,
    };
  }

  /**
   * Bind a 208-byte `CapToken` to the active SXP session via `Opcode.Attach`.
   * Sends a real `SXP9` Attach frame to `lugosid` when connected (or dispatches
   * through the loopback simulator) and logs the frame in the Wire Inspector.
   */
  async attachCap(cap: CapToken): Promise<{ status: Status; pkuDomain?: number }> {
    const seq = this.nextSeq();
    const tokenBytes = encodeAttachBody(encodeCapToken(cap));
    const reqBytes = new FrameBuilder(
      this.metrics.sessionId,
      seq,
      cap.pkuDomain,
      FrameFlags.PKU_HANDOFF,
    )
      .pushOp(Opcode.Attach, 0, Status.Ok, tokenBytes)
      .finish();

    const resp = await this.sendFrame(reqBytes, seq, 1);
    const op = resp.ops[0];
    if (!op || op.header.status !== Status.Ok) {
      return { status: op?.header.status ?? Status.Internal };
    }

    const pkuDomain = decodeAttachResponse(op.body) ?? cap.pkuDomain;
    this.simulator.setActiveCap(cap);
    this.metrics.pkuDomain = pkuDomain;
    this.emitState();
    return { status: Status.Ok, pkuDomain };
  }

  /**
   * Request a monotonically attenuated child `CapToken` via `Opcode.CapGrant`.
   * On a live `lugosid` gateway this returns a real Ed25519-signed 208-byte token;
   * in loopback mode it falls back cleanly to the local simulator.
   */
  async requestCapGrant(
    subject: Uint8Array,
    rights: number,
    expiresAt: bigint,
    prefix: string,
  ): Promise<{ status: Status; token?: CapToken }> {
    const seq = this.nextSeq();
    const body = encodeCapGrantBody(subject, rights, expiresAt, prefix);
    const reqBytes = new FrameBuilder(
      this.metrics.sessionId,
      seq,
      this.metrics.pkuDomain,
      FrameFlags.PKU_HANDOFF,
    )
      .pushOp(Opcode.CapGrant, 0, Status.Ok, body)
      .finish();

    const resp = await this.sendFrame(reqBytes, seq, 1);
    const op = resp.ops[0];
    if (!op || op.header.status !== Status.Ok) {
      return { status: op?.header.status ?? Status.Internal };
    }

    try {
      const token = decodeCapToken(op.body);
      return { status: Status.Ok, token };
    } catch {
      return { status: Status.InvalidFrame };
    }
  }

  /**
   * Stream a blob to the live `lugosid` gateway in 64 KiB `Opcode.HashPut` chunks.
   */
  private async uploadBlobViaHashPut(data: Uint8Array): Promise<Status> {
    const digest = blake3(data);
    const totalChunks = Math.max(1, Math.ceil(data.byteLength / CHUNK_SIZE));
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
      const start = chunkIndex * CHUNK_SIZE;
      const slice = data.subarray(start, Math.min(start + CHUNK_SIZE, data.byteLength));
      const seq = this.nextSeq();
      const reqBytes = new FrameBuilder(
        this.metrics.sessionId,
        seq,
        this.metrics.pkuDomain,
        FrameFlags.PKU_HANDOFF,
      )
        .pushOp(
          Opcode.HashPut,
          0,
          Status.Ok,
          encodeHashPutBody(digest, chunkIndex, totalChunks, slice),
        )
        .finish();

      const resp = await this.sendFrame(reqBytes, seq, 1);
      const op = resp.ops[0];
      if (!op || op.header.status !== Status.Ok) {
        return op?.header.status ?? Status.Internal;
      }
    }
    return Status.Ok;
  }

  /**
   * Pin a content-addressed blob locally (BLAKE3-256) and, when connected to a live
   * `lugosid` gateway, stream it in 64 KiB `Opcode.HashPut` chunks into `lugosid`'s
   * `DiskBlobStore`.
   */
  async pinSwarmBlob(
    name: string,
    data: Uint8Array,
    mime?: string,
  ): Promise<SwarmBlobMeta & { gatewayStatus?: Status }> {
    const meta = this.simulator.pinBlob(name, data, mime);
    let gatewayStatus: Status | undefined;
    if (this.mode === 'gateway') {
      try {
        gatewayStatus = await this.uploadBlobViaHashPut(data);
      } catch {
        gatewayStatus = Status.Internal;
      }
    }
    this.emitState();
    return { ...meta, gatewayStatus };
  }

  pinLocalBlob(name: string, data: Uint8Array, mime?: string): SwarmBlobMeta {
    const meta = this.simulator.pinBlob(name, data, mime);
    if (this.mode === 'gateway') {
      void this.uploadBlobViaHashPut(data).catch(() => {});
    }
    this.emitState();
    return meta;
  }

  listSwarmBlobs(): SwarmBlobMeta[] {
    return this.simulator.listBlobs();
  }

  listNamespacePaths(): string[] {
    return this.simulator.listPaths();
  }
}

/** Map a `live://<node>/<path>` URI into the mounted Plan 9 namespace path. */
export function liveUriToNamespacePath(uriOrPath: string): string {
  if (uriOrPath.startsWith('live://')) {
    const rest = uriOrPath.slice('live://'.length);
    const slash = rest.indexOf('/');
    const node = slash === -1 ? rest : rest.slice(0, slash);
    const path = slash === -1 ? '/' : rest.slice(slash);
    if (node === 'local' || node === 'xirtus.dev') return path;
    return `/net/${node}${path}`;
  }
  return uriOrPath.startsWith('/') ? uriOrPath : `/${uriOrPath}`;
}

/** Map an `xp://<node>[/<app>]` (or `x9://`, `x://`, `sex://`) URI to its `/[<app>/]ui/index` namespace path. */
export function xpNodeToUiPath(node: string, path = '/'): string {
  const cleanPath = path.replace(/^\/+|\/+$/g, '');
  const suffix = cleanPath ? `/${cleanPath}/ui/index` : '/ui/index';
  if (node === 'local' || node === 'xirtus.dev') return suffix;
  return `/net/${node}${suffix}`;
}

/** Backwards-compatible alias for `xpNodeToUiPath`. */
export const sexNodeToUiPath = xpNodeToUiPath;
