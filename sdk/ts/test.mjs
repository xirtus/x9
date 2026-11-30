import test from "node:test";
import assert from "node:assert/strict";

import {
  FRAME_HEADER_LEN,
  NODE_STAT_LEN,
  OP_HEADER_LEN,
  SXP_MAGIC,
  SXP_VERSION,
  Flags,
  Opcode,
  Status,
  MimeType,
  NodeMode,
  WireError,
  align8,
  compressBlock,
  decompressBlock,
  encodeWalkReq,
  encodeReadReq,
  encodeCondReadReq,
  decodeNodeStat,
  encodeNodeStat,
  FrameBuilder,
  parseFrame,
  parseX9Uri,
  X9WsClient,
} from "./src/index.mjs";

test("compound frame roundtrip and 8-byte alignment", () => {
  const walkBody = encodeWalkReq(2, "gpu0/temp");
  const readBody = encodeReadReq(0, 4096);

  const raw = new FrameBuilder({
    sessionId: 0xcafebabe12345678n,
    seq: 42n,
    pkuDomain: 3,
    flags: Flags.PKU_HANDOFF,
  })
    .pushOp(Opcode.Walk, 0, walkBody)
    .pushOp(Opcode.Read, 2, readBody)
    .pushOp(Opcode.Clunk, 2)
    .build();

  const expectedPayloadLen =
    OP_HEADER_LEN +
    align8(walkBody.length) +
    OP_HEADER_LEN +
    align8(readBody.length) +
    OP_HEADER_LEN;
  assert.equal(raw.length, FRAME_HEADER_LEN + expectedPayloadLen);
  assert.equal(new TextDecoder().decode(raw.subarray(0, 4)), "SXP9");

  const frame = parseFrame(raw);
  assert.equal(frame.header.magic, SXP_MAGIC);
  assert.equal(frame.header.version, SXP_VERSION);
  assert.equal(frame.header.sessionId, 0xcafebabe12345678n);
  assert.equal(frame.header.seq, 42n);
  assert.equal(frame.header.pkuDomain, 3);
  assert.equal(frame.header.opCount, 3);
  assert.notEqual(frame.header.flags & Flags.COMPOUND, 0);
  assert.notEqual(frame.header.flags & Flags.PKU_HANDOFF, 0);

  assert.equal(frame.ops.length, 3);
  assert.equal(frame.ops[0].opcode, Opcode.Walk);
  assert.equal(frame.ops[0].fid, 0);
  assert.deepEqual(frame.ops[0].body, walkBody);

  assert.equal(frame.ops[1].opcode, Opcode.Read);
  assert.equal(frame.ops[1].fid, 2);
  assert.deepEqual(frame.ops[1].body, readBody);

  assert.equal(frame.ops[2].opcode, Opcode.Clunk);
  assert.equal(frame.ops[2].fid, 2);
  assert.equal(frame.ops[2].body.length, 0);
});

test("parseFrame rejects bad magic and truncated payloads", () => {
  const raw = new FrameBuilder({ sessionId: 1n, seq: 1n })
    .pushOp(Opcode.Read, 1, "hello")
    .build();

  assert.throws(() => parseFrame(raw.subarray(0, raw.length - 4)), WireError);

  const corrupted = new Uint8Array(raw);
  corrupted[0] ^= 0xff;
  assert.throws(() => parseFrame(corrupted), WireError);
});

test("LZ4-style decompressBlock supports overlapping RLE copies and compressed frames", () => {
  // Hand-crafted overlapping RLE block: 300 copies of 'A' (0x41) with offset = 1
  // match_len = 299 = 4 + 15 + 255 + 25
  const rleBlock = new Uint8Array([
    300 & 0xff,
    (300 >>> 8) & 0xff,
    0,
    0,
    0x1f,
    0x41,
    1,
    0,
    255,
    25,
  ]);
  const out = decompressBlock(rleBlock);
  assert.equal(out.length, 300);
  assert.equal(new TextDecoder().decode(out), "A".repeat(300));

  // Pattern repeat with offset = 3 ("XYZ" * 40 = 120 bytes)
  const patBlock = new Uint8Array([
    120, 0, 0, 0,
    0x3f,
    0x58, 0x59, 0x5a,
    3, 0,
    98,
  ]);
  assert.equal(new TextDecoder().decode(decompressBlock(patBlock)), "XYZ".repeat(40));

  // Compress + decompress roundtrip and FLAG_COMPRESSED frame parsing
  const payload = new TextEncoder().encode(
    '{"gpu0":{"temp_c":64.2,"util":98}} '.repeat(25) + "END"
  );
  const compressed = compressBlock(payload);
  assert.ok(compressed.length < payload.length);
  assert.deepEqual(decompressBlock(compressed), payload);

  const compressedFrame = new FrameBuilder({ sessionId: 99n, seq: 7n })
    .pushOp(Opcode.Read, 2, payload)
    .pushOp(Opcode.Clunk, 2)
    .build({ compress: true });

  const parsed = parseFrame(compressedFrame);
  assert.equal(parsed.header.isCompressed, true);
  assert.notEqual(parsed.header.flags & Flags.COMPRESSED, 0);
  assert.equal(parsed.ops.length, 2);
  assert.deepEqual(parsed.ops[0].body, payload);
  assert.equal(parsed.ops[1].opcode, Opcode.Clunk);
});

test("64-byte NodeStat encode and decode", () => {
  const etagHex = "7e".repeat(32);
  const raw = encodeNodeStat({
    size: 1048576n,
    mtime: 1750000000n,
    etagHex,
    mime: MimeType.Sxui,
    mode: NodeMode.READABLE | NodeMode.STREAMABLE,
  });
  assert.equal(raw.length, NODE_STAT_LEN);

  const stat = decodeNodeStat(raw);
  assert.equal(stat.size, 1048576n);
  assert.equal(stat.mtime, 1750000000n);
  assert.equal(stat.etagHex, etagHex);
  assert.equal(stat.mime, MimeType.Sxui);
  assert.equal(stat.mimeType, "application/vnd.sxp.ui");
  assert.equal(stat.mode, NodeMode.READABLE | NodeMode.STREAMABLE);

  assert.throws(() => decodeNodeStat(raw.subarray(0, 63)), WireError);

  const cond = encodeCondReadReq(etagHex, 512, 8192);
  assert.equal(cond.length, 40);
});

test("hybrid URI parser supports all X9 schemes and rejects invalid URIs", () => {
  for (const scheme of ["x9", "xp", "x", "sex", "live"]) {
    const parsed = parseX9Uri(`${scheme}://beau-5090/gpu0/temp?unit=c#live`);
    assert.equal(parsed.scheme, scheme);
    assert.equal(parsed.authority, "beau-5090");
    assert.equal(parsed.path, "/gpu0/temp");
    assert.equal(parsed.query, "unit=c");
    assert.equal(parsed.fragment, "live");
    assert.equal(parsed.isLive, scheme === "live");
  }

  const digest = "a1b2c3d4".repeat(8);
  const h = parseX9Uri(`hash://blake3:${digest.toUpperCase()}`);
  assert.equal(h.isHash, true);
  assert.equal(h.digestHex, digest);

  const c = parseX9Uri("cap://ed25519:deadbeef/cafebabe1234");
  assert.equal(c.isCap, true);
  assert.equal(c.capIssuer, "ed25519:deadbeef");
  assert.equal(c.capToken, "cafebabe1234");

  for (const bad of [
    "http://example.com/foo",
    "hash://sha256:" + "aa".repeat(32),
    "hash://blake3:tooshort",
    "x9:///missing-host",
    "cap://issuer/",
    "not-a-uri",
  ]) {
    assert.throws(() => parseX9Uri(bad), `expected error for ${bad}`);
  }
});

test("X9WsClient pipelines Walk + Read/Stat/Write + Clunk in a single frame", async () => {
  const sentFrames = [];
  const written = new Map();
  const sampleStat = encodeNodeStat({
    size: 17n,
    mtime: 1750000123n,
    etagHex: "cd".repeat(32),
    mime: MimeType.Json,
    mode: NodeMode.READABLE | NodeMode.WRITABLE,
  });

  class MockWebSocket extends EventTarget {
    constructor(url) {
      super();
      this.url = url;
      this.binaryType = "arraybuffer";
      this.readyState = 0;
      queueMicrotask(() => {
        this.readyState = 1;
        this.dispatchEvent(new Event("open"));
      });
    }

    send(data) {
      const req = parseFrame(data);
      sentFrames.push(req);
      assert.equal(req.ops.length, 3);
      assert.equal(req.ops[0].opcode, Opcode.Walk);
      assert.equal(req.ops[2].opcode, Opcode.Clunk);

      const fid = new DataView(
        req.ops[0].body.buffer,
        req.ops[0].body.byteOffset,
        4
      ).getUint32(0, true);
      const path = new TextDecoder().decode(req.ops[0].body.subarray(4));
      const midOp = req.ops[1];

      const builder = new FrameBuilder({
        sessionId: req.header.sessionId,
        seq: req.header.seq,
        flags: Flags.RESPONSE,
      }).pushOp(Opcode.Walk, fid, new Uint8Array(0), Status.Ok);

      if (midOp.opcode === Opcode.Read) {
        const body = written.get(path) ?? new TextEncoder().encode('{"ok":true}');
        builder.pushOp(Opcode.Read, fid, body, Status.Ok);
      } else if (midOp.opcode === Opcode.Stat) {
        builder.pushOp(Opcode.Stat, fid, sampleStat, Status.Ok);
      } else if (midOp.opcode === Opcode.Write) {
        written.set(path, midOp.body);
        builder.pushOp(Opcode.Write, fid, new Uint8Array(0), Status.Ok);
      }
      builder.pushOp(Opcode.Clunk, fid, new Uint8Array(0), Status.Ok);

      const respBytes = builder.build();
      queueMicrotask(() => {
        this.dispatchEvent(
          new MessageEvent("message", { data: respBytes.buffer })
        );
      });
    }

    close() {
      this.readyState = 3;
      this.dispatchEvent(new Event("close"));
    }
  }

  const client = new X9WsClient("ws://127.0.0.1:7979", {
    WebSocketImpl: MockWebSocket,
  });
  await client.connect();

  await client.writePath("/notes/hello", "hello x9!");
  const text = await client.readText("/notes/hello");
  assert.equal(text, "hello x9!");

  const stat = await client.statPath("/notes/hello");
  assert.equal(stat.size, 17n);
  assert.equal(stat.etagHex, "cd".repeat(32));
  assert.equal(stat.mimeType, "application/json");

  assert.equal(sentFrames.length, 3);
  client.close();
});
