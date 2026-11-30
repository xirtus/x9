"""Comprehensive unittest suite for the pure-Python X9 SDK."""

from __future__ import annotations

import http.server
import struct
import threading
import unittest
from typing import Optional

from x9 import (
    FLAG_COMPOUND,
    FLAG_COMPRESSED,
    FLAG_PKU_HANDOFF,
    FRAME_HEADER_LEN,
    NODE_STAT_LEN,
    OP_HEADER_LEN,
    SXP_MAGIC,
    SXP_VERSION,
    FrameBuilder,
    MimeType,
    NodeMode,
    NodeStat,
    Opcode,
    Status,
    WireError,
    X9BridgeClient,
    align8,
    compress_block,
    decode_node_stat,
    decompress_block,
    encode_cond_read_req,
    encode_read_req,
    encode_walk_req,
    parse_frame,
    parse_x9_uri,
)


class TestWireFraming(unittest.TestCase):
    def test_compound_frame_roundtrip_and_alignment(self) -> None:
        walk_body = encode_walk_req(2, "gpu0/temp")
        read_body = encode_read_req(0, 4096)

        raw = (
            FrameBuilder(
                session_id=0xCAFE_BABE_1234_5678,
                seq=42,
                pku_domain=3,
                flags=FLAG_PKU_HANDOFF,
            )
            .push_op(Opcode.WALK, 0, walk_body)
            .push_op(Opcode.READ, 2, read_body)
            .push_op(Opcode.CLUNK, 2, b"")
            .build()
        )

        # Verify exact 32B header + 8-byte aligned payload layout
        expected_payload_len = (
            OP_HEADER_LEN
            + align8(len(walk_body))
            + OP_HEADER_LEN
            + align8(len(read_body))
            + OP_HEADER_LEN
            + 0
        )
        self.assertEqual(len(raw), FRAME_HEADER_LEN + expected_payload_len)
        self.assertEqual(raw[:4], b"SXP9")

        frame = parse_frame(raw)
        self.assertEqual(frame.header.magic, SXP_MAGIC)
        self.assertEqual(frame.header.version, SXP_VERSION)
        self.assertEqual(frame.header.session_id, 0xCAFE_BABE_1234_5678)
        self.assertEqual(frame.header.seq, 42)
        self.assertEqual(frame.header.pku_domain, 3)
        self.assertEqual(frame.header.op_count, 3)
        self.assertTrue(frame.header.flags & FLAG_COMPOUND)
        self.assertTrue(frame.header.flags & FLAG_PKU_HANDOFF)

        self.assertEqual(len(frame.ops), 3)
        self.assertEqual(frame.ops[0].opcode, Opcode.WALK)
        self.assertEqual(frame.ops[0].fid, 0)
        self.assertEqual(frame.ops[0].status, Status.OK)
        self.assertEqual(frame.ops[0].body, walk_body)

        self.assertEqual(frame.ops[1].opcode, Opcode.READ)
        self.assertEqual(frame.ops[1].fid, 2)
        self.assertEqual(frame.ops[1].body, read_body)

        self.assertEqual(frame.ops[2].opcode, Opcode.CLUNK)
        self.assertEqual(frame.ops[2].fid, 2)
        self.assertEqual(frame.ops[2].body, b"")

    def test_rejects_bad_magic_and_truncation(self) -> None:
        raw = FrameBuilder(session_id=1, seq=1).push_op(Opcode.READ, 1, b"hello").build()

        with self.assertRaises(WireError):
            parse_frame(raw[:-4])

        corrupted = bytearray(raw)
        corrupted[0] ^= 0xFF
        with self.assertRaises(WireError):
            parse_frame(bytes(corrupted))

    def test_cond_read_req_encoding(self) -> None:
        digest = "ab" * 32
        encoded = encode_cond_read_req(digest, offset=512, max_len=8192)
        self.assertEqual(len(encoded), 40)
        offset, max_len = struct.unpack_from("<II", encoded, 0)
        self.assertEqual(offset, 512)
        self.assertEqual(max_len, 8192)
        self.assertEqual(encoded[8:].hex(), digest)


class TestCompression(unittest.TestCase):
    def test_decompress_overlapping_rle_handcrafted(self) -> None:
        # Hand-craft an LZ4-style block encoding b"A" * 300 using offset == 1 RLE copy:
        # uncompressed_len = 300 (u32 LE)
        # token: lit_len = 1 (high nibble 1), ml_nibble = 15 (low nibble 15) -> 0x1F
        # literal: b"A"
        # offset: 1 (u16 LE)
        # match_len = 299 -> 4 + 15 + 280 -> ext bytes: 255, 25
        block = (
            struct.pack("<I", 300)
            + bytes([0x1F, ord("A")])
            + struct.pack("<H", 1)
            + bytes([255, 25])
        )
        self.assertEqual(decompress_block(block), b"A" * 300)

    def test_decompress_overlapping_pattern_offset_3(self) -> None:
        # Encode "XYZ" repeated 40 times (120 bytes) with offset = 3
        # literal: "XYZ" (len 3), match_len: 117 -> 4 + 15 + 98
        block = (
            struct.pack("<I", 120)
            + bytes([0x3F])
            + b"XYZ"
            + struct.pack("<H", 3)
            + bytes([98])
        )
        self.assertEqual(decompress_block(block), b"XYZ" * 40)

    def test_compress_decompress_roundtrip_and_compressed_frame(self) -> None:
        payload = (b'{"gpu0":{"temp_c":64.2,"util":98}} ' * 25) + b"END"
        compressed = compress_block(payload)
        self.assertLess(len(compressed), len(payload))
        self.assertEqual(decompress_block(compressed), payload)

        # Empty block roundtrip
        self.assertEqual(decompress_block(compress_block(b"")), b"")

        # Full SXP9 frame with FLAG_COMPRESSED
        raw_compressed = (
            FrameBuilder(session_id=99, seq=7)
            .push_op(Opcode.READ, 2, payload)
            .push_op(Opcode.CLUNK, 2, b"")
            .build(compress=True)
        )
        parsed = parse_frame(raw_compressed)
        self.assertTrue(parsed.header.is_compressed)
        self.assertTrue(parsed.header.flags & FLAG_COMPRESSED)
        self.assertEqual(len(parsed.ops), 2)
        self.assertEqual(parsed.ops[0].body, payload)
        self.assertEqual(parsed.ops[1].opcode, Opcode.CLUNK)

    def test_decompress_rejects_corrupt_input(self) -> None:
        with self.assertRaises(WireError):
            decompress_block(b"\x01\x02")
        # Offset 0 is invalid
        bad_offset = struct.pack("<I", 10) + bytes([0x10, ord("A"), 0, 0])
        with self.assertRaises(WireError):
            decompress_block(bad_offset)


class TestNodeStat(unittest.TestCase):
    def test_64_byte_node_stat_decode_and_encode(self) -> None:
        etag_bytes = bytes([0x7E] * 32)
        raw = struct.pack(
            "<QQ32sHH12s",
            1_048_576,
            1_750_000_000,
            etag_bytes,
            int(MimeType.SXUI),
            int(NodeMode.READABLE | NodeMode.STREAMABLE),
            b"\x00" * 12,
        )
        self.assertEqual(len(raw), NODE_STAT_LEN)

        stat = decode_node_stat(raw)
        self.assertEqual(stat.size, 1_048_576)
        self.assertEqual(stat.mtime, 1_750_000_000)
        self.assertEqual(stat.etag_hex, "7e" * 32)
        self.assertEqual(stat.mime, MimeType.SXUI)
        self.assertEqual(stat.mime_str, "application/vnd.sxp.ui")
        self.assertEqual(stat.mode, NodeMode.READABLE | NodeMode.STREAMABLE)
        self.assertEqual(stat.encode(), raw)

        with self.assertRaises(WireError):
            NodeStat.decode(raw[:63])


class TestHybridUriParser(unittest.TestCase):
    def test_all_supported_schemes(self) -> None:
        for scheme in ("x9", "xp", "x", "sex", "live"):
            parsed = parse_x9_uri(f"{scheme}://beau-5090/gpu0/temp?unit=c#live")
            self.assertEqual(parsed.scheme, scheme)
            self.assertEqual(parsed.authority, "beau-5090")
            self.assertEqual(parsed.path, "/gpu0/temp")
            self.assertEqual(parsed.query, "unit=c")
            self.assertEqual(parsed.fragment, "live")
            self.assertEqual(parsed.is_live, scheme == "live")

        digest = "a1b2c3d4" * 8
        h = parse_x9_uri(f"hash://blake3:{digest.upper()}")
        self.assertTrue(h.is_hash)
        self.assertEqual(h.digest_hex, digest)
        self.assertEqual(h.authority, "blake3")

        c = parse_x9_uri("cap://ed25519:deadbeef/cafebabe1234")
        self.assertTrue(c.is_cap)
        self.assertEqual(c.cap_issuer, "ed25519:deadbeef")
        self.assertEqual(c.cap_token, "cafebabe1234")

    def test_rejects_invalid_uris(self) -> None:
        for bad in (
            "http://example.com/foo",
            "hash://sha256:" + "aa" * 32,
            "hash://blake3:tooshort",
            "x9:///missing-host",
            "cap://issuer/",
            "not-a-uri",
        ):
            with self.assertRaises(ValueError, msg=f"expected failure for {bad}"):
                parse_x9_uri(bad)


class TestX9BridgeClient(unittest.TestCase):
    def test_etag_caching_304_for_path_and_hash(self) -> None:
        digest_hex = "ab" * 32
        state = {
            "telemetry_body": b'{"temp_c":62}',
            "telemetry_etag": '"blake3:' + ("11" * 32) + '"',
            "blob_body": b"immutable-blake3-blob",
            "blob_etag": f'"blake3:{digest_hex}"',
            "requests": [],
        }

        class MockBridgeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                inm: Optional[str] = self.headers.get("If-None-Match")
                state["requests"].append((self.path, inm))

                if self.path == "/telemetry/summary":
                    etag = state["telemetry_etag"]
                    if inm == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    body = state["telemetry_body"]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == f"/hash/{digest_hex}":
                    etag = state["blob_etag"]
                    if inm == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    body = state["blob_body"]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Cache-Control", "public, max-age=31536000, immutable")
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockBridgeHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            client = X9BridgeClient(base_url=f"http://127.0.0.1:{port}")

            # 1. First GET /telemetry/summary -> 200 OK
            r1 = client.get("/telemetry/summary")
            self.assertEqual(r1.status, 200)
            self.assertFalse(r1.from_cache)
            self.assertEqual(r1.json(), {"temp_c": 62})
            self.assertEqual(r1.etag, state["telemetry_etag"])

            # 2. Second GET /telemetry/summary -> sends If-None-Match -> 304 cached
            r2 = client.get("/telemetry/summary")
            self.assertEqual(r2.status, 304)
            self.assertTrue(r2.from_cache)
            self.assertEqual(r2.json(), {"temp_c": 62})

            # 3. Mutate server state + ETag -> 200 OK with fresh body
            state["telemetry_body"] = b'{"temp_c":68}'
            state["telemetry_etag"] = '"blake3:' + ("22" * 32) + '"'
            r3 = client.get("/telemetry/summary")
            self.assertEqual(r3.status, 200)
            self.assertFalse(r3.from_cache)
            self.assertEqual(r3.json(), {"temp_c": 68})

            # 4. get_hash -> 200 OK then 304 Not Modified
            h1 = client.get_hash(f"hash://blake3:{digest_hex}")
            self.assertEqual(h1.status, 200)
            self.assertFalse(h1.from_cache)
            self.assertEqual(h1.data, b"immutable-blake3-blob")

            h2 = client.get_hash(digest_hex)
            self.assertEqual(h2.status, 304)
            self.assertTrue(h2.from_cache)
            self.assertEqual(h2.data, b"immutable-blake3-blob")

            # Verify exact If-None-Match progression
            self.assertEqual(state["requests"][0], ("/telemetry/summary", None))
            self.assertEqual(
                state["requests"][1][1], '"blake3:' + ("11" * 32) + '"'
            )
            self.assertEqual(state["requests"][3], (f"/hash/{digest_hex}", None))
            self.assertEqual(state["requests"][4], (f"/hash/{digest_hex}", f'"blake3:{digest_hex}"'))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
