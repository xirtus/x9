"""Pure-Python SDK for the X9 (SXP9) binary wire protocol and HTTP bridge.

Zero third-party dependencies. Compatible with Python 3.9+.
"""

from __future__ import annotations

import json
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Dict, List, Optional, Tuple, Union

# ---------------------------------------------------------------------------
# Wire constants (byte-for-byte identical to crates/sxp-wire/src/lib.rs)
# ---------------------------------------------------------------------------

SXP_MAGIC_BYTES: bytes = b"SXP9"
SXP_MAGIC: int = int.from_bytes(SXP_MAGIC_BYTES, "little")  # 0x39505853
SXP_VERSION: int = 1

FRAME_HEADER_LEN: int = 32
OP_HEADER_LEN: int = 16
NODE_STAT_LEN: int = 64

_FRAME_HEADER_STRUCT = struct.Struct("<IBBHIIQQ")
_OP_HEADER_STRUCT = struct.Struct("<BBHIII")
_NODE_STAT_STRUCT = struct.Struct("<QQ32sHH12s")

assert _FRAME_HEADER_STRUCT.size == FRAME_HEADER_LEN
assert _OP_HEADER_STRUCT.size == OP_HEADER_LEN
assert _NODE_STAT_STRUCT.size == NODE_STAT_LEN

FLAG_COMPOUND: int = 0x01
FLAG_RESPONSE: int = 0x02
FLAG_PKU_HANDOFF: int = 0x04
FLAG_STREAM_PUSH: int = 0x08
FLAG_ENCRYPTED: int = 0x10
FLAG_COMPRESSED: int = 0x20


class FrameFlags(IntFlag):
    NONE = 0x00
    COMPOUND = FLAG_COMPOUND
    RESPONSE = FLAG_RESPONSE
    PKU_HANDOFF = FLAG_PKU_HANDOFF
    STREAM_PUSH = FLAG_STREAM_PUSH
    ENCRYPTED = FLAG_ENCRYPTED
    COMPRESSED = FLAG_COMPRESSED


class Opcode(IntEnum):
    ATTACH = 0x01
    WALK = 0x02
    MOUNT = 0x03
    READ = 0x04
    WRITE = 0x05
    STREAM_SUB = 0x06
    STREAM_DATA = 0x07
    CAP_GRANT = 0x08
    HASH_FETCH = 0x09
    HASH_CHUNK = 0x0A
    CLUNK = 0x0B
    STAT = 0x0C
    HASH_PUT = 0x0D
    ERROR = 0xFF


_VALID_OPCODES = frozenset(int(op) for op in Opcode)


class Status(IntEnum):
    OK = 0
    NOT_FOUND = 1
    PERMISSION_DENIED = 2
    INVALID_FID = 3
    INVALID_FRAME = 4
    CAP_EXPIRED = 5
    PKU_VIOLATION = 6
    BUSY = 7
    UNSUPPORTED = 8
    NOT_MODIFIED = 9
    REVOKED = 10
    INTERNAL = 255

    @classmethod
    def from_u16(cls, value: int) -> "Status":
        try:
            return cls(value)
        except ValueError:
            return cls.INTERNAL


class MimeType(IntEnum):
    UNKNOWN = 0
    OCTET_STREAM = 1
    UTF8 = 2
    SXUI = 3
    WASM = 4
    PNG = 5
    WEBP = 6
    MP4 = 7
    AUDIO = 8
    JSON = 9
    MARKDOWN = 10

    @classmethod
    def from_u16(cls, value: int) -> "MimeType":
        try:
            return cls(value)
        except ValueError:
            return cls.UNKNOWN

    def as_str(self) -> str:
        return _MIME_STRINGS.get(self, "application/octet-stream")


_MIME_STRINGS: Dict[MimeType, str] = {
    MimeType.UNKNOWN: "application/octet-stream",
    MimeType.OCTET_STREAM: "application/octet-stream",
    MimeType.UTF8: "text/plain; charset=utf-8",
    MimeType.SXUI: "application/vnd.sxp.ui",
    MimeType.WASM: "application/wasm",
    MimeType.PNG: "image/png",
    MimeType.WEBP: "image/webp",
    MimeType.MP4: "video/mp4",
    MimeType.AUDIO: "audio/mpeg",
    MimeType.JSON: "application/json",
    MimeType.MARKDOWN: "text/markdown",
}


class NodeMode(IntFlag):
    READABLE = 0x01
    WRITABLE = 0x02
    STREAMABLE = 0x04
    IMMUTABLE = 0x08


class WireError(ValueError):
    """Raised when an SXP9 frame, payload, or compressed block is malformed."""


def align8(length: int) -> int:
    """Round ``length`` up to the next 8-byte alignment boundary."""
    return (length + 7) & ~7


# ---------------------------------------------------------------------------
# LZ4-style block compression / decompression (exact match to sxp_wire::compress)
# ---------------------------------------------------------------------------

_HASH_LOG = 10
_HASH_SIZE = 1 << _HASH_LOG
_MIN_MATCH = 4
_MAX_OFFSET = 65535


def _hash4(data: bytes, pos: int) -> int:
    v = int.from_bytes(data[pos : pos + 4], "little")
    return ((v * 2_654_435_761) & 0xFFFFFFFF) >> (32 - _HASH_LOG)


def _push_ext_len(out: bytearray, rem: int) -> None:
    while rem >= 255:
        out.append(255)
        rem -= 255
    out.append(rem)


def compress_block(data: bytes) -> bytes:
    """Compress ``data`` using the exact SXP9 LZ4-style block format."""
    n = len(data)
    if n > 0xFFFFFFFF:
        raise WireError("input too large for SXP9 compressed block")

    out = bytearray()
    out.extend(struct.pack("<I", n))
    if n == 0:
        return bytes(out)

    table = [0] * _HASH_SIZE
    anchor = 0
    ip = 0

    if n >= _MIN_MATCH:
        match_limit = n - _MIN_MATCH
        while ip <= match_limit:
            h = _hash4(data, ip)
            stored = table[h]
            table[h] = ip & 0xFFFF

            if (ip & 0xFFFF) >= stored:
                cand = (ip & ~0xFFFF) | stored
            elif ip >= 0x10000:
                cand = ((ip - 0x10000) & ~0xFFFF) | stored
            else:
                cand = -1

            if (
                0 <= cand < ip
                and (ip - cand) <= _MAX_OFFSET
                and data[cand] == data[ip]
                and data[cand + 1] == data[ip + 1]
                and data[cand + 2] == data[ip + 2]
                and data[cand + 3] == data[ip + 3]
            ):
                match_len = _MIN_MATCH
                while ip + match_len < n and data[cand + match_len] == data[ip + match_len]:
                    match_len += 1

                lit_len = ip - anchor
                ml_code = match_len - _MIN_MATCH
                token = (min(lit_len, 15) << 4) | min(ml_code, 15)
                out.append(token)
                if lit_len >= 15:
                    _push_ext_len(out, lit_len - 15)
                out.extend(data[anchor:ip])

                offset = ip - cand
                out.extend(struct.pack("<H", offset))
                if ml_code >= 15:
                    _push_ext_len(out, ml_code - 15)

                ip += match_len
                anchor = ip
            else:
                ip += 1

    if anchor < n:
        lit_len = n - anchor
        out.append(min(lit_len, 15) << 4)
        if lit_len >= 15:
            _push_ext_len(out, lit_len - 15)
        out.extend(data[anchor:])

    return bytes(out)


def decompress_block(data: Union[bytes, bytearray, memoryview]) -> bytes:
    """Decompress a block produced by ``sxp_wire::compress::compress_block``.

    Safely supports overlapping RLE back-reference copies (e.g. ``offset == 1``)
    and performs strict bounds validation on every read and write.
    """
    mv = memoryview(data)
    in_len = len(mv)
    if in_len < 4:
        raise WireError("truncated compressed block header")

    expected_len = struct.unpack_from("<I", mv, 0)[0]
    if expected_len == 0:
        if in_len != 4:
            raise WireError("corrupt compressed data: trailing bytes after empty block")
        return b""

    out = bytearray(expected_len)
    in_pos = 4
    out_pos = 0

    while in_pos < in_len:
        token = mv[in_pos]
        in_pos += 1

        lit_len = token >> 4
        if lit_len == 15:
            while True:
                if in_pos >= in_len:
                    raise WireError("truncated literal length extension")
                extra = mv[in_pos]
                in_pos += 1
                lit_len += extra
                if lit_len > expected_len - out_pos:
                    raise WireError("corrupt compressed data: literal overflow")
                if extra < 255:
                    break

        if in_pos + lit_len > in_len:
            raise WireError("truncated literal bytes")
        if out_pos + lit_len > expected_len:
            raise WireError("corrupt compressed data: literal write overflow")

        out[out_pos : out_pos + lit_len] = mv[in_pos : in_pos + lit_len]
        in_pos += lit_len
        out_pos += lit_len

        if in_pos == in_len:
            if (token & 0x0F) != 0:
                raise WireError("corrupt compressed data: non-zero match nibble at EOF")
            break

        if in_pos + 2 > in_len:
            raise WireError("truncated match offset")
        offset = struct.unpack_from("<H", mv, in_pos)[0]
        in_pos += 2
        if offset == 0 or offset > out_pos:
            raise WireError("corrupt compressed data: invalid match offset")

        ml_nibble = token & 0x0F
        match_len = ml_nibble + _MIN_MATCH
        if ml_nibble == 15:
            while True:
                if in_pos >= in_len:
                    raise WireError("truncated match length extension")
                extra = mv[in_pos]
                in_pos += 1
                match_len += extra
                if match_len > expected_len - out_pos:
                    raise WireError("corrupt compressed data: match overflow")
                if extra < 255:
                    break

        if out_pos + match_len > expected_len:
            raise WireError("corrupt compressed data: match write overflow")

        # Byte-by-byte copy safely handles overlapping RLE copies (e.g. offset == 1).
        src_pos = out_pos - offset
        for _ in range(match_len):
            out[out_pos] = out[src_pos]
            out_pos += 1
            src_pos += 1

    if out_pos != expected_len:
        raise WireError(
            f"corrupt compressed data: expected {expected_len} bytes, got {out_pos}"
        )

    return bytes(out)


# ---------------------------------------------------------------------------
# Headers, NodeStat, FrameBuilder, and parse_frame
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FrameHeader:
    magic: int
    version: int
    flags: int
    op_count: int
    payload_len: int
    pku_domain: int
    session_id: int
    seq: int

    @property
    def is_compressed(self) -> bool:
        return (self.flags & FLAG_COMPRESSED) != 0

    def to_bytes(self) -> bytes:
        return _FRAME_HEADER_STRUCT.pack(
            self.magic,
            self.version,
            self.flags,
            self.op_count,
            self.payload_len,
            self.pku_domain,
            self.session_id,
            self.seq,
        )

    @classmethod
    def from_bytes(cls, buf: Union[bytes, bytearray, memoryview]) -> "FrameHeader":
        if len(buf) < FRAME_HEADER_LEN:
            raise WireError("buffer too small for 32-byte FrameHeader")
        magic, version, flags, op_count, payload_len, pku_domain, session_id, seq = (
            _FRAME_HEADER_STRUCT.unpack_from(buf, 0)
        )
        if magic != SXP_MAGIC:
            raise WireError(f"bad SXP9 magic: 0x{magic:08x}")
        if version != SXP_VERSION:
            raise WireError(f"unsupported SXP version: {version}")
        if op_count == 0:
            raise WireError("frame op_count must be > 0")
        return cls(
            magic=magic,
            version=version,
            flags=flags,
            op_count=op_count,
            payload_len=payload_len,
            pku_domain=pku_domain,
            session_id=session_id,
            seq=seq,
        )


@dataclass(frozen=True)
class OpHeader:
    opcode: Opcode
    op_flags: int
    status: Status
    fid: int
    body_len: int
    reserved: int = 0

    def to_bytes(self) -> bytes:
        return _OP_HEADER_STRUCT.pack(
            int(self.opcode),
            self.op_flags,
            int(self.status),
            self.fid,
            self.body_len,
            self.reserved,
        )

    @classmethod
    def from_bytes(
        cls, buf: Union[bytes, bytearray, memoryview], offset: int = 0
    ) -> "OpHeader":
        if len(buf) - offset < OP_HEADER_LEN:
            raise WireError("buffer too small for 16-byte OpHeader")
        raw_op, op_flags, raw_status, fid, body_len, reserved = (
            _OP_HEADER_STRUCT.unpack_from(buf, offset)
        )
        if raw_op not in _VALID_OPCODES:
            raise WireError(f"unknown SXP opcode: 0x{raw_op:02x}")
        return cls(
            opcode=Opcode(raw_op),
            op_flags=op_flags,
            status=Status.from_u16(raw_status),
            fid=fid,
            body_len=body_len,
            reserved=reserved,
        )


@dataclass(frozen=True)
class Op:
    header: OpHeader
    body: bytes

    @property
    def opcode(self) -> Opcode:
        return self.header.opcode

    @property
    def status(self) -> Status:
        return self.header.status

    @property
    def fid(self) -> int:
        return self.header.fid


@dataclass(frozen=True)
class Frame:
    header: FrameHeader
    ops: List[Op]


@dataclass(frozen=True)
class NodeStat:
    size: int
    mtime: int
    etag_hex: str
    mime: MimeType
    mode: int
    etag: bytes = b""
    reserved: bytes = b"\x00" * 12

    @property
    def mime_str(self) -> str:
        return self.mime.as_str()

    def encode(self) -> bytes:
        etag_bytes = self.etag if len(self.etag) == 32 else bytes.fromhex(self.etag_hex)
        if len(etag_bytes) != 32:
            raise WireError("NodeStat etag must be exactly 32 bytes")
        res = self.reserved if len(self.reserved) == 12 else b"\x00" * 12
        return _NODE_STAT_STRUCT.pack(
            self.size,
            self.mtime,
            etag_bytes,
            int(self.mime),
            self.mode,
            res,
        )

    @classmethod
    def decode(cls, buf: Union[bytes, bytearray, memoryview]) -> "NodeStat":
        if len(buf) < NODE_STAT_LEN:
            raise WireError("truncated 64-byte NodeStat payload")
        size, mtime, etag, raw_mime, mode, reserved = _NODE_STAT_STRUCT.unpack_from(
            buf, 0
        )
        return cls(
            size=size,
            mtime=mtime,
            etag_hex=etag.hex(),
            mime=MimeType.from_u16(raw_mime),
            mode=mode,
            etag=etag,
            reserved=reserved,
        )


def decode_node_stat(buf: Union[bytes, bytearray, memoryview]) -> NodeStat:
    """Decode a 64-byte SXP9 ``NodeStat`` structure."""
    return NodeStat.decode(buf)


def encode_walk_req(new_fid: int, path: str) -> bytes:
    """Encode an ``Opcode.WALK`` payload: ``[new_fid: u32 LE][utf8 path]``."""
    return struct.pack("<I", new_fid) + path.encode("utf-8")


def encode_read_req(offset: int = 0, max_len: int = 65536) -> bytes:
    """Encode an ``Opcode.READ`` payload: ``[offset: u32 LE][max_len: u32 LE]``."""
    return struct.pack("<II", offset, max_len)


def encode_cond_read_req(
    if_none_match: Union[bytes, str], offset: int = 0, max_len: int = 65536
) -> bytes:
    """Encode a conditional ``Opcode.READ`` payload with a 32-byte BLAKE3 ETag."""
    digest = (
        bytes.fromhex(if_none_match)
        if isinstance(if_none_match, str)
        else bytes(if_none_match)
    )
    if len(digest) != 32:
        raise WireError("if_none_match digest must be 32 bytes")
    return struct.pack("<II", offset, max_len) + digest


class FrameBuilder:
    """Builder for compound, 8-byte aligned SXP9 wire frames."""

    def __init__(
        self,
        session_id: int = 0,
        seq: int = 1,
        pku_domain: int = 0,
        flags: int = 0,
    ) -> None:
        self.session_id = session_id
        self.seq = seq
        self.pku_domain = pku_domain
        self.flags = int(flags)
        self._payload = bytearray()
        self._op_count = 0

    def push_op(
        self,
        opcode: Opcode,
        fid: int,
        body: bytes = b"",
        status: Status = Status.OK,
        op_flags: int = 0,
    ) -> "FrameBuilder":
        body_bytes = bytes(body)
        padded = align8(len(body_bytes))
        op_hdr = OpHeader(
            opcode=Opcode(opcode),
            op_flags=op_flags,
            status=Status(status),
            fid=fid,
            body_len=len(body_bytes),
            reserved=0,
        )
        self._payload.extend(op_hdr.to_bytes())
        self._payload.extend(body_bytes)
        pad_len = padded - len(body_bytes)
        if pad_len:
            self._payload.extend(b"\x00" * pad_len)
        self._op_count += 1
        if self._op_count > 1:
            self.flags |= FLAG_COMPOUND
        return self

    def build(self, compress: bool = False) -> bytes:
        if self._op_count == 0:
            raise WireError("cannot build frame with zero operations")
        flags = self.flags
        payload: bytes = bytes(self._payload)
        if compress:
            payload = compress_block(payload)
            flags |= FLAG_COMPRESSED
        header = FrameHeader(
            magic=SXP_MAGIC,
            version=SXP_VERSION,
            flags=flags,
            op_count=self._op_count,
            payload_len=len(payload),
            pku_domain=self.pku_domain,
            session_id=self.session_id,
            seq=self.seq,
        )
        return header.to_bytes() + payload


def parse_frame(buf: Union[bytes, bytearray, memoryview]) -> Frame:
    """Parse and validate a binary SXP9 frame, auto-decompressing ``FLAG_COMPRESSED``."""
    mv = memoryview(buf)
    header = FrameHeader.from_bytes(mv)
    total = FRAME_HEADER_LEN + header.payload_len
    if len(mv) < total:
        raise WireError(
            f"truncated frame payload: need {total} bytes, got {len(mv)}"
        )

    raw_payload = mv[FRAME_HEADER_LEN:total]
    if header.is_compressed:
        payload_bytes = decompress_block(raw_payload)
        payload = memoryview(payload_bytes)
    else:
        payload = raw_payload

    ops: List[Op] = []
    cursor = 0
    payload_len = len(payload)

    for _ in range(header.op_count):
        if cursor + OP_HEADER_LEN > payload_len:
            raise WireError("truncated OpHeader in frame payload")
        op_hdr = OpHeader.from_bytes(payload, cursor)
        cursor += OP_HEADER_LEN
        padded = align8(op_hdr.body_len)
        if cursor + padded > payload_len:
            raise WireError("truncated operation body in frame payload")
        body = bytes(payload[cursor : cursor + op_hdr.body_len])
        cursor += padded
        ops.append(Op(header=op_hdr, body=body))

    if cursor != payload_len:
        raise WireError(
            f"op_count mismatch: parsed {cursor} payload bytes of {payload_len}"
        )

    return Frame(header=header, ops=ops)


# ---------------------------------------------------------------------------
# Hybrid URI parser
# ---------------------------------------------------------------------------

SUPPORTED_SCHEMES = frozenset({"x9", "xp", "x", "sex", "live", "hash", "cap"})
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


@dataclass(frozen=True)
class ParsedX9Uri:
    scheme: str
    raw: str
    authority: str = ""
    path: str = ""
    query: str = ""
    fragment: str = ""
    digest_hex: Optional[str] = None
    cap_issuer: Optional[str] = None
    cap_token: Optional[str] = None

    @property
    def is_live(self) -> bool:
        return self.scheme == "live"

    @property
    def is_hash(self) -> bool:
        return self.scheme == "hash"

    @property
    def is_cap(self) -> bool:
        return self.scheme == "cap"


def parse_x9_uri(uri: str) -> ParsedX9Uri:
    """Parse a hybrid X9 URI.

    Supported schemes:
      - ``x9://<authority>/<path>``
      - ``xp://<authority>/<path>``
      - ``x://<authority>/<path>``
      - ``sex://<authority>/<path>``
      - ``live://<authority>/<path>``
      - ``hash://blake3:<64-hex>``
      - ``cap://<issuer>/<token>`` (e.g. ``cap://ed25519:<issuer_hex>/<token_hex>``)
    """
    if not isinstance(uri, str) or "://" not in uri:
        raise ValueError(f"invalid X9 URI: {uri!r}")

    scheme_raw, rest = uri.split("://", 1)
    scheme = scheme_raw.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(f"unsupported X9 URI scheme: {scheme_raw!r}")

    # Strip fragment and query first
    fragment = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)

    if scheme == "hash":
        if not rest.lower().startswith("blake3:"):
            raise ValueError(f"hash:// URI must start with 'blake3:': {uri!r}")
        digest = rest[len("blake3:") :]
        if len(digest) != 64 or any(c not in _HEX_CHARS for c in digest):
            raise ValueError(f"invalid 64-char BLAKE3 hex digest in URI: {uri!r}")
        return ParsedX9Uri(
            scheme="hash",
            raw=uri,
            authority="blake3",
            path="",
            query=query,
            fragment=fragment,
            digest_hex=digest.lower(),
        )

    if scheme == "cap":
        if "/" in rest:
            issuer, token = rest.split("/", 1)
        else:
            issuer, token = "", rest
        if not token:
            raise ValueError(f"cap:// URI missing capability token: {uri!r}")
        return ParsedX9Uri(
            scheme="cap",
            raw=uri,
            authority=issuer,
            path=f"/{token}",
            query=query,
            fragment=fragment,
            cap_issuer=issuer or None,
            cap_token=token,
        )

    # Namespace / live schemes: x9://, xp://, x://, sex://, live://
    if "/" in rest:
        authority, rel_path = rest.split("/", 1)
        path = "/" + rel_path
    else:
        authority = rest
        path = "/"

    if not authority:
        raise ValueError(f"{scheme}:// URI missing authority/host: {uri!r}")

    return ParsedX9Uri(
        scheme=scheme,
        raw=uri,
        authority=authority,
        path=path,
        query=query,
        fragment=fragment,
    )


# ---------------------------------------------------------------------------
# HTTP Bridge client with built-in BLAKE3 ETag caching (If-None-Match -> 304)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BridgeResponse:
    status: int
    data: bytes
    etag: Optional[str]
    content_type: str
    from_cache: bool = False

    def text(self, encoding: str = "utf-8") -> str:
        return self.data.decode(encoding)

    def json(self):
        return json.loads(self.data.decode("utf-8"))


class X9BridgeClient:
    """Zero-dependency HTTP client for ``x9d --http-bridge`` with BLAKE3 ETag caching."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7980",
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # key -> (etag, content_type, data)
        self._cache: Dict[str, Tuple[str, str, bytes]] = {}

    def clear_cache(self) -> None:
        """Clear all cached BLAKE3 ETag entries."""
        self._cache.clear()

    def _fetch(self, route: str) -> BridgeResponse:
        normalized = route if route.startswith("/") else f"/{route}"
        url = f"{self.base_url}{normalized}"
        headers: Dict[str, str] = {}
        cached = self._cache.get(normalized)
        if cached is not None:
            headers["If-None-Match"] = cached[0]

        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                etag = resp.headers.get("ETag")
                content_type = resp.headers.get(
                    "Content-Type", "application/octet-stream"
                )
                if etag:
                    self._cache[normalized] = (etag, content_type, body)
                return BridgeResponse(
                    status=resp.status,
                    data=body,
                    etag=etag,
                    content_type=content_type,
                    from_cache=False,
                )
        except urllib.error.HTTPError as err:
            if err.code == 304 and cached is not None:
                etag, content_type, body = cached
                resp_etag = err.headers.get("ETag") or etag
                err.close()
                return BridgeResponse(
                    status=304,
                    data=body,
                    etag=resp_etag,
                    content_type=content_type,
                    from_cache=True,
                )
            raise

    def get(self, path: str) -> BridgeResponse:
        """GET a namespace path (e.g. ``/telemetry/summary``) with automatic ETag caching."""
        return self._fetch(path)

    def get_hash(self, blake3_hex: str) -> BridgeResponse:
        """GET an immutable BLAKE3 blob via ``/hash/<blake3_hex>`` with ETag caching."""
        digest = blake3_hex.strip()
        if digest.lower().startswith("hash://blake3:"):
            digest = digest[len("hash://blake3:") :]
        elif digest.lower().startswith("blake3:"):
            digest = digest[len("blake3:") :]
        if len(digest) != 64 or any(c not in _HEX_CHARS for c in digest):
            raise ValueError(f"invalid 64-char BLAKE3 hex digest: {blake3_hex!r}")
        return self._fetch(f"/hash/{digest.lower()}")

    def get_uri(self, uri: str) -> BridgeResponse:
        """Resolve an X9 or ``hash://blake3:`` URI against this bridge."""
        parsed = parse_x9_uri(uri)
        if parsed.is_hash and parsed.digest_hex is not None:
            return self.get_hash(parsed.digest_hex)
        return self.get(parsed.path)


__all__ = [
    "SXP_MAGIC",
    "SXP_MAGIC_BYTES",
    "SXP_VERSION",
    "FRAME_HEADER_LEN",
    "OP_HEADER_LEN",
    "NODE_STAT_LEN",
    "FLAG_COMPOUND",
    "FLAG_RESPONSE",
    "FLAG_PKU_HANDOFF",
    "FLAG_STREAM_PUSH",
    "FLAG_ENCRYPTED",
    "FLAG_COMPRESSED",
    "FrameFlags",
    "Opcode",
    "Status",
    "MimeType",
    "NodeMode",
    "WireError",
    "align8",
    "compress_block",
    "decompress_block",
    "FrameHeader",
    "OpHeader",
    "Op",
    "Frame",
    "NodeStat",
    "decode_node_stat",
    "encode_walk_req",
    "encode_read_req",
    "encode_cond_read_req",
    "FrameBuilder",
    "parse_frame",
    "ParsedX9Uri",
    "parse_x9_uri",
    "BridgeResponse",
    "X9BridgeClient",
]
