"""Pure-Python stdlib RFC 7541 HPACK + Appendix B Huffman codec and HTTP/2 frame codec
for Uncrowned King opaque-box E2E hardening tests.

Zero external dependencies: Python >= 3.9 standard library only.
"""

from collections import deque
from dataclasses import dataclass
import struct
from typing import Deque, Dict, List, Optional, Sequence, Tuple


class HpackError(ValueError):
    """Raised on malformed HPACK or RFC 7541 Huffman wire data."""


class Http2Error(ValueError):
    """Raised on malformed HTTP/2 frame headers or payloads."""


# ---------------------------------------------------------------------------
# HTTP/2 Constants & Known Spider Profiles
# ---------------------------------------------------------------------------

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

H2_DATA = 0x00
H2_HEADERS = 0x01
H2_PRIORITY = 0x02
H2_RST_STREAM = 0x03
H2_SETTINGS = 0x04
H2_PUSH_PROMISE = 0x05
H2_PING = 0x06
H2_GOAWAY = 0x07
H2_WINDOW_UPDATE = 0x08
H2_CONTINUATION = 0x09

FLAG_ACK = 0x01
FLAG_END_STREAM = 0x01
FLAG_END_HEADERS = 0x04
FLAG_PADDED = 0x08
FLAG_PRIORITY = 0x20

SETTINGS_HEADER_TABLE_SIZE = 0x01
SETTINGS_ENABLE_PUSH = 0x02
SETTINGS_MAX_CONCURRENT_STREAMS = 0x03
SETTINGS_INITIAL_WINDOW_SIZE = 0x04
SETTINGS_MAX_FRAME_SIZE = 0x05
SETTINGS_MAX_HEADER_LIST_SIZE = 0x06

# Expected browser HTTP/2 Spider constants (F12 verification helpers)
CHROME_SETTINGS: Tuple[Tuple[int, int], ...] = (
    (1, 65536),
    (2, 0),
    (4, 6291456),
    (6, 262144),
)
CHROME_WINDOW_UPDATE = 15663105
CHROME_PSEUDO_ORDER: Tuple[str, ...] = (":method", ":authority", ":scheme", ":path")

FIREFOX_SETTINGS: Tuple[Tuple[int, int], ...] = (
    (1, 65536),
    (2, 0),
    (4, 131072),
    (5, 16384),
)
FIREFOX_WINDOW_UPDATE = 12517377
FIREFOX_PSEUDO_ORDER: Tuple[str, ...] = (":method", ":path", ":authority", ":scheme")


# ---------------------------------------------------------------------------
# RFC 7541 Appendix B: Static Huffman Code Table (257 entries: 0..255 + EOS)
# ---------------------------------------------------------------------------

_RAW_CODES: Tuple[int, ...] = (
    0x1FF8, 0x7FFFD8, 0xFFFFFE2, 0xFFFFFE3, 0xFFFFFE4, 0xFFFFFE5, 0xFFFFFE6, 0xFFFFFE7, 0xFFFFFE8,
    0xFFFFEA, 0x3FFFFFFC, 0xFFFFFE9, 0xFFFFFEA, 0x3FFFFFFD, 0xFFFFFEB, 0xFFFFFEC, 0xFFFFFED,
    0xFFFFFEE, 0xFFFFFEF, 0xFFFFFF0, 0xFFFFFF1, 0xFFFFFF2, 0x3FFFFFFE, 0xFFFFFF3, 0xFFFFFF4,
    0xFFFFFF5, 0xFFFFFF6, 0xFFFFFF7, 0xFFFFFF8, 0xFFFFFF9, 0xFFFFFFA, 0xFFFFFFB, 0x14, 0x3F8,
    0x3F9, 0xFFA, 0x1FF9, 0x15, 0xF8, 0x7FA, 0x3FA, 0x3FB, 0xF9, 0x7FB, 0xFA, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x5C, 0xFB, 0x7FFC, 0x20, 0xFFB,
    0x3FC, 0x1FFA, 0x21, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0xFC, 0x73, 0xFD, 0x1FFB, 0x7FFF0,
    0x1FFC, 0x3FFC, 0x22, 0x7FFD, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2A, 0x7, 0x2B, 0x76, 0x2C, 0x8, 0x9, 0x2D, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7FFE,
    0x7FC, 0x3FFD, 0x1FFD, 0xFFFFFFC, 0xFFFE6, 0x3FFFD2, 0xFFFE7, 0xFFFE8, 0x3FFFD3, 0x3FFFD4,
    0x3FFFD5, 0x7FFFD9, 0x3FFFD6, 0x7FFFDA, 0x7FFFDB, 0x7FFFDC, 0x7FFFDD, 0x7FFFDE, 0xFFFFEB,
    0x7FFFDF, 0xFFFFEC, 0xFFFFED, 0x3FFFD7, 0x7FFFE0, 0xFFFFEE, 0x7FFFE1, 0x7FFFE2, 0x7FFFE3,
    0x7FFFE4, 0x1FFFDC, 0x3FFFD8, 0x7FFFE5, 0x3FFFD9, 0x7FFFE6, 0x7FFFE7, 0xFFFFEF, 0x3FFFDA,
    0x1FFFDD, 0xFFFE9, 0x3FFFDB, 0x3FFFDC, 0x7FFFE8, 0x7FFFE9, 0x1FFFDE, 0x7FFFEA, 0x3FFFDD,
    0x3FFFDE, 0xFFFFF0, 0x1FFFDF, 0x3FFFDF, 0x7FFFEB, 0x7FFFEC, 0x1FFFE0, 0x1FFFE1, 0x3FFFE0,
    0x1FFFE2, 0x7FFFED, 0x3FFFE1, 0x7FFFEE, 0x7FFFEF, 0xFFFEA, 0x3FFFE2, 0x3FFFE3, 0x3FFFE4,
    0x7FFFF0, 0x3FFFE5, 0x3FFFE6, 0x7FFFF1, 0x3FFFFE0, 0x3FFFFE1, 0xFFFEB, 0x7FFF1, 0x3FFFE7,
    0x7FFFF2, 0x3FFFE8, 0x1FFFFEC, 0x3FFFFE2, 0x3FFFFE3, 0x3FFFFE4, 0x7FFFFDE, 0x7FFFFDF,
    0x3FFFFE5, 0xFFFFF1, 0x1FFFFED, 0x7FFF2, 0x1FFFE3, 0x3FFFFE6, 0x7FFFFE0, 0x7FFFFE1, 0x3FFFFE7,
    0x7FFFFE2, 0xFFFFF2, 0x1FFFE4, 0x1FFFE5, 0x3FFFFE8, 0x3FFFFE9, 0xFFFFFFD, 0x7FFFFE3, 0x7FFFFE4,
    0x7FFFFE5, 0xFFFEC, 0xFFFFF3, 0xFFFED, 0x1FFFE6, 0x3FFFE9, 0x1FFFE7, 0x1FFFE8, 0x7FFFF3,
    0x3FFFEA, 0x3FFFEB, 0x1FFFFEE, 0x1FFFFEF, 0xFFFFF4, 0xFFFFF5, 0x3FFFFEA, 0x7FFFF4, 0x3FFFFEB,
    0x7FFFFE6, 0x3FFFFEC, 0x3FFFFED, 0x7FFFFE7, 0x7FFFFE8, 0x7FFFFE9, 0x7FFFFEA, 0x7FFFFEB,
    0xFFFFFFE, 0x7FFFFEC, 0x7FFFFED, 0x7FFFFEE, 0x7FFFFEF, 0x7FFFFF0, 0x3FFFFEE, 0x3FFFFFFF,
)

_RAW_LENGTHS: Tuple[int, ...] = (
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
)

HUFFMAN_CODES: Tuple[Tuple[int, int], ...] = tuple(zip(_RAW_CODES, _RAW_LENGTHS))


class _TrieNode:
    __slots__ = ("left", "right", "sym")

    def __init__(self) -> None:
        self.left: Optional["_TrieNode"] = None
        self.right: Optional["_TrieNode"] = None
        self.sym: Optional[int] = None


def _build_huffman_trie() -> _TrieNode:
    root = _TrieNode()
    for sym, (code, bitlen) in enumerate(HUFFMAN_CODES):
        node = root
        for shift in range(bitlen - 1, -1, -1):
            bit = (code >> shift) & 1
            if bit == 0:
                if node.left is None:
                    node.left = _TrieNode()
                node = node.left
            else:
                if node.right is None:
                    node.right = _TrieNode()
                node = node.right
        if node.sym is not None or node.left is not None or node.right is not None:
            raise AssertionError(f"Huffman trie collision at sym {sym}")
        node.sym = sym
    return root


_HUFFMAN_TRIE: _TrieNode = _build_huffman_trie()


def huffman_encode(data: bytes) -> bytes:
    """Encode `data` using the RFC 7541 Appendix B Huffman code with EOS 1-padding."""
    out = bytearray()
    acc = 0
    nbits = 0
    for b in data:
        code, bitlen = HUFFMAN_CODES[b]
        acc = (acc << bitlen) | code
        nbits += bitlen
        while nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
            acc &= (1 << nbits) - 1 if nbits > 0 else 0
    if nbits > 0:
        pad_bits = 8 - nbits
        out.append(((acc << pad_bits) | ((1 << pad_bits) - 1)) & 0xFF)
    return bytes(out)


def huffman_decode(data: bytes) -> bytes:
    """Decode an RFC 7541 Appendix B Huffman byte string, rejecting EOS and invalid padding."""
    out = bytearray()
    node = _HUFFMAN_TRIE
    cur_bits = 0
    cur_val = 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            cur_bits += 1
            cur_val = (cur_val << 1) | bit
            nxt = node.left if bit == 0 else node.right
            if nxt is None:
                raise HpackError("invalid Huffman code sequence")
            node = nxt
            if node.sym is not None:
                if node.sym == 256:
                    raise HpackError("EOS symbol encountered in Huffman string")
                out.append(node.sym)
                node = _HUFFMAN_TRIE
                cur_bits = 0
                cur_val = 0
    if cur_bits > 0:
        if cur_bits > 7 or cur_val != (1 << cur_bits) - 1:
            raise HpackError("invalid Huffman trailing EOS padding")
    return bytes(out)


# ---------------------------------------------------------------------------
# RFC 7541 Appendix A: Static Table (61 entries, 1-indexed)
# ---------------------------------------------------------------------------

STATIC_TABLE: Tuple[Tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)

_STATIC_EXACT_MAP: Dict[Tuple[str, str], int] = {}
_STATIC_NAME_MAP: Dict[str, int] = {}
for _idx, (_k, _v) in enumerate(STATIC_TABLE, 1):
    if (_k, _v) not in _STATIC_EXACT_MAP:
        _STATIC_EXACT_MAP[(_k, _v)] = _idx
    if _k not in _STATIC_NAME_MAP:
        _STATIC_NAME_MAP[_k] = _idx


def encode_hpack_int(value: int, prefix_bits: int, prefix_mask: int = 0) -> bytes:
    """Encode a non-negative integer using RFC 7541 §5.1 prefix integer encoding."""
    if value < 0:
        raise HpackError(f"HPACK integer must be non-negative: {value}")
    if not (1 <= prefix_bits <= 8):
        raise ValueError(f"invalid prefix_bits: {prefix_bits}")
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([prefix_mask | value])
    out = bytearray([prefix_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_hpack_int(buf: bytes, offset: int, prefix_bits: int) -> Tuple[int, int]:
    """Decode an RFC 7541 §5.1 prefix integer starting at `offset` -> `(value, next_offset)`."""
    if offset >= len(buf):
        raise HpackError("truncated HPACK integer")
    max_prefix = (1 << prefix_bits) - 1
    val = buf[offset] & max_prefix
    offset += 1
    if val < max_prefix:
        return val, offset
    m = 0
    while True:
        if offset >= len(buf):
            raise HpackError("truncated HPACK multi-byte integer")
        b = buf[offset]
        offset += 1
        val += (b & 0x7F) << m
        if val > 0x7FFFFFFF:
            raise HpackError("HPACK integer overflow")
        if (b & 0x80) == 0:
            return val, offset
        m += 7
        if m > 35:
            raise HpackError("HPACK integer too many continuation bytes")


def encode_hpack_str(data: bytes, huffman: bool = True) -> bytes:
    """Encode an HPACK string literal (with optional RFC 7541 Huffman compression)."""
    if huffman:
        encoded = huffman_encode(data)
        return encode_hpack_int(len(encoded), 7, 0x80) + encoded
    return encode_hpack_int(len(data), 7, 0x00) + data


def decode_hpack_str(buf: bytes, offset: int) -> Tuple[bytes, bool, int]:
    """Decode an HPACK string literal -> `(raw_utf8_bytes, is_huffman, next_offset)`."""
    if offset >= len(buf):
        raise HpackError("truncated HPACK string")
    is_huff = bool(buf[offset] & 0x80)
    length, pos = decode_hpack_int(buf, offset, 7)
    if pos + length > len(buf):
        raise HpackError("truncated HPACK string payload")
    raw = buf[pos : pos + length]
    pos += length
    if is_huff:
        return huffman_decode(raw), True, pos
    return raw, False, pos


@dataclass(frozen=True)
class HpackHeader:
    """Decoded HPACK header preserving wire order and Huffman encoding metadata."""

    name: str
    value: str
    name_huffman: Optional[bool]
    value_huffman: Optional[bool]
    representation: str  # "indexed" | "inc_index" | "without_index" | "never_index"
    index: Optional[int] = None


class HpackDecoder:
    """Stateful RFC 7541 HPACK decoder with dynamic table management."""

    def __init__(self, max_table_size: int = 4096) -> None:
        self.protocol_max_table_size = max_table_size
        self.max_table_size = max_table_size
        self.current_size = 0
        self.dynamic_table: Deque[Tuple[str, str, int]] = deque()

    def set_protocol_max_table_size(self, new_max: int) -> None:
        self.protocol_max_table_size = new_max
        if self.max_table_size > new_max:
            self.max_table_size = new_max
            self._evict()

    def _entry_size(self, name: str, value: str) -> int:
        return len(name.encode("utf-8")) + len(value.encode("utf-8")) + 32

    def _evict(self) -> None:
        while self.current_size > self.max_table_size and self.dynamic_table:
            _n, _v, sz = self.dynamic_table.pop()
            self.current_size -= sz

    def _insert(self, name: str, value: str) -> None:
        sz = self._entry_size(name, value)
        if sz > self.max_table_size:
            self.dynamic_table.clear()
            self.current_size = 0
            return
        while self.current_size + sz > self.max_table_size and self.dynamic_table:
            _n, _v, old_sz = self.dynamic_table.pop()
            self.current_size -= old_sz
        self.dynamic_table.appendleft((name, value, sz))
        self.current_size += sz

    def _lookup(self, idx: int) -> Tuple[str, str]:
        if idx <= 0:
            raise HpackError("HPACK index 0 is invalid")
        if idx <= len(STATIC_TABLE):
            return STATIC_TABLE[idx - 1]
        dyn_idx = idx - len(STATIC_TABLE) - 1
        if dyn_idx >= len(self.dynamic_table):
            raise HpackError(f"HPACK index out of range: {idx}")
        n, v, _sz = self.dynamic_table[dyn_idx]
        return n, v

    def decode_block(self, block: bytes) -> List[HpackHeader]:
        """Decode one complete HPACK header block into an ordered list of `HpackHeader`."""
        headers: List[HpackHeader] = []
        pos = 0
        n = len(block)
        saw_header_field = False

        while pos < n:
            first = block[pos]
            if first & 0x80:
                # 6.1 Indexed Header Field Representation
                idx, pos = decode_hpack_int(block, pos, 7)
                name, value = self._lookup(idx)
                headers.append(
                    HpackHeader(
                        name=name,
                        value=value,
                        name_huffman=None,
                        value_huffman=None,
                        representation="indexed",
                        index=idx,
                    )
                )
                saw_header_field = True
            elif first & 0x40:
                # 6.2.1 Literal Header Field with Incremental Indexing
                idx, pos = decode_hpack_int(block, pos, 6)
                if idx == 0:
                    name_b, name_huff, pos = decode_hpack_str(block, pos)
                    name = name_b.decode("utf-8", errors="replace")
                    name_h: Optional[bool] = name_huff
                else:
                    name, _ = self._lookup(idx)
                    name_h = None
                val_b, val_huff, pos = decode_hpack_str(block, pos)
                value = val_b.decode("utf-8", errors="replace")
                self._insert(name, value)
                headers.append(
                    HpackHeader(
                        name=name,
                        value=value,
                        name_huffman=name_h,
                        value_huffman=val_huff,
                        representation="inc_index",
                        index=idx if idx > 0 else None,
                    )
                )
                saw_header_field = True
            elif first & 0x20:
                # 6.3 Dynamic Table Size Update
                if saw_header_field:
                    raise HpackError("HPACK dynamic table size update after header field")
                new_size, pos = decode_hpack_int(block, pos, 5)
                if new_size > self.protocol_max_table_size:
                    raise HpackError(
                        f"HPACK table size {new_size} exceeds limit {self.protocol_max_table_size}"
                    )
                self.max_table_size = new_size
                self._evict()
            else:
                # 6.2.2 Without Indexing (0x00) or 6.2.3 Never Indexed (0x10)
                if first & 0x10:
                    rep = "never_index"
                else:
                    rep = "without_index"
                idx, pos = decode_hpack_int(block, pos, 4)
                if idx == 0:
                    name_b, name_huff, pos = decode_hpack_str(block, pos)
                    name = name_b.decode("utf-8", errors="replace")
                    name_h = name_huff
                else:
                    name, _ = self._lookup(idx)
                    name_h = None
                val_b, val_huff, pos = decode_hpack_str(block, pos)
                value = val_b.decode("utf-8", errors="replace")
                headers.append(
                    HpackHeader(
                        name=name,
                        value=value,
                        name_huffman=name_h,
                        value_huffman=val_huff,
                        representation=rep,
                        index=idx if idx > 0 else None,
                    )
                )
                saw_header_field = True

        return headers


class HpackEncoder:
    """RFC 7541 HPACK encoder using static table entries and optional Huffman strings."""

    def encode_headers(
        self,
        headers: Sequence[Tuple[str, str]],
        *,
        huffman: bool = True,
        incremental: bool = False,
    ) -> bytes:
        out = bytearray()
        for name, value in headers:
            exact_idx = _STATIC_EXACT_MAP.get((name, value))
            if exact_idx is not None:
                out += encode_hpack_int(exact_idx, 7, 0x80)
                continue
            name_idx = _STATIC_NAME_MAP.get(name, 0)
            if incremental:
                prefix_bits, prefix_mask = 6, 0x40
            else:
                prefix_bits, prefix_mask = 4, 0x00
            out += encode_hpack_int(name_idx, prefix_bits, prefix_mask)
            if name_idx == 0:
                out += encode_hpack_str(name.encode("utf-8"), huffman=huffman)
            out += encode_hpack_str(value.encode("utf-8"), huffman=huffman)
        return bytes(out)


def hpack_decode_headers(block: bytes) -> List[HpackHeader]:
    """Stateless convenience helper decoding a single HPACK header block."""
    return HpackDecoder().decode_block(block)


def hpack_encode_headers(
    headers: Sequence[Tuple[str, str]],
    *,
    huffman: bool = True,
    incremental: bool = False,
) -> bytes:
    """Stateless convenience helper encoding headers to an HPACK block."""
    return HpackEncoder().encode_headers(headers, huffman=huffman, incremental=incremental)


# ---------------------------------------------------------------------------
# HTTP/2 Frame Codec & Stream Decoder
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class H2Frame:
    """Parsed HTTP/2 frame."""

    frame_type: int
    flags: int
    stream_id: int
    payload: bytes


def encode_h2_frame(
    frame_type: int,
    flags: int,
    stream_id: int,
    payload: bytes = b"",
) -> bytes:
    length = len(payload)
    if length > 0xFFFFFF:
        raise Http2Error(f"HTTP/2 frame payload too large: {length}")
    hdr = bytes(
        [
            (length >> 16) & 0xFF,
            (length >> 8) & 0xFF,
            length & 0xFF,
            frame_type & 0xFF,
            flags & 0xFF,
        ]
    ) + struct.pack(">I", stream_id & 0x7FFFFFFF)
    return hdr + payload


def encode_settings_frame(
    settings: Sequence[Tuple[int, int]] = (),
    *,
    ack: bool = False,
) -> bytes:
    if ack:
        if settings:
            raise ValueError("SETTINGS ACK cannot carry parameters")
        return encode_h2_frame(H2_SETTINGS, FLAG_ACK, 0, b"")
    payload = b"".join(struct.pack(">HI", sid & 0xFFFF, val & 0xFFFFFFFF) for sid, val in settings)
    return encode_h2_frame(H2_SETTINGS, 0, 0, payload)


def encode_window_update_frame(stream_id: int, increment: int) -> bytes:
    if increment <= 0 or increment > 0x7FFFFFFF:
        raise ValueError(f"invalid WINDOW_UPDATE increment: {increment}")
    return encode_h2_frame(
        H2_WINDOW_UPDATE, 0, stream_id, struct.pack(">I", increment & 0x7FFFFFFF)
    )


def encode_headers_frame(
    stream_id: int,
    header_block: bytes,
    *,
    end_stream: bool = True,
    end_headers: bool = True,
    pad_len: Optional[int] = None,
    priority: Optional[Tuple[bool, int, int]] = None,
) -> bytes:
    flags = 0
    if end_stream:
        flags |= FLAG_END_STREAM
    if end_headers:
        flags |= FLAG_END_HEADERS
    body = bytearray()
    if pad_len is not None:
        if not (0 <= pad_len <= 255):
            raise ValueError("pad_len must be 0..=255")
        flags |= FLAG_PADDED
        body.append(pad_len)
    if priority is not None:
        exclusive, dep_stream_id, weight = priority
        flags |= FLAG_PRIORITY
        dep_val = (dep_stream_id & 0x7FFFFFFF) | (0x80000000 if exclusive else 0)
        body += struct.pack(">IB", dep_val, weight & 0xFF)
    body += header_block
    if pad_len is not None:
        body += b"\x00" * pad_len
    return encode_h2_frame(H2_HEADERS, flags, stream_id, bytes(body))


def encode_goaway_frame(
    last_stream_id: int = 0,
    error_code: int = 0,
    debug_data: bytes = b"",
) -> bytes:
    payload = struct.pack(">II", last_stream_id & 0x7FFFFFFF, error_code & 0xFFFFFFFF) + debug_data
    return encode_h2_frame(H2_GOAWAY, 0, 0, payload)


def encode_ping_frame(opaque_data: bytes = b"\x00" * 8, *, ack: bool = False) -> bytes:
    if len(opaque_data) != 8:
        raise ValueError("PING opaque_data must be exactly 8 bytes")
    return encode_h2_frame(H2_PING, FLAG_ACK if ack else 0, 0, opaque_data)


def encode_rst_stream_frame(stream_id: int, error_code: int = 0) -> bytes:
    return encode_h2_frame(H2_RST_STREAM, 0, stream_id, struct.pack(">I", error_code & 0xFFFFFFFF))


def parse_settings_payload(frame: H2Frame) -> Tuple[bool, List[Tuple[int, int]]]:
    if frame.frame_type != H2_SETTINGS:
        raise Http2Error(f"expected SETTINGS frame, got 0x{frame.frame_type:02x}")
    if frame.stream_id != 0:
        raise Http2Error(f"SETTINGS stream_id must be 0, got {frame.stream_id}")
    is_ack = bool(frame.flags & FLAG_ACK)
    if is_ack:
        if frame.payload:
            raise Http2Error("SETTINGS ACK must have empty payload")
        return True, []
    if len(frame.payload) % 6 != 0:
        raise Http2Error(f"SETTINGS payload length {len(frame.payload)} not divisible by 6")
    out: List[Tuple[int, int]] = []
    for off in range(0, len(frame.payload), 6):
        sid, val = struct.unpack(">HI", frame.payload[off : off + 6])
        out.append((sid, val))
    return False, out


def parse_window_update_payload(frame: H2Frame) -> int:
    if frame.frame_type != H2_WINDOW_UPDATE:
        raise Http2Error(f"expected WINDOW_UPDATE, got 0x{frame.frame_type:02x}")
    if len(frame.payload) != 4:
        raise Http2Error(f"WINDOW_UPDATE payload must be 4 bytes, got {len(frame.payload)}")
    val = struct.unpack(">I", frame.payload)[0] & 0x7FFFFFFF
    if val == 0:
        raise Http2Error("WINDOW_UPDATE increment must be > 0")
    return val


def parse_goaway_payload(frame: H2Frame) -> Tuple[int, int, bytes]:
    if frame.frame_type != H2_GOAWAY:
        raise Http2Error(f"expected GOAWAY, got 0x{frame.frame_type:02x}")
    if len(frame.payload) < 8:
        raise Http2Error(f"GOAWAY payload too short: {len(frame.payload)}")
    raw_last, err_code = struct.unpack(">II", frame.payload[:8])
    return raw_last & 0x7FFFFFFF, err_code, frame.payload[8:]


def parse_rst_stream_payload(frame: H2Frame) -> int:
    if frame.frame_type != H2_RST_STREAM:
        raise Http2Error(f"expected RST_STREAM, got 0x{frame.frame_type:02x}")
    if len(frame.payload) != 4:
        raise Http2Error(f"RST_STREAM payload must be 4 bytes, got {len(frame.payload)}")
    return struct.unpack(">I", frame.payload)[0]


def parse_ping_payload(frame: H2Frame) -> Tuple[bool, bytes]:
    if frame.frame_type != H2_PING:
        raise Http2Error(f"expected PING, got 0x{frame.frame_type:02x}")
    if len(frame.payload) != 8:
        raise Http2Error(f"PING payload must be 8 bytes, got {len(frame.payload)}")
    return bool(frame.flags & FLAG_ACK), frame.payload


def extract_headers_fragment(frame: H2Frame) -> bytes:
    """Extract the HPACK header block fragment from a `HEADERS` (or `CONTINUATION`) frame."""
    if frame.frame_type == H2_CONTINUATION:
        return frame.payload
    if frame.frame_type != H2_HEADERS:
        raise Http2Error(f"expected HEADERS/CONTINUATION, got 0x{frame.frame_type:02x}")
    data = frame.payload
    off = 0
    pad_len = 0
    if frame.flags & FLAG_PADDED:
        if not data:
            raise Http2Error("HEADERS with PADDED flag has empty payload")
        pad_len = data[0]
        off += 1
    if frame.flags & FLAG_PRIORITY:
        if len(data) - off < 5:
            raise Http2Error("HEADERS with PRIORITY flag truncated")
        off += 5
    if off + pad_len > len(data):
        raise Http2Error("HEADERS padding exceeds payload length")
    return data[off : len(data) - pad_len]


class H2FrameDecoder:
    """Incremental HTTP/2 connection preface + frame decoder."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self.preface_consumed = False

    def feed(self, data: bytes) -> None:
        if data:
            self._buf += data

    def consume_preface(self) -> bool:
        if self.preface_consumed:
            return True
        if len(self._buf) < len(H2_PREFACE):
            return False
        if bytes(self._buf[: len(H2_PREFACE)]) != H2_PREFACE:
            raise Http2Error(f"invalid HTTP/2 connection preface: {bytes(self._buf[:24])!r}")
        del self._buf[: len(H2_PREFACE)]
        self.preface_consumed = True
        return True

    def pop_frame(self) -> Optional[H2Frame]:
        if len(self._buf) < 9:
            return None
        length = (self._buf[0] << 16) | (self._buf[1] << 8) | self._buf[2]
        if len(self._buf) < 9 + length:
            return None
        frame_type = self._buf[3]
        flags = self._buf[4]
        stream_id = struct.unpack(">I", self._buf[5:9])[0] & 0x7FFFFFFF
        payload = bytes(self._buf[9 : 9 + length])
        del self._buf[: 9 + length]
        return H2Frame(
            frame_type=frame_type,
            flags=flags,
            stream_id=stream_id,
            payload=payload,
        )

    @property
    def buffered_bytes(self) -> bytes:
        return bytes(self._buf)


@dataclass
class H2DecodedStream:
    """Decoded HTTP/2 stream contents including reassembled HPACK headers."""

    preface_present: bool
    frames: List[H2Frame]
    settings_frames: List[Tuple[bool, List[Tuple[int, int]]]]
    window_updates: List[Tuple[int, int]]
    header_blocks: List[Tuple[int, List[HpackHeader]]]
    goaways: List[Tuple[int, int, bytes]]
    pings: List[Tuple[bool, bytes]]
    rst_streams: List[Tuple[int, int]]
    trailing_bytes: bytes


def decode_stream(
    data: bytes,
    expect_preface: bool = True,
    *,
    max_header_table_size: int = 4096,
) -> H2DecodedStream:
    """Parse an HTTP/2 byte stream (with optional preface) into structured frames & headers.

    `max_header_table_size` is the receiver's advertised `SETTINGS_HEADER_TABLE_SIZE`
    for decoding this sender's HPACK blocks (RFC 7540 §6.5.2 / RFC 7541 §4.2 default 4096).
    The sender's own `SETTINGS_HEADER_TABLE_SIZE` constrains the *peer's* encoder and
    must NOT mutate this decoder's protocol limit.
    """
    dec = H2FrameDecoder()
    dec.feed(data)
    preface_present = False
    if expect_preface:
        if not dec.consume_preface():
            raise Http2Error("HTTP/2 stream shorter than 24-byte preface")
        preface_present = True

    hpack = HpackDecoder(max_table_size=max_header_table_size)
    frames: List[H2Frame] = []
    settings_frames: List[Tuple[bool, List[Tuple[int, int]]]] = []
    window_updates: List[Tuple[int, int]] = []
    header_blocks: List[Tuple[int, List[HpackHeader]]] = []
    goaways: List[Tuple[int, int, bytes]] = []
    pings: List[Tuple[bool, bytes]] = []
    rst_streams: List[Tuple[int, int]] = []

    pending_headers_stream: Optional[int] = None
    pending_headers_buf = bytearray()

    while True:
        frame = dec.pop_frame()
        if frame is None:
            break
        frames.append(frame)

        if pending_headers_stream is not None:
            if frame.frame_type != H2_CONTINUATION or frame.stream_id != pending_headers_stream:
                raise Http2Error("expected CONTINUATION frame on matching stream")
            pending_headers_buf += extract_headers_fragment(frame)
            if frame.flags & FLAG_END_HEADERS:
                decoded = hpack.decode_block(bytes(pending_headers_buf))
                header_blocks.append((pending_headers_stream, decoded))
                pending_headers_stream = None
                pending_headers_buf.clear()
            continue

        if frame.frame_type == H2_SETTINGS:
            is_ack, pairs = parse_settings_payload(frame)
            settings_frames.append((is_ack, pairs))
        elif frame.frame_type == H2_WINDOW_UPDATE:
            inc = parse_window_update_payload(frame)
            window_updates.append((frame.stream_id, inc))
        elif frame.frame_type == H2_HEADERS:
            frag = extract_headers_fragment(frame)
            if frame.flags & FLAG_END_HEADERS:
                decoded = hpack.decode_block(frag)
                header_blocks.append((frame.stream_id, decoded))
            else:
                pending_headers_stream = frame.stream_id
                pending_headers_buf = bytearray(frag)
        elif frame.frame_type == H2_GOAWAY:
            goaways.append(parse_goaway_payload(frame))
        elif frame.frame_type == H2_PING:
            pings.append(parse_ping_payload(frame))
        elif frame.frame_type == H2_RST_STREAM:
            rst_streams.append((frame.stream_id, parse_rst_stream_payload(frame)))

    if pending_headers_stream is not None:
        raise Http2Error("unterminated HEADERS/CONTINUATION sequence")

    return H2DecodedStream(
        preface_present=preface_present,
        frames=frames,
        settings_frames=settings_frames,
        window_updates=window_updates,
        header_blocks=header_blocks,
        goaways=goaways,
        pings=pings,
        rst_streams=rst_streams,
        trailing_bytes=dec.buffered_bytes,
    )


# ---------------------------------------------------------------------------
# Self-Test (Kraft sum, RFC 7541 Appendix C vectors, HPACK & H2 frame codec)
# ---------------------------------------------------------------------------

def self_test() -> None:
    """Verify RFC 7541 Huffman table, Appendix C vectors, HPACK, and HTTP/2 frames."""
    # 1. Exact Kraft equality across all 257 Huffman symbols
    assert len(HUFFMAN_CODES) == 257
    kraft = sum(1 << (30 - bl) for _, bl in HUFFMAN_CODES)
    assert kraft == (1 << 30), f"Kraft sum mismatch: {kraft} != {1 << 30}"

    # 2. RFC 7541 Appendix C.4 / C.6 Huffman vectors
    c4_vectors = (
        (b"www.example.com", bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")),
        (b"no-cache", bytes.fromhex("a8eb10649cbf")),
        (b"custom-key", bytes.fromhex("25a849e95ba97d7f")),
        (b"custom-value", bytes.fromhex("25a849e95bb8e8b4bf")),
        (b"302", bytes.fromhex("6402")),
        (b"private", bytes.fromhex("aec3771a4b")),
        (
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            bytes.fromhex("d07abe941054d444a8200595040b8166e082a62d1bff"),
        ),
        (b"https://www.example.com", bytes.fromhex("9d29ad171863c78f0b97c8e9ae82ae43d3")),
        (
            b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            bytes.fromhex(
                "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"
            ),
        ),
    )
    for plain, enc in c4_vectors:
        assert huffman_encode(plain) == enc, f"huffman_encode mismatch for {plain!r}"
        assert huffman_decode(enc) == plain, f"huffman_decode mismatch for {plain!r}"

    # Reject EOS inside Huffman stream (30 ones + 2 padding bits = ff ff ff ff)
    for bad in (b"\xff\xff\xff\xff", b"\x00", bytes.fromhex("f1e3c2e5f23a6ba0ab90f4fe")):
        try:
            huffman_decode(bad)
        except HpackError:
            pass
        else:
            raise AssertionError(f"expected HpackError for {bad.hex()}")

    # 3. RFC 7541 Appendix C.4 request sequence (dynamic table + eviction)
    c4_blocks = (
        (
            bytes.fromhex(
                "828684418cf1e3c2e5f23a6ba0ab90f4ff"
            ),
            [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com")],
        ),
        (
            bytes.fromhex("828684be5886a8eb10649cbf"),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ],
        ),
        (
            bytes.fromhex(
                "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"
            ),
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ],
        ),
    )
    dec = HpackDecoder()
    for blk, expected_hdrs in c4_blocks:
        parsed = dec.decode_block(blk)
        assert [(h.name, h.value) for h in parsed] == expected_hdrs

    # Verify HpackEncoder/Decoder order & Huffman flags
    spider_hdrs = [
        (":method", "GET"),
        (":path", "/portal/status"),
        (":authority", "decoy.example"),
        (":scheme", "https"),
        ("user-agent", "Mozilla/5.0"),
        ("sec-fetch-site", "none"),
    ]
    encoded_blk = hpack_encode_headers(spider_hdrs, huffman=True)
    decoded_blk = hpack_decode_headers(encoded_blk)
    assert [(h.name, h.value) for h in decoded_blk] == spider_hdrs
    assert decoded_blk[0].representation == "indexed"
    assert decoded_blk[1].name_huffman is None and decoded_blk[1].value_huffman is True
    assert decoded_blk[5].name_huffman is True and decoded_blk[5].value_huffman is True

    # 4. HTTP/2 stream roundtrip (preface + Chrome SETTINGS + ACK + WU + PADDED/PRIORITY/CONT + GOAWAY)
    part1 = encoded_blk[:12]
    part2 = encoded_blk[12:]
    stream_bytes = (
        H2_PREFACE
        + encode_settings_frame(CHROME_SETTINGS)
        + encode_settings_frame(ack=True)
        + encode_window_update_frame(0, CHROME_WINDOW_UPDATE)
        + encode_headers_frame(
            1,
            part1,
            end_stream=True,
            end_headers=False,
            pad_len=5,
            priority=(True, 0, 219),
        )
        + encode_h2_frame(H2_CONTINUATION, FLAG_END_HEADERS, 1, part2)
        + encode_ping_frame(b"12345678", ack=False)
        + encode_rst_stream_frame(3, 0x08)
        + encode_goaway_frame(0, 0, b"done")
    )
    parsed_stream = decode_stream(stream_bytes, expect_preface=True)
    assert parsed_stream.preface_present is True
    assert parsed_stream.settings_frames == [
        (False, list(CHROME_SETTINGS)),
        (True, []),
    ]
    assert parsed_stream.window_updates == [(0, CHROME_WINDOW_UPDATE)]
    assert len(parsed_stream.header_blocks) == 1
    sid, hdrs = parsed_stream.header_blocks[0]
    assert sid == 1 and [(h.name, h.value) for h in hdrs] == spider_hdrs
    assert parsed_stream.pings == [(False, b"12345678")]
    assert parsed_stream.rst_streams == [(3, 0x08)]
    assert parsed_stream.goaways == [(0, 0, b"done")]
    assert parsed_stream.trailing_bytes == b""

    # 5. RFC 7540 §6.5.2 / RFC 7541 §4.2 directionality:
    # Sender advertising SETTINGS_HEADER_TABLE_SIZE=0 must still decode under
    # receiver's 4096 default table (e.g. dynamic table update to 1024), while
    # sender advertising 65536 must NOT raise decoder limit above receiver's 4096.
    dyn_update_1024 = encode_hpack_int(1024, 5, 0x20) + encoded_blk
    s_zero = (
        H2_PREFACE
        + encode_settings_frame([(SETTINGS_HEADER_TABLE_SIZE, 0)])
        + encode_headers_frame(1, dyn_update_1024, end_stream=True, end_headers=True)
    )
    dec_zero = decode_stream(s_zero, expect_preface=True)
    assert len(dec_zero.header_blocks) == 1 and dec_zero.trailing_bytes == b""

    dyn_update_8192 = encode_hpack_int(8192, 5, 0x20) + encoded_blk
    s_oversized = (
        H2_PREFACE
        + encode_settings_frame([(SETTINGS_HEADER_TABLE_SIZE, 65536)])
        + encode_headers_frame(1, dyn_update_8192, end_stream=True, end_headers=True)
    )
    try:
        decode_stream(s_oversized, expect_preface=True)
    except HpackError:
        pass
    else:
        raise AssertionError("decode_stream allowed table size update > receiver max 4096")


if __name__ == "__main__":
    self_test()
    print("uk_http2 self_test ok")
