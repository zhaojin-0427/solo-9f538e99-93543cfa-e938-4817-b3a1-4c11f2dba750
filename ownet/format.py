"""Ownet dual-stack IP ownership package format (OWNETPK1).

The format is a self-contained single-file binary package::

    [ Header 64 bytes ][ Body (body_len bytes, optionally zlib) ][ CRC32 4 bytes ]

Header (little-endian, ``<8sHH13I``, exactly 64 bytes):

* magic ``b"OWNETPK1"``
* format version (u16) = 1, header size (u16) = 64
* flags (u32): bit 0 = body is zlib compressed
* body_len (u32): stored body length
* body_raw_len (u32): body length after decompression
* node_count (u32), string_count (u32)
* root4 (u32) / root6 (u32): node ids, NODE_NONE when family unused
* entry_count / label_count / hole_count (u32)
* three reserved u32 (zero)

Body::

    Node table: node_count * 16 bytes, each record ``<IIII``:
        flags (u32): bit0 terminal, bit1 hole
        child0 (u32): node id or NODE_NONE
        child1 (u32): node id or NODE_NONE
        value_id (u32): string pool id for labels, NODE_NONE for holes/inner nodes
    String pool: string_count records of ``u32 byte_len + UTF-8 bytes``.

The node graph is a binary trie: edge 0/1 selects the next address bit.
Depth is the traversal depth from the family root, bounded by 32 (IPv4) and
128 (IPv6).  CRC32 (IEEE) covers header + stored body and is stored as the
final little-endian u32.

The reader is deliberately strict: every length, offset and reference is
bounds checked, the graph is cycle/shape/depth validated and every string is
decoded as UTF-8.  Any failure raises :class:`PackageError` with a stable
``reason`` code that the HTTP layer maps to HTTP 422.
"""

from __future__ import annotations

import ipaddress
import struct
import zlib
from array import array
from dataclasses import dataclass
from typing import Iterator

MAGIC = b"OWNETPK1"
FORMAT_VERSION = 1
HEADER_SIZE = 64
CRC_SIZE = 4

NODE_NONE = 0xFFFFFFFF

FLAG_BODY_ZLIB = 0x00000001

NODE_FLAG_TERMINAL = 0x00000001
NODE_FLAG_HOLE = 0x00000002
NODE_FLAG_KNOWN_MASK = NODE_FLAG_TERMINAL | NODE_FLAG_HOLE

NODE_REC = struct.Struct("<IIII")  # flags, child0, child1, value_id
assert NODE_REC.size == 16

# <8s magic, H version, H header_size, then 13 x u32.
HEADER_STRUCT = struct.Struct("<8sHH13I")
assert HEADER_STRUCT.size == HEADER_SIZE

#: Maximum accepted decompressed body.  The 200k-entry sample is far below.
MAX_RAW_BODY = 16 * 1024 * 1024
#: Maximum raw upload accepted by the HTTP service (packages are <= 4 MiB
#: by contract; this only bounds hostile requests).
MAX_PACKAGE_UPLOAD = 32 * 1024 * 1024

IPV4_MAX_BITS = 32
IPV6_MAX_BITS = 128

REASON_BAD_MAGIC = "bad_magic"
REASON_BAD_HEADER = "bad_header"
REASON_TRUNCATED = "truncated"
REASON_TRAILING = "trailing_bytes"
REASON_CHECKSUM = "checksum_mismatch"
REASON_DECOMPRESS_LIMIT = "decompression_limit"
REASON_BAD_COMPRESSION = "bad_compression"
REASON_OUT_OF_BOUNDS = "out_of_bounds"
REASON_CYCLE = "cycle"
REASON_DEPTH = "depth_exceeded"
REASON_BAD_UTF8 = "bad_utf8"
REASON_EMPTY_LABEL = "empty_label"
REASON_COUNT_MISMATCH = "count_mismatch"
REASON_GRAPH_SHAPE = "graph_not_tree"
REASON_UNREACHABLE = "unreachable_node"
REASON_PACKAGE_TOO_LARGE = "package_too_large"


class PackageError(ValueError):
    """A binary package failed validation."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message

    def to_dict(self) -> dict:
        return {"error": "invalid_package", "reason": self.reason, "message": self.message}


@dataclass(frozen=True)
class Header:
    flags: int
    body_len: int
    body_raw_len: int
    node_count: int
    string_count: int
    root4: int
    root6: int
    entry_count: int
    label_count: int
    hole_count: int

    @property
    def compressed(self) -> bool:
        return bool(self.flags & FLAG_BODY_ZLIB)


def pack_header(h: Header) -> bytes:
    return HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION,
        HEADER_SIZE,
        h.flags,
        h.body_len,
        h.body_raw_len,
        h.node_count,
        h.string_count,
        h.root4,
        h.root6,
        h.entry_count,
        h.label_count,
        h.hole_count,
        0,
        0,
        0,
    )


def build_file(
    *,
    node_records: bytes,
    label_blobs: list[bytes],
    root4: int,
    root6: int,
    entry_count: int,
    label_count: int,
    hole_count: int,
    compress: bool = False,
) -> bytes:
    """Serialize a complete package file from an already-packed node table."""
    if len(node_records) % NODE_REC.size != 0:
        raise ValueError("node_records size is not a multiple of 16")
    node_count = len(node_records) // NODE_REC.size

    pool = bytearray()
    for blob in label_blobs:
        if not blob:
            raise ValueError("labels must be non-empty")
        if len(blob) > 0xFFFFFFFF:
            raise ValueError("label too long")
        pool += struct.pack("<I", len(blob))
        pool += blob
    body_raw = node_records + bytes(pool)

    flags = 0
    if compress:
        stored_body = zlib.compress(body_raw, level=9)
        flags |= FLAG_BODY_ZLIB
    else:
        stored_body = body_raw

    h = Header(
        flags=flags,
        body_len=len(stored_body),
        body_raw_len=len(body_raw),
        node_count=node_count,
        string_count=len(label_blobs),
        root4=root4,
        root6=root6,
        entry_count=entry_count,
        label_count=label_count,
        hole_count=hole_count,
    )
    header = pack_header(h)
    crc = zlib.crc32(header + stored_body) & 0xFFFFFFFF
    return header + stored_body + struct.pack("<I", crc)


class Package:
    """A validated, immutable package viewed over its decompressed body."""

    def __init__(self, header: Header, body: bytes, str_offsets: array):
        self.header = header
        self.body = body
        self._str_offsets = str_offsets

    # -- low level access -------------------------------------------------
    def node(self, node_id: int) -> tuple[int, int, int, int]:
        off = node_id * NODE_REC.size
        return NODE_REC.unpack_from(self.body, off)

    def label_bytes(self, string_id: int) -> bytes:
        off = self._str_offsets[string_id]
        (slen,) = struct.unpack_from("<I", self.body, off)
        start = off + 4
        return self.body[start : start + slen]

    def label(self, string_id: int) -> str:
        return self.label_bytes(string_id).decode("utf-8")

    # -- lookup ------------------------------------------------------------
    def lookup(self, family: int, addr_bytes: bytes):
        """Longest-prefix match.

        Returns ``(depth, is_hole, value_id)`` of the deepest terminal node
        on the address path, or ``None`` when the family root is absent.
        A hole terminal is returned just like a label terminal; callers must
        not fall back to shallower prefixes.
        """
        h = self.header
        if family == 4:
            root = h.root4
            max_bits = IPV4_MAX_BITS
        elif family == 6:
            root = h.root6
            max_bits = IPV6_MAX_BITS
        else:
            raise ValueError(f"unsupported family {family}")

        if root == NODE_NONE:
            return None

        nid = root
        depth = 0
        best = None

        flags, _c0, _c1, value_id = self.node(nid)
        if flags & NODE_FLAG_TERMINAL:
            best = (0, bool(flags & NODE_FLAG_HOLE), value_id)

        for bit_pos in range(max_bits):
            byte = addr_bytes[bit_pos >> 3]
            bit = (byte >> (7 - (bit_pos & 7))) & 1
            _flags, child0, child1, _vid = self.node(nid)
            child = child0 if bit == 0 else child1
            if child == NODE_NONE:
                break
            nid = child
            depth += 1
            flags, _c0, _c1, value_id = self.node(nid)
            if flags & NODE_FLAG_TERMINAL:
                best = (depth, bool(flags & NODE_FLAG_HOLE), value_id)
        return best

    def enumerate_terminals(self) -> Iterator[tuple[int, int, int, bool, int]]:
        """Yield ``(family, depth, path_int, is_hole, value_id)``.

        ``path_int`` is the prefix aligned to the high bits of the family
        address width (i.e. the canonical network integer).
        """
        h = self.header
        roots = (
            (4, h.root4, IPV4_MAX_BITS),
            (6, h.root6, IPV6_MAX_BITS),
        )
        for family, root, max_bits in roots:
            if root == NODE_NONE:
                continue
            stack: list[tuple[int, int, int]] = [(root, 0, 0)]
            while stack:
                nid, depth, path = stack.pop()
                flags, c0, c1, value_id = self.node(nid)
                if flags & NODE_FLAG_TERMINAL:
                    yield family, depth, path, bool(flags & NODE_FLAG_HOLE), value_id
                next_bit_pos = depth
                if c0 != NODE_NONE:
                    stack.append((c0, depth + 1, path))  # next bit = 0
                if c1 != NODE_NONE:
                    stack.append(
                        (c1, depth + 1, path | (1 << (max_bits - 1 - next_bit_pos)))
                    )


def cidr_text(family: int, network_int: int, prefix_len: int) -> str:
    if family == 4:
        return str(ipaddress.IPv4Network((network_int, prefix_len), strict=False))
    return str(ipaddress.IPv6Network((network_int, prefix_len), strict=False))


def parse_ip(ip_text: str):
    """Parse a client-supplied IP; raise PackageError(reason=bad_parameter)."""
    if not isinstance(ip_text, str) or not ip_text:
        raise PackageError("bad_parameter", "ip must be a non-empty string")
    if "%" in ip_text:
        raise PackageError("bad_parameter", "zone-scoped IPv6 addresses are not supported")
    try:
        addr = ipaddress.ip_address(ip_text.strip())
    except ValueError as exc:
        raise PackageError("bad_parameter", f"invalid IP address {ip_text!r}: {exc}") from exc
    return addr


# ---------------------------------------------------------------------------
# Validation / decoding
# ---------------------------------------------------------------------------

def _bounded_decompress(stored: bytes, raw_len_declared: int) -> bytes:
    dec = zlib.decompressobj()
    out = bytearray()
    try:
        # Feed input in chunks, cap each decompress() output and honor
        # unconsumed_tail so a decompression bomb cannot allocate unbounded
        # memory before the ceiling is enforced.
        pending = stored
        while pending:
            part = dec.decompress(pending, 1 << 20)
            if part:
                out.extend(part)
            if len(out) > MAX_RAW_BODY:
                raise PackageError(
                    REASON_DECOMPRESS_LIMIT,
                    f"decompressed body exceeds {MAX_RAW_BODY} bytes",
                )
            pending = dec.unconsumed_tail
        tail = dec.flush()
        if tail:
            out.extend(tail)
        if len(out) > MAX_RAW_BODY:
            raise PackageError(
                REASON_DECOMPRESS_LIMIT,
                f"decompressed body exceeds {MAX_RAW_BODY} bytes",
            )
        if not dec.eof:
            raise PackageError(REASON_BAD_COMPRESSION, "truncated zlib stream")
    except PackageError:
        raise
    except zlib.error as exc:
        raise PackageError(REASON_BAD_COMPRESSION, f"invalid zlib data: {exc}") from exc
    if len(out) != raw_len_declared:
        raise PackageError(
            REASON_BAD_HEADER,
            f"body_raw_len mismatch: header says {raw_len_declared}, "
            f"decompressed {len(out)}",
        )
    return bytes(out)


def load_package(data: bytes) -> Package:
    """Parse and fully validate a package byte string."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise PackageError(REASON_BAD_HEADER, "package must be bytes")
    data = bytes(data)

    if len(data) < HEADER_SIZE + CRC_SIZE:
        raise PackageError(
            REASON_TRUNCATED,
            f"package is only {len(data)} bytes, need at least "
            f"{HEADER_SIZE + CRC_SIZE}",
        )

    if data[:8] != MAGIC:
        raise PackageError(
            REASON_BAD_MAGIC,
            f"bad magic: expected {MAGIC!r}, got {data[:8]!r}",
        )

    try:
        (
            magic,
            version,
            header_size,
            flags,
            body_len,
            body_raw_len,
            node_count,
            string_count,
            root4,
            root6,
            entry_count,
            label_count,
            hole_count,
            _r0,
            _r1,
            _r2,
        ) = HEADER_STRUCT.unpack_from(data, 0)
    except struct.error as exc:  # pragma: no cover - size guaranteed above
        raise PackageError(REASON_TRUNCATED, f"short header: {exc}") from exc

    if version != FORMAT_VERSION or header_size != HEADER_SIZE:
        raise PackageError(
            REASON_BAD_HEADER,
            f"unsupported header: version={version} header_size={header_size}",
        )
    if flags & ~FLAG_BODY_ZLIB:
        raise PackageError(REASON_BAD_HEADER, f"unknown header flags: 0x{flags:08x}")

    expected_len = HEADER_SIZE + body_len + CRC_SIZE
    if len(data) < expected_len:
        raise PackageError(
            REASON_TRUNCATED,
            f"package truncated: file has {len(data)} bytes, header declares "
            f"{expected_len} (body_len={body_len})",
        )
    if len(data) > expected_len:
        raise PackageError(
            REASON_TRAILING,
            f"trailing bytes after package: {len(data) - expected_len} extra byte(s)",
        )

    crc_offset = HEADER_SIZE + body_len
    (stored_crc,) = struct.unpack_from("<I", data, crc_offset)
    actual_crc = zlib.crc32(data[:crc_offset]) & 0xFFFFFFFF
    if stored_crc != actual_crc:
        raise PackageError(
            REASON_CHECKSUM,
            f"CRC32 mismatch: stored 0x{stored_crc:08x}, computed 0x{actual_crc:08x}",
        )

    stored_body = data[HEADER_SIZE:crc_offset]
    if flags & FLAG_BODY_ZLIB:
        body = _bounded_decompress(stored_body, body_raw_len)
    else:
        if len(stored_body) != body_raw_len:
            raise PackageError(
                REASON_BAD_HEADER,
                f"body_raw_len mismatch: header says {body_raw_len}, "
                f"actual stored body {len(stored_body)}",
            )
        body = stored_body

    header = Header(
        flags=flags,
        body_len=body_len,
        body_raw_len=body_raw_len,
        node_count=node_count,
        string_count=string_count,
        root4=root4,
        root6=root6,
        entry_count=entry_count,
        label_count=label_count,
        hole_count=hole_count,
    )

    nodes_bytes = node_count * NODE_REC.size
    if nodes_bytes > len(body):
        raise PackageError(
            REASON_OUT_OF_BOUNDS,
            f"node table needs {nodes_bytes} bytes but body has {len(body)}",
        )

    pkg = Package(header, body, array("I"))

    # --- node record reference / flag / count validation -----------------
    actual_terminal = actual_label = actual_hole = 0
    for nid in range(node_count):
        nflags, child0, child1, value_id = pkg.node(nid)
        if nflags & ~NODE_FLAG_KNOWN_MASK:
            raise PackageError(
                REASON_BAD_HEADER, f"node {nid} has unknown flags 0x{nflags:x}"
            )
        for child in (child0, child1):
            if child != NODE_NONE and child >= node_count:
                raise PackageError(
                    REASON_OUT_OF_BOUNDS,
                    f"node {nid} references child {child} outside node table "
                    f"(node_count={node_count})",
                )
        is_terminal = bool(nflags & NODE_FLAG_TERMINAL)
        is_hole = bool(nflags & NODE_FLAG_HOLE)
        if is_hole and not is_terminal:
            raise PackageError(
                REASON_BAD_HEADER, f"node {nid} has HOLE flag without TERMINAL"
            )
        if is_terminal:
            actual_terminal += 1
            if is_hole:
                actual_hole += 1
                if value_id != NODE_NONE:
                    raise PackageError(
                        REASON_BAD_HEADER, f"hole node {nid} must not reference a label"
                    )
            else:
                actual_label += 1
                if value_id == NODE_NONE or value_id >= string_count:
                    raise PackageError(
                        REASON_OUT_OF_BOUNDS,
                        f"label node {nid} has invalid value_id {value_id} "
                        f"(string_count={string_count})",
                    )
        elif value_id != NODE_NONE:
            raise PackageError(
                REASON_BAD_HEADER, f"non-terminal node {nid} carries value_id {value_id}"
            )

    for fam_name, root in (("ipv4", root4), ("ipv6", root6)):
        if root != NODE_NONE and root >= node_count:
            raise PackageError(
                REASON_OUT_OF_BOUNDS,
                f"{fam_name} root id {root} outside node table (node_count={node_count})",
            )

    # --- string pool validation ------------------------------------------
    pool_off = nodes_bytes
    str_offsets = array("I")
    for sid in range(string_count):
        if pool_off + 4 > len(body):
            raise PackageError(
                REASON_OUT_OF_BOUNDS,
                f"string {sid} length prefix runs past body end",
            )
        (slen,) = struct.unpack_from("<I", body, pool_off)
        start = pool_off + 4
        end = start + slen
        if end > len(body):
            raise PackageError(
                REASON_OUT_OF_BOUNDS,
                f"string {sid} ({slen} bytes) runs past body end",
            )
        raw_str = body[start:end]
        try:
            text = raw_str.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PackageError(
                REASON_BAD_UTF8, f"string {sid} is not valid UTF-8: {exc}"
            ) from exc
        if slen == 0:
            raise PackageError(REASON_EMPTY_LABEL, f"string {sid} is empty")
        # Round-trip check: every decoded label must re-encode to the bytes.
        if text.encode("utf-8") != raw_str:  # pragma: no cover - defensive
            raise PackageError(REASON_BAD_UTF8, f"string {sid} UTF-8 round-trip failed")
        str_offsets.append(pool_off)
        pool_off = end
    if pool_off != len(body):
        raise PackageError(
            REASON_TRAILING,
            f"body has {len(body) - pool_off} trailing byte(s) after string pool",
        )
    pkg._str_offsets = str_offsets

    # --- graph cycle / shape / depth validation --------------------------
    color = bytearray(node_count)  # 0=white, 1=gray(on stack), 2=black(done)

    def walk(root: int, max_depth: int, family: str) -> None:
        if root == NODE_NONE:
            return
        # frames: [node_id, depth, next_child_slot]
        stack: list[list[int]] = [[root, 0, 0]]
        color[root] = 1
        while stack:
            frame = stack[-1]
            nid, depth, slot = frame
            if depth > max_depth:
                raise PackageError(
                    REASON_DEPTH,
                    f"{family} trie exceeds depth {max_depth} at node {nid} "
                    f"(depth={depth})",
                )
            _flags, c0, c1, _vid = pkg.node(nid)
            if slot == 0:
                frame[2] = 1
                child = c0
            elif slot == 1:
                frame[2] = 2
                child = c1
            else:
                color[nid] = 2
                stack.pop()
                continue

            if child == NODE_NONE:
                continue
            if color[child] == 1:
                raise PackageError(
                    REASON_CYCLE,
                    f"node or reference cycle detected: node {nid} -> child {child}",
                )
            if color[child] == 2:
                raise PackageError(
                    REASON_GRAPH_SHAPE,
                    f"node {child} is referenced by more than one parent (not a tree)",
                )
            color[child] = 1
            stack.append([child, depth + 1, 0])

    walk(root4, IPV4_MAX_BITS, "ipv4")
    walk(root6, IPV6_MAX_BITS, "ipv6")

    for nid in range(node_count):
        if color[nid] != 2:
            raise PackageError(
                REASON_UNREACHABLE,
                f"node {nid} is not reachable from either family root",
            )

    if (actual_terminal, actual_label, actual_hole) != (
        entry_count,
        label_count,
        hole_count,
    ):
        raise PackageError(
            REASON_COUNT_MISMATCH,
            f"header counts (entries={entry_count}, labels={label_count}, "
            f"holes={hole_count}) do not match graph "
            f"(entries={actual_terminal}, labels={actual_label}, holes={actual_hole})",
        )

    return pkg
