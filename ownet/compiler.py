"""Compile CIDR + label/hole specifications into an OWNETPK1 package.

The compiler is the only supported way to author packages from human-readable
specs.  It enforces the semantic rules that the binary reader cannot infer
after the trie has been merged:

* CIDRs must parse as canonical networks; host bits set -> ``host_bits_set``.
* Labels must be non-empty UTF-8 strings.
* The same canonical CIDR carrying two different values ->
  ``conflicting_values``.  Repeating the identical value is idempotent.
"""

from __future__ import annotations

import ipaddress
from array import array
from dataclasses import dataclass
from typing import Any, Iterable

from . import format as fmt


class CompileError(ValueError):
    """A spec failed semantic validation."""

    def __init__(self, reason: str, message: str, cidr: str | None = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.cidr = cidr

    def to_dict(self) -> dict:
        d = {"error": "compile_failed", "reason": self.reason, "message": self.message}
        if self.cidr is not None:
            d["cidr"] = self.cidr
        return d


@dataclass(frozen=True)
class ParsedEntry:
    cidr_text: str
    family: int
    network_int: int  # canonical network address as integer (top-bit aligned)
    prefix_len: int
    label: str | None  # None for holes
    is_hole: bool

    @property
    def key(self) -> tuple[int, int, int]:
        return (self.family, self.network_int, self.prefix_len)


def parse_cidr(cidr: Any) -> tuple[int, int, int, str]:
    """Validate and canonicalize a CIDR string.

    Returns ``(family, network_int, prefix_len, canonical_text)``.
    Host bits being nonzero is a 422 ``host_bits_set`` error.
    """
    if not isinstance(cidr, str) or not cidr.strip():
        raise CompileError("bad_cidr", f"CIDR must be a non-empty string, got {cidr!r}")
    text = cidr.strip()
    try:
        # strict=True rejects host bits set.
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        # Distinguish host-bit violations from malformed syntax.
        try:
            loose = ipaddress.ip_network(text, strict=False)
        except ValueError:
            loose = None
        if loose is not None and loose.prefixlen == _prefix_len_of(text):
            raise CompileError(
                "host_bits_set",
                f"CIDR {text!r} has nonzero host bits; canonical network is "
                f"{loose.with_prefixlen}",
                cidr=text,
            ) from exc
        raise CompileError("bad_cidr", f"invalid CIDR {text!r}: {exc}", cidr=text) from exc

    network_int = int(net.network_address)
    return net.version, network_int, net.prefixlen, str(net)


def _prefix_len_of(text: str) -> int | None:
    if "/" not in text:
        return None
    try:
        return int(text.rsplit("/", 1)[1])
    except ValueError:
        return None


def normalize_entry(raw: Any) -> ParsedEntry:
    """Validate one entry object: ``{"cidr": ..., "label": ...}`` or
    ``{"cidr": ..., "hole": true}``."""
    if not isinstance(raw, dict):
        raise CompileError("bad_parameter", f"entry must be an object, got {type(raw).__name__}")

    cidr = raw.get("cidr")
    family, net_int, plen, canonical = parse_cidr(cidr)

    is_hole = bool(raw.get("hole", False))
    label = raw.get("label", None)

    if is_hole:
        if label is not None:
            raise CompileError(
                "bad_parameter",
                f"entry {canonical!r} cannot be both a hole and carry a label",
                cidr=canonical,
            )
        return ParsedEntry(canonical, family, net_int, plen, None, True)

    if not isinstance(label, str):
        raise CompileError(
            "empty_label",
            f"entry {canonical!r} needs a non-empty UTF-8 label string",
            cidr=canonical,
        )
    if len(label.encode("utf-8", errors="strict")) == 0:
        raise CompileError("empty_label", f"label for {canonical!r} is empty", cidr=canonical)
    if not label:
        raise CompileError("empty_label", f"label for {canonical!r} is empty", cidr=canonical)
    return ParsedEntry(canonical, family, net_int, plen, label, False)


def _value_signature(entry: ParsedEntry) -> tuple[str, str | None]:
    if entry.is_hole:
        return ("hole", None)
    return ("label", entry.label)


def resolve_entries(entries: Iterable[Any]) -> list[ParsedEntry]:
    """Parse entries and enforce canonical semantics + conflict rules."""
    parsed: list[ParsedEntry] = []
    # key -> (signature, first canonical cidr)
    seen: dict[tuple[int, int, int], tuple[tuple[str, str | None], str]] = {}
    for raw in entries:
        e = normalize_entry(raw)
        sig = _value_signature(e)
        prior = seen.get(e.key)
        if prior is not None:
            prior_sig, prior_cidr = prior
            if prior_sig != sig:
                raise CompileError(
                    "conflicting_values",
                    f"same CIDR {e.cidr_text!r} mapped to different values: "
                    f"{_describe(prior_sig)} (from {prior_cidr}) vs {_describe(sig)}",
                    cidr=e.cidr_text,
                )
            # Identical duplicate: idempotent, skip.
            continue
        seen[e.key] = (sig, e.cidr_text)
        parsed.append(e)
    return parsed


def _describe(sig: tuple[str, str | None]) -> str:
    kind, value = sig
    if kind == "hole":
        return "hole exemption"
    return f"label {value!r}"


class _TrieBuilder:
    """Compact parallel-array binary trie builder."""

    def __init__(self) -> None:
        self.flags = bytearray()
        self.child0 = array("I")
        self.child1 = array("I")
        self.value = array("I")
        self.labels: list[str] = []
        self.label_ids: dict[str, int] = {}
        self.root4 = fmt.NODE_NONE
        self.root6 = fmt.NODE_NONE
        self.entry_count = 0
        self.label_count = 0
        self.hole_count = 0

    def new_node(self) -> int:
        nid = len(self.flags)
        self.flags.append(0)
        self.child0.append(fmt.NODE_NONE)
        self.child1.append(fmt.NODE_NONE)
        self.value.append(fmt.NODE_NONE)
        return nid

    def label_id(self, label: str) -> int:
        sid = self.label_ids.get(label)
        if sid is None:
            sid = len(self.labels)
            self.label_ids[label] = sid
            self.labels.append(label)
        return sid

    def root_for(self, family: int) -> int:
        if family == 4:
            if self.root4 == fmt.NODE_NONE:
                self.root4 = self.new_node()
            return self.root4
        if self.root6 == fmt.NODE_NONE:
            self.root6 = self.new_node()
        return self.root6

    def insert(self, e: ParsedEntry) -> None:
        max_bits = fmt.IPV4_MAX_BITS if e.family == 4 else fmt.IPV6_MAX_BITS
        root = self.root_for(e.family)
        nid = root
        # Walk the prefix bits.  network_int is the canonical address integer
        # whose top `prefix_len` bits are the prefix.
        for bit_pos in range(e.prefix_len):
            bit = (e.network_int >> (max_bits - 1 - bit_pos)) & 1
            if bit == 0:
                child = self.child0[nid]
                if child == fmt.NODE_NONE:
                    child = self.new_node()
                    self.child0[nid] = child
            else:
                child = self.child1[nid]
                if child == fmt.NODE_NONE:
                    child = self.new_node()
                    self.child1[nid] = child
            nid = child

        f = self.flags[nid]
        already_terminal = bool(f & fmt.NODE_FLAG_TERMINAL)
        self.flags[nid] = f | fmt.NODE_FLAG_TERMINAL
        if e.is_hole:
            self.flags[nid] |= fmt.NODE_FLAG_HOLE
            self.value[nid] = fmt.NODE_NONE
            if not already_terminal:
                self.entry_count += 1
                self.hole_count += 1
        else:
            self.flags[nid] &= ~fmt.NODE_FLAG_HOLE
            sid = self.label_id(e.label or "")
            self.value[nid] = sid
            if not already_terminal:
                self.entry_count += 1
                self.label_count += 1

    def serialize(self, compress: bool = False) -> bytes:
        node_count = len(self.flags)
        records = bytearray(node_count * fmt.NODE_REC.size)
        for nid in range(node_count):
            fmt.NODE_REC.pack_into(
                records,
                nid * fmt.NODE_REC.size,
                self.flags[nid],
                self.child0[nid],
                self.child1[nid],
                self.value[nid],
            )
        blobs = [label.encode("utf-8") for label in self.labels]
        return fmt.build_file(
            node_records=bytes(records),
            label_blobs=blobs,
            root4=self.root4,
            root6=self.root6,
            entry_count=self.entry_count,
            label_count=self.label_count,
            hole_count=self.hole_count,
            compress=compress,
        )


def compile_entries(entries: Iterable[Any], compress: bool = False) -> tuple[bytes, dict]:
    """Compile raw spec entries to a package; returns ``(bytes, meta)``."""
    parsed = resolve_entries(entries)
    builder = _TrieBuilder()
    for e in parsed:
        builder.insert(e)
    data = builder.serialize(compress=compress)
    meta = {
        "entries": builder.entry_count,
        "label_entries": builder.label_count,
        "holes": builder.hole_count,
        "nodes": len(builder.flags),
        "strings": len(builder.labels),
        "bytes": len(data),
        "compressed": compress,
    }
    return data, meta


def parse_spec_file(path: str) -> list[Any]:
    """Load a spec from a JSON file (object with ``entries`` or a bare array)
    or a JSONL file (one entry object per line)."""
    import json
    from pathlib import Path

    text = Path(path).read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        obj = json.loads(text)
        if isinstance(obj, list):
            return obj
        if isinstance(obj, dict) and isinstance(obj.get("entries"), list):
            return obj["entries"]
        raise CompileError("bad_parameter", "spec JSON must be an array or {'entries': [...]}")
    # JSONL
    out: list[Any] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise CompileError("bad_parameter", f"invalid JSONL on line {lineno}: {exc}") from exc
    return out
