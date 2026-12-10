"""Deterministic fixture generation for ownet verification.

Produces, under a samples directory::

    good/good_dual_stack_200k.ownpkg      200,000 nested dual-stack entries
    good/good_200k.spec.jsonl            the exact source spec (one entry/line)
    good/manifest.json                    counts, sizes, sha256, probe plan
    bad/<reason>.ownpkg                   one package per validation defect
    bad/manifest.json                     file -> expected HTTP reason
    bad_specs/*.json                      semantic compile failures
    cut/cut_10.42.0.0_16.ownpkg           /16 sub-package (<= 128 KiB)
    cut/manifest.json                     cut metadata + probe pairs

The construction is fully deterministic (no randomness) so the self-check can
rebuild the same spec and an independent reference trie.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import struct
import zlib
from pathlib import Path

from . import format as fmt
from .compiler import compile_entries
from .cut import cut_package

GOOD_NAME = "good_dual_stack_200k"
CUT_CIDR = "10.42.0.0/16"
TARGET_ENTRIES = 200_000


class SpecBuilder:
    """Ordered, canonical-CIDR-keyed spec with intentional hole overrides."""

    def __init__(self) -> None:
        self.spec: dict[str, dict] = {}
        self.order: list[str] = []

    def add(self, cidr: str, label: str | None = None, hole: bool = False) -> str:
        net = ipaddress.ip_network(cidr, strict=True)
        canon = str(net)
        if hole:
            entry = {"cidr": canon, "hole": True}
        else:
            entry = {"cidr": canon, "label": label or f"label-{len(self.spec):07d}"}
        if canon not in self.spec:
            self.order.append(canon)
        self.spec[canon] = entry
        return canon

    def entries(self) -> list[dict]:
        return [self.spec[c] for c in self.order]

    def __len__(self) -> int:
        return len(self.spec)


def build_good_spec() -> SpecBuilder:
    b = SpecBuilder()

    # ---- IPv4 core anchors ------------------------------------------------
    b.add("10.0.0.0/8", label="core-v4-10")
    b.add("172.16.0.0/12", label="core-v4-17216")
    b.add("192.168.0.0/16", label="core-v4-192168")

    # ---- 10/8: all 256 /16 networks --------------------------------------
    for a in range(256):
        b.add(f"10.{a}.0.0/16", label=f"v4-p16-{a:03d}")

    # ---- 10/8: all 65,536 /24 networks -----------------------------------
    for a in range(256):
        for c in range(256):
            b.add(f"10.{a}.{c}.0/24", label=f"v4-p24-{a:03d}-{c:03d}")

    # Intentional exemption holes (override the bulk labels at same CIDR).
    b.add("10.1.1.0/24", hole=True)
    b.add("10.2.2.0/24", hole=True)
    b.add("10.42.99.0/24", hole=True)

    # ---- /25 leaves under the first 64 second-octet groups ---------------
    for a in range(64):
        for c in range(256):
            b.add(f"10.{a}.{c}.0/25", label=f"v4-p25lo-{a:03d}-{c:03d}")
            b.add(f"10.{a}.{c}.128/25", label=f"v4-p25hi-{a:03d}-{c:03d}")

    # Recognizable deep labels inside the hole/cut zones (override bulk).
    b.add("10.1.1.0/25", label="deep-hole-10-1-1-lo")
    b.add("10.1.1.128/25", label="deep-hole-10-1-1-hi")
    b.add("10.42.7.0/25", label="cut-deep-42-7-lo")
    b.add("10.42.7.128/25", label="cut-deep-42-7-hi")
    b.add("10.42.99.0/25", label="cut-deep-42-99-lo")
    b.add("10.42.99.128/25", label="cut-deep-42-99-hi")

    # ---- 192.168.0.0/16: all 256 /24 -------------------------------------
    for i in range(256):
        b.add(f"192.168.{i}.0/24", label=f"v4-c192-{i:03d}")
    b.add("192.168.200.0/24", hole=True)

    # ---- 172.16/12: 64 /24 + a hole with a deeper label -------------------
    for i in range(64):
        b.add(f"172.16.{i}.0/24", label=f"v4-c17216-{i:03d}")
    b.add("172.16.5.0/24", hole=True)
    b.add("172.16.5.0/25", label="deep-hole-17216-5")

    # ---- IPv6 core + hierarchical blocks ---------------------------------
    b.add("2001:db8::/32", label="core-v6-db8")
    for i in range(512):
        b.add(f"2001:db8:{i:04x}::/48", label=f"v6-p48-{i:04x}")
    for i in range(512):
        for j in range(8):
            b.add(f"2001:db8:{i:04x}:{j << 8:04x}::/56",
                  label=f"v6-p56-{i:04x}-{j:02x}")
    for i in range(512):
        for j in range(8):
            for k in range(8):
                g4 = (j << 8) | k
                b.add(f"2001:db8:{i:04x}:{g4:04x}::/64",
                      label=f"v6-p64-{i:04x}-{j:02x}-{k:02x}")

    # ---- Pad with a dense nested /48 block until exactly TARGET ----------
    if len(b) < TARGET_ENTRIES:
        b.add("2001:db8:eeee::/48", label="pad-v6-eeee")
        slot = 0
        while len(b) < TARGET_ENTRIES:
            if slot >= 0x10000:  # pragma: no cover - target fits
                raise RuntimeError("pad block exhausted")
            b.add(f"2001:db8:eeee:{slot:04x}::/64",
                  label=f"pad-v6-eeee-{slot:00000d}")
            slot += 1

    if len(b) != TARGET_ENTRIES:
        raise RuntimeError(f"good spec has {len(b)} entries, expected {TARGET_ENTRIES}")
    return b


# ---------------------------------------------------------------------------
# Independent reference trie used only to mint manifest probes
# ---------------------------------------------------------------------------

class ReferenceTrie:
    """Simple dict-node binary trie (independent of the compact format)."""

    def __init__(self) -> None:
        self.root: dict = {"4": {}, "6": {}}

    def insert(self, cidr: str, value: dict) -> None:
        net = ipaddress.ip_network(cidr, strict=True)
        fam = str(net.version)
        node = self.root[fam]
        bits = f"{int(net.network_address):0{net.max_prefixlen}b}"[: net.prefixlen]
        for bit in bits:
            node = node.setdefault(bit, {})
        node["v"] = value

    def lookup(self, ip: str) -> dict | None:
        addr = ipaddress.ip_address(ip)
        fam = str(addr.version)
        bits = f"{int(addr):0{addr.max_prefixlen}b}"
        node = self.root[fam]
        best = None
        if "v" in node:
            best = node["v"]
        for bit in bits:
            nxt = node.get(bit)
            if nxt is None:
                break
            node = nxt
            if "v" in node:
                best = node["v"]
        return best


def build_probe_plan(entries: list[dict], count: int = 600) -> list[dict]:
    """Deterministic probes: one host inside each of a spread of entries plus
    special hole-boundary addresses."""
    trie = ReferenceTrie()
    for e in entries:
        trie.insert(e["cidr"], e)

    probes: list[dict] = []

    def add(ip: str) -> None:
        expected = trie.lookup(ip)
        probes.append({"ip": ip, "expected": expected})

    # Hand-picked semantic edge cases.
    edge_ips = [
        "10.0.0.1", "10.0.255.255",          # core /8 label
        "10.1.1.1", "10.1.1.127",            # inside hole /24 but /25 label lo
        "10.1.1.128", "10.1.1.200",          # /25 hi label then hole side?
        "10.1.1.255",                         # hole /24, no deeper match at .255?
        "10.2.2.10", "10.2.2.250",           # pure hole -> miss, no /8 fallback
        "10.42.0.1", "10.42.7.1", "10.42.7.200",
        "10.42.99.1", "10.42.99.127",
        "10.42.99.128", "10.42.99.250",
        "172.16.5.10", "172.16.5.200",
        "192.168.200.1", "192.168.1.1",
        "2001:db8::1",
        "2001:db8:0:0::1",
        "2001:db8:0001:0100::5",
        "2001:db8:0001:0101::9",
        "2001:db8:eeee:1234::1",
        "2001:db8:eeee:ffff::1",
        "8.8.8.8", "1.1.1.1", "223.5.5.5",
        "2606:4700:4700::1111",
    ]
    for ip in edge_ips:
        add(ip)

    # Deterministic spread across the bulk entries.
    step = max(1, len(entries) // count)
    for i in range(0, len(entries), step):
        e = entries[i]
        net = ipaddress.ip_network(e["cidr"], strict=True)
        # A host address inside the network (or network address for /32).
        if net.prefixlen == net.max_prefixlen:
            host = net.network_address
        else:
            host = net.network_address + 1
        add(str(host))
        if len(probes) >= count:
            break
    return probes


# ---------------------------------------------------------------------------
# Bad package crafting
# ---------------------------------------------------------------------------

def _assemble_raw(*, flags: int, stored_body: bytes, body_raw_len: int | None,
                  node_count: int, string_count: int, root4: int, root6: int,
                  entry_count: int = 0, label_count: int = 0,
                  hole_count: int = 0) -> bytes:
    h = fmt.Header(
        flags=flags,
        body_len=len(stored_body),
        body_raw_len=len(stored_body) if body_raw_len is None else body_raw_len,
        node_count=node_count,
        string_count=string_count,
        root4=root4,
        root6=root6,
        entry_count=entry_count,
        label_count=label_count,
        hole_count=hole_count,
    )
    header = fmt.pack_header(h)
    crc = zlib.crc32(header + stored_body) & 0xFFFFFFFF
    return header + stored_body + struct.pack("<I", crc)


def _records_blob(records: list[tuple[int, int, int, int]]) -> bytes:
    buf = bytearray(len(records) * fmt.NODE_REC.size)
    for i, rec in enumerate(records):
        fmt.NODE_REC.pack_into(buf, i * fmt.NODE_REC.size, *rec)
    return bytes(buf)


def _valid_base_package() -> bytes:
    data, _meta = compile_entries([
        {"cidr": "10.0.0.0/8", "label": "base-core"},
        {"cidr": "10.1.0.0/16", "label": "base-net"},
        {"cidr": "10.1.1.0/24", "hole": True},
        {"cidr": "2001:db8::/32", "label": "base-v6"},
    ], compress=False)
    return data


def craft_bad_packages() -> dict[str, bytes]:
    """Return ``{filename: package_bytes}`` for every defect class."""
    base = _valid_base_package()
    out: dict[str, bytes] = {}

    # 1. Bad magic.
    out["bad_magic.ownpkg"] = b"BADMAGIC" + base[8:]

    # 2. Truncation (drop the tail so declared length exceeds file length).
    out["bad_truncated.ownpkg"] = base[: len(base) - 12]

    # 3. Trailing remainder after the CRC.
    out["bad_trailing_bytes.ownpkg"] = base + b"\x00" * 7

    # 4. Checksum mismatch (flip a body byte, leave CRC untouched).
    bad_crc = bytearray(base)
    flip_off = 64 + 30
    bad_crc[flip_off] ^= 0xFF
    out["bad_checksum.ownpkg"] = bytes(bad_crc)

    # 5. Child reference out of bounds.
    recs = [(0, 0x12345678, fmt.NODE_NONE, fmt.NODE_NONE)]
    out["bad_out_of_bounds.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs), body_raw_len=None,
        node_count=1, string_count=0, root4=0, root6=fmt.NODE_NONE)

    # 6. Node cycle (two nodes point at each other).
    recs = [
        (0, 1, fmt.NODE_NONE, fmt.NODE_NONE),
        (0, 0, fmt.NODE_NONE, fmt.NODE_NONE),
    ]
    out["bad_cycle.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs), body_raw_len=None,
        node_count=2, string_count=0, root4=0, root6=fmt.NODE_NONE)

    # 7. Self reference cycle.
    recs = [(0, 0, fmt.NODE_NONE, fmt.NODE_NONE)]
    out["bad_self_cycle.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs), body_raw_len=None,
        node_count=1, string_count=0, root4=0, root6=fmt.NODE_NONE)

    # 8. IPv4 depth beyond 32 (34-node chain, terminal at depth 33).
    n = 34
    recs = []
    for i in range(n - 1):
        recs.append((0, i + 1, fmt.NODE_NONE, fmt.NODE_NONE))
    recs.append((fmt.NODE_FLAG_TERMINAL, fmt.NODE_NONE, fmt.NODE_NONE, 0))
    pool = struct.pack("<I", 4) + b"deep"
    out["bad_depth_v4.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs) + pool, body_raw_len=None,
        node_count=n, string_count=1, root4=0, root6=fmt.NODE_NONE,
        entry_count=1, label_count=1)

    # 9. IPv6 depth beyond 128 (130-node chain, terminal at depth 129).
    n = 130
    recs = []
    for i in range(n - 1):
        recs.append((0, i + 1, fmt.NODE_NONE, fmt.NODE_NONE))
    recs.append((fmt.NODE_FLAG_TERMINAL, fmt.NODE_NONE, fmt.NODE_NONE, 0))
    pool = struct.pack("<I", 4) + b"deep"
    out["bad_depth_v6.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs) + pool, body_raw_len=None,
        node_count=n, string_count=1, root4=fmt.NODE_NONE, root6=0,
        entry_count=1, label_count=1)

    # 10. Invalid UTF-8 in a referenced label.
    recs = [(fmt.NODE_FLAG_TERMINAL, fmt.NODE_NONE, fmt.NODE_NONE, 0)]
    pool = struct.pack("<I", 2) + b"\xff\xfe"
    out["bad_utf8.ownpkg"] = _assemble_raw(
        flags=0, stored_body=_records_blob(recs) + pool, body_raw_len=None,
        node_count=1, string_count=1, root4=0, root6=fmt.NODE_NONE,
        entry_count=1, label_count=1)

    # 11. Declared zlib stream but garbage payload.
    garbage = b"this-is-not-a-zlib-stream"
    out["bad_compression.ownpkg"] = _assemble_raw(
        flags=fmt.FLAG_BODY_ZLIB, stored_body=garbage, body_raw_len=0,
        node_count=0, string_count=0, root4=fmt.NODE_NONE,
        root6=fmt.NODE_NONE)

    # 12. Decompression bomb exceeding MAX_RAW_BODY (16 MiB).
    bomb_raw = b"\x00" * (20 * 1024 * 1024)
    bomb_stored = zlib.compress(bomb_raw, level=9)
    out["bad_decompress_limit.ownpkg"] = _assemble_raw(
        flags=fmt.FLAG_BODY_ZLIB, stored_body=bomb_stored,
        body_raw_len=len(bomb_raw), node_count=0, string_count=0,
        root4=fmt.NODE_NONE, root6=fmt.NODE_NONE)

    return out


BAD_EXPECTED_REASON = {
    "bad_magic.ownpkg": "bad_magic",
    "bad_truncated.ownpkg": "truncated",
    "bad_trailing_bytes.ownpkg": "trailing_bytes",
    "bad_checksum.ownpkg": "checksum_mismatch",
    "bad_out_of_bounds.ownpkg": "out_of_bounds",
    "bad_cycle.ownpkg": "cycle",
    "bad_self_cycle.ownpkg": "cycle",
    "bad_depth_v4.ownpkg": "depth_exceeded",
    "bad_depth_v6.ownpkg": "depth_exceeded",
    "bad_utf8.ownpkg": "bad_utf8",
    "bad_compression.ownpkg": "bad_compression",
    "bad_decompress_limit.ownpkg": "decompression_limit",
}


BAD_SPECS = {
    "host_bits.json": [{"cidr": "10.0.0.1/8", "label": "host-bit"}],
    "conflict_values.json": [
        {"cidr": "10.0.0.0/8", "label": "First"},
        {"cidr": "10.0.0.0/8", "label": "Second"},
    ],
    "label_and_hole.json": [
        {"cidr": "10.0.0.0/8", "label": "Both"},
        {"cidr": "10.0.0.0/8", "hole": True},
    ],
    "empty_label.json": [{"cidr": "10.0.0.0/8", "label": ""}],
    "bad_cidr.json": [{"cidr": "10.0.0.999/8", "label": "x"}],
    "bad_ip_family.json": [{"cidr": "not-a-cidr", "label": "x"}],
}

BAD_SPEC_EXPECTED = {
    "host_bits.json": "host_bits_set",
    "conflict_values.json": "conflicting_values",
    "label_and_hole.json": "conflicting_values",
    "empty_label.json": "empty_label",
    "bad_cidr.json": "bad_cidr",
    "bad_ip_family.json": "bad_cidr",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_all_samples(samples_dir: str | Path) -> dict:
    root = Path(samples_dir)
    good_dir = root / "good"
    bad_dir = root / "bad"
    spec_dir = root / "bad_specs"
    cut_dir = root / "cut"
    for d in (good_dir, bad_dir, spec_dir, cut_dir):
        d.mkdir(parents=True, exist_ok=True)

    report: dict = {"samples_dir": str(root), "artifacts": {}}

    # ---- Good 200k package ----------------------------------------------
    spec = build_good_spec()
    entries = spec.entries()
    pkg_bytes, meta = compile_entries(entries, compress=True)
    good_path = good_dir / f"{GOOD_NAME}.ownpkg"
    good_path.write_bytes(pkg_bytes)

    spec_jsonl = good_dir / f"{GOOD_NAME}.spec.jsonl"
    with open(spec_jsonl, "w", encoding="utf-8") as fh:
        for e in entries:
            fh.write(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n")

    probes = build_probe_plan(entries, count=600)
    good_manifest = {
        "package": good_path.name,
        "spec_jsonl": spec_jsonl.name,
        "target_entries": TARGET_ENTRIES,
        "entry_count": meta["entries"],
        "label_entries": meta["label_entries"],
        "holes": meta["holes"],
        "nodes": meta["nodes"],
        "strings": meta["strings"],
        "compressed": meta["compressed"],
        "package_bytes": len(pkg_bytes),
        "package_limit_bytes": 4 * 1024 * 1024,
        "package_within_limit": len(pkg_bytes) <= 4 * 1024 * 1024,
        "sha256": hashlib.sha256(pkg_bytes).hexdigest(),
        "probe_count": len(probes),
        "probes": probes,
        "regenerate": "python3 scripts/generate_samples.py --out samples",
    }
    (good_dir / "manifest.json").write_text(
        json.dumps(good_manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    report["artifacts"]["good"] = {
        "path": str(good_path), "bytes": len(pkg_bytes), "meta": meta}

    # ---- Bad packages ----------------------------------------------------
    bad_manifest = []
    for filename, data in craft_bad_packages().items():
        p = bad_dir / filename
        p.write_bytes(data)
        bad_manifest.append({
            "file": f"bad/{filename}",
            "bytes": len(data),
            "expected_reason": BAD_EXPECTED_REASON[filename],
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    (bad_dir / "manifest.json").write_text(
        json.dumps({"packages": bad_manifest}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    report["artifacts"]["bad"] = bad_manifest

    # ---- Bad spec files --------------------------------------------------
    spec_manifest = []
    for filename, entries2 in BAD_SPECS.items():
        p = spec_dir / filename
        p.write_text(json.dumps({"entries": entries2}, ensure_ascii=False, indent=2),
                     encoding="utf-8")
        spec_manifest.append({
            "file": f"bad_specs/{filename}",
            "expected_reason": BAD_SPEC_EXPECTED[filename],
        })
    (spec_dir / "manifest.json").write_text(
        json.dumps({"specs": spec_manifest}, ensure_ascii=False, indent=2),
        encoding="utf-8")

    # ---- Cut /16 sub-package --------------------------------------------
    pkg = fmt.load_package(pkg_bytes)
    cut_bytes, cut_meta = cut_package(pkg, CUT_CIDR, compress=False)
    cut_path = cut_dir / f"cut_{CUT_CIDR.replace('.', '_').replace('/', '_')}.ownpkg"
    cut_path.write_bytes(cut_bytes)
    cut_manifest = {
        "source_package": f"good/{GOOD_NAME}.ownpkg",
        "cut_cidr": CUT_CIDR,
        "package": cut_path.name,
        "bytes": len(cut_bytes),
        "limit_bytes": 128 * 1024,
        "within_limit": len(cut_bytes) <= 128 * 1024,
        "sha256": hashlib.sha256(cut_bytes).hexdigest(),
        "cut_meta": cut_meta,
        "note": "Cut package keeps the longest ancestor anchor so in-subnet "
                "LPM results match the source exactly.",
    }
    (cut_dir / "manifest.json").write_text(
        json.dumps(cut_manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    report["artifacts"]["cut"] = {
        "path": str(cut_path), "bytes": len(cut_bytes), "meta": cut_meta}

    # ---- Top-level manifest ----------------------------------------------
    top = {
        "format": "OWNETPK1",
        "generated_by": "ownet.fixtures",
        "good_package_limit": "4 MiB",
        "cut_package_limit": "128 KiB for the /16 sample",
        "good": {
            "path": f"good/{good_path.name}",
            "bytes": len(pkg_bytes),
            "entries": meta["entries"],
            "sha256": good_manifest["sha256"],
        },
        "bad_packages": [b["file"] for b in bad_manifest],
        "bad_specs": [s["file"] for s in spec_manifest],
        "cut": {
            "path": f"cut/{cut_path.name}",
            "bytes": len(cut_bytes),
            "cidr": CUT_CIDR,
        },
        "selfcheck": "python3 scripts/selfcheck.py --output-dir /tmp/solo-check.XXXX",
    }
    (root / "manifest.json").write_text(
        json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    report["top_manifest"] = str(root / "manifest.json")
    return report
