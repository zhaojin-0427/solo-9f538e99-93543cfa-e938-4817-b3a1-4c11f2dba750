"""Cut a self-contained sub-package out of an existing package by CIDR.

The cut package contains every terminal entry inside the requested CIDR plus
the longest ancestor entry covering the cut network (a label *or* a hole).
That anchor preserves parent inheritance semantics, including the rule that a
hole shadows its ancestors and never falls back.  For any address inside the
cut CIDR the cut package therefore yields exactly the same longest-prefix
result as the source package.
"""

from __future__ import annotations

from . import format as fmt
from .compiler import CompileError, compile_entries, parse_cidr


def cut_package(pkg: fmt.Package, cidr: str, compress: bool = False) -> tuple[bytes, dict]:
    family, cut_int, cut_plen, cut_canonical = parse_cidr(cidr)
    max_bits = fmt.IPV4_MAX_BITS if family == 4 else fmt.IPV6_MAX_BITS
    cut_top = cut_int >> (max_bits - cut_plen) if cut_plen else 0

    specs: list[dict] = []
    within: list[tuple[int, int, int, bool, int]] = []
    # candidate ancestor: (prefix_len, path_int, is_hole, value_id)
    ancestors: list[tuple[int, int, bool, int]] = []

    for fam, depth, path, is_hole, vid in pkg.enumerate_terminals():
        if fam != family:
            continue
        # Compare the top cut_plen bits of every candidate against the cut.
        path_cut_top = path >> (max_bits - cut_plen) if cut_plen else 0
        if depth >= cut_plen and path_cut_top == cut_top:
            within.append((fam, depth, path, is_hole, vid))
            specs.append(_entry_spec(pkg, fam, depth, path, is_hole, vid))
        elif depth < cut_plen:
            # Does this shorter prefix cover the cut network?  Compare the
            # top `depth` bits of both addresses.
            path_top = path >> (max_bits - depth) if depth else 0
            cut_top_at_depth = cut_int >> (max_bits - depth) if depth else 0
            if path_top == cut_top_at_depth:
                ancestors.append((depth, path, is_hole, vid))

    anchor = None
    if ancestors:
        anchor = max(ancestors, key=lambda a: a[0])
        a_depth, a_path, a_hole, a_vid = anchor
        # Avoid duplicating an entry that is already in `within` (cannot
        # happen because anchor depth < cut_plen <= within depth).
        specs.insert(0, _entry_spec(pkg, family, a_depth, a_path, a_hole, a_vid))

    if not specs:
        raise CompileError(
            "bad_parameter",
            f"CIDR {cut_canonical!r} contains no entries in the source package",
            cidr=cut_canonical,
        )

    data, meta = compile_entries(specs, compress=compress)
    meta["cut_cidr"] = cut_canonical
    meta["within_entries"] = len(within)
    meta["ancestor_anchor"] = (
        fmt.cidr_text(family, anchor[1], anchor[0]) if anchor else None
    )
    return data, meta


def _entry_spec(pkg: fmt.Package, family: int, depth: int, path: int,
                is_hole: bool, value_id: int) -> dict:
    cidr = fmt.cidr_text(family, path, depth)
    if is_hole:
        return {"cidr": cidr, "hole": True}
    return {"cidr": cidr, "label": pkg.label(value_id)}
