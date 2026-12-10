"""Command line interface for ownet.

Examples
--------
Start the service::

    python -m ownet.cli serve --host 0.0.0.0 --port 8080 --data-dir /data

Compile a spec (JSON array or ``{"entries": [...]}`` / JSONL)::

    python -m ownet.cli compile --spec spec.json --out lib.ownpkg --compress

Inspect a package::

    python -m ownet.cli inspect lib.ownpkg [--entries 20]

Cut a sub-package by CIDR::

    python -m ownet.cli cut --in big.ownpkg --cidr 10.42.0.0/16 --out cut.ownpkg
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, format as fmt
from .compiler import CompileError, compile_entries, parse_spec_file
from .cut import cut_package
from .format import PackageError, load_package
from .server import serve


def _cmd_serve(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or os.environ.get("OWNET_DATA_DIR", "ownet-data")
    host = args.host or os.environ.get("OWNET_HOST", "127.0.0.1")
    port = int(args.port or os.environ.get("OWNET_PORT", "8080"))
    return serve(host, port, data_dir)


def _cmd_compile(args: argparse.Namespace) -> int:
    try:
        entries = parse_spec_file(args.spec)
        data, meta = compile_entries(entries, compress=args.compress)
    except CompileError as exc:
        print(json.dumps({"ok": False, **exc.to_dict()}, ensure_ascii=False),
              file=sys.stderr)
        return 2
    if args.out and args.out != "-":
        Path(args.out).write_bytes(data)
        meta["out"] = args.out
    else:
        sys.stdout.buffer.write(data)
    print(json.dumps({"ok": True, **meta}, ensure_ascii=False), file=sys.stderr)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.package)
    data = path.read_bytes()
    try:
        pkg = load_package(data)
    except PackageError as exc:
        print(json.dumps({"ok": False, **exc.to_dict()}, ensure_ascii=False),
              file=sys.stderr)
        return 2
    h = pkg.header
    info = {
        "file": str(path),
        "bytes": len(data),
        "magic": fmt.MAGIC.decode("ascii"),
        "format_version": 1,
        "flags": h.flags,
        "compressed": h.compressed,
        "node_count": h.node_count,
        "string_count": h.string_count,
        "root4": h.root4,
        "root6": h.root6,
        "entry_count": h.entry_count,
        "label_count": h.label_count,
        "hole_count": h.hole_count,
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    if args.entries:
        shown = 0
        for family, depth, path, is_hole, vid in pkg.enumerate_terminals():
            cidr = fmt.cidr_text(family, path, depth)
            if is_hole:
                value = {"hole": True}
            else:
                value = {"label": pkg.label(vid)}
            print(json.dumps({"cidr": cidr, **value}, ensure_ascii=False))
            shown += 1
            if shown >= args.entries:
                break
    return 0


def _cmd_cut(args: argparse.Namespace) -> int:
    data = Path(args.package).read_bytes()
    try:
        pkg = load_package(data)
        out, meta = cut_package(pkg, args.cidr, compress=args.compress)
    except (PackageError, CompileError) as exc:
        print(json.dumps({"ok": False, **exc.to_dict()}, ensure_ascii=False),
              file=sys.stderr)
        return 2
    if args.out and args.out != "-":
        Path(args.out).write_bytes(out)
        meta["out"] = args.out
    else:
        sys.stdout.buffer.write(out)
    print(json.dumps({"ok": True, **meta, "package_bytes": len(out)},
                     ensure_ascii=False), file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m ownet.cli",
                                description="Ownet dual-stack IP ownership tools")
    p.add_argument("--version", action="version", version=f"ownet {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the HTTP service")
    s.add_argument("--host", default=None)
    s.add_argument("--port", default=None, type=int)
    s.add_argument("--data-dir", default=None)
    s.set_defaults(func=_cmd_serve)

    c = sub.add_parser("compile", help="compile a spec file into a package")
    c.add_argument("--spec", required=True, help="JSON array / {'entries': [...]} / JSONL")
    c.add_argument("--out", default="-", help="output package path ('-' = stdout)")
    c.add_argument("--compress", action="store_true", help="zlib-compress the body")
    c.set_defaults(func=_cmd_compile)

    i = sub.add_parser("inspect", help="validate and summarize a package")
    i.add_argument("package")
    i.add_argument("--entries", type=int, default=0,
                   help="print up to N terminal CIDR entries")
    i.set_defaults(func=_cmd_inspect)

    cu = sub.add_parser("cut", help="cut a sub-package by CIDR")
    cu.add_argument("--in", dest="package", required=True)
    cu.add_argument("--cidr", required=True)
    cu.add_argument("--out", default="-")
    cu.add_argument("--compress", action="store_true")
    cu.set_defaults(func=_cmd_cut)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
