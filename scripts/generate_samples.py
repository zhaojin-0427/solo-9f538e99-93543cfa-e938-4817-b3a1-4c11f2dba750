#!/usr/bin/env python3
"""Generate all required deliverable samples into <out> (default: /workspace/samples).

Usage:
    python3 scripts/generate_samples.py [--out samples]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ownet.fixtures import write_all_samples  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ownet sample packages")
    parser.add_argument("--out", default=str(REPO_ROOT / "samples"),
                        help="output samples directory (default: <repo>/samples)")
    args = parser.parse_args()

    report = write_all_samples(args.out)
    print(f"[generate_samples] wrote samples to {args.out}")
    good = report["artifacts"]["good"]
    print(f"  good 200k package: {good['bytes']} bytes "
          f"(nodes={good['meta']['nodes']}, compressed={good['meta']['compressed']})")
    cut = report["artifacts"]["cut"]
    print(f"  cut /16 package:   {cut['bytes']} bytes")
    print(f"  bad packages:      {len(report['artifacts']['bad'])} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
