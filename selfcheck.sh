#!/usr/bin/env bash
# Root convenience entry point for the ownet end-to-end self-check.
# All arguments are forwarded, e.g.:
#   ./selfcheck.sh                         # private mktemp dir, auto-cleaned
#   ./selfcheck.sh --output-dir /tmp/run1  # keep all artifacts in /tmp/run1
#   ./selfcheck.sh --quick                 # fast smoke run
#   ./selfcheck.sh --with-docker           # also exercise docker compose
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$REPO_ROOT/scripts/selfcheck.py" "$@"
