#!/usr/bin/env bash
# Thin wrapper around scripts/selfcheck.py.  All arguments are passed through,
# e.g. ./scripts/selfcheck.sh --output-dir /tmp/solo-check.manual
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/selfcheck.py" "$@"
