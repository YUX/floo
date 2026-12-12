#!/usr/bin/env bash
# Keep the public shell entry point for CI and local benchmark preflights.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ "${FLOO_SKIP_BUILD:-0}" != 1 ]]; then
    "${ZIG:-zig}" build -Doptimize=fast
fi
exec python3 -B scripts/e2e.py
