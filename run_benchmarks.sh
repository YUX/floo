#!/usr/bin/env bash
# Compare raw loopback, both Floo directions and installed reverse proxies.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
exec "$root/scripts/perf_matrix.sh" --compare "$@"
