#!/usr/bin/env bash
# Independently recompute the SHA-256 of every archive in a published release.
set -euo pipefail
version=${1:?Usage: calculate-checksums.sh vVERSION}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid release tag" >&2; exit 1; }
base="https://github.com/YUX/floo/releases/download/$version"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
targets=$(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1])), sep="\n")' "$(dirname "$0")/targets.json")
cd "$work"
while read -r target; do
    file="floo-$target.tar.gz"
    curl -fsSL --retry 3 -o "$file" "$base/$file"
    shasum -a 256 "$file"
done <<< "$targets"
