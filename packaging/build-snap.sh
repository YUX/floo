#!/usr/bin/env bash
# Stage a verified native archive for snapcraft, then build unless run by CI.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:-$(awk -F'"' '/\.version =/ {print $2}' "$here/../build.zig.zon")}
arch=$(dpkg --print-architecture)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$here/fetch-release.sh" "$version" "$arch" "$work"
project="$here/build-snap"
payload="$project/payload"
doc="$payload/share/doc/floo"
mkdir -p "$project"
sed "s/^version:.*/version: '$version'/" "$here/snap/snapcraft.yaml" > "$project/snapcraft.yaml"
install -Dm755 -t "$payload/bin" "$work/floos" "$work/flooc"
install -Dm644 -t "$doc" "$work/README.md" "$work/LICENSE"
install -Dm644 -t "$doc/examples" "$work"/configs/*.toml
cat > "$payload/bin/run-server" <<'SCRIPT'
#!/bin/sh
exec "$SNAP/bin/floos" "$SNAP_COMMON/floos.toml"
SCRIPT
chmod 755 "$payload/bin/run-server"
if [[ ${2:-} != --prepare-only ]]; then
    cd "$project"
    snapcraft
fi
