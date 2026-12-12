#!/usr/bin/env bash
# Build the two baseline Debian packages from the same archives as the release.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:?Usage: build-deb.sh VERSION}
out="$here/build-deb"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

for arch in amd64 arm64; do
    src="$work/$arch"
    "$here/fetch-release.sh" "$version" "$arch" "$src"
    root="$work/floo_${version}-1_$arch"
    doc="$root/usr/share/doc/floo"
    install -Dm755 -t "$root/usr/bin" "$src/flooc" "$src/floos"
    install -Dm644 -t "$doc" "$src/README.md" "$src/LICENSE" "$here/debian/copyright"
    install -Dm644 -t "$doc/examples" "$src"/configs/*.toml
    gzip -nc "$here/debian/changelog" > "$doc/changelog.Debian.gz"
    mkdir -p "$root/DEBIAN"
    sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" "$here/debian/control.in" > "$root/DEBIAN/control"
    dpkg-deb --build --root-owner-group "$root" "$out/"
done
