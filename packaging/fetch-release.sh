#!/usr/bin/env bash
# Extract one Linux target after checking its hash against the release manifest.
set -euo pipefail

version=${1:?Usage: fetch-release.sh VERSION ARCH DESTINATION}
arch=${2:?Missing architecture}
dest=${3:?Missing destination}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid release version" >&2; exit 1; }
case "$arch" in
    amd64) target=x86_64-linux-gnu ;;
    arm64) target=aarch64-linux-gnu ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
archive="floo-$target.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$dest"
for file in SHA256SUMS "$archive"; do
    if [[ -n ${FLOO_ASSETS:-} ]]; then
        cp "$FLOO_ASSETS/$file" "$work/"
    else
        curl -fsSL --retry 3 -o "$work/$file" "https://github.com/YUX/floo/releases/download/v$version/$file"
    fi
done
(
    cd "$work"
    awk -v file="$archive" '$2 == file {print $1 "  " file}' SHA256SUMS | sha256sum --check --strict -
)
tar -xzf "$work/$archive" -C "$dest" --strip-components=1 "$target"
