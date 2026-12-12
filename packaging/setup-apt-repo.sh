#!/usr/bin/env bash
# Build repository indices. A publisher must sign Release before distribution.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=${1:?Usage: setup-apt-repo.sh REPO_DIR VERSION}
version=${2:?Missing version}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid release version" >&2; exit 1; }
mkdir -p "$repo/pool/main"
cd "$repo"
for arch in amd64 arm64; do
    cp "$here/build-deb/floo_${version}-1_$arch.deb" pool/main/
    dir="dists/stable/main/binary-$arch"
    mkdir -p "$dir"
    dpkg-scanpackages --arch "$arch" pool/ > "$dir/Packages"
    gzip -nc "$dir/Packages" > "$dir/Packages.gz"
done

# apt-ftparchive writes complete hash, size, path triples for each Packages file.
tmp=$(mktemp dists/.Release.XXXXXX)
trap 'rm -f "$tmp"' EXIT
rm -f dists/stable/{Release,Release.gpg,InRelease}
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=Floo \
    -o APT::FTPArchive::Release::Label=Floo \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures='amd64 arm64' \
    -o APT::FTPArchive::Release::Components=main \
    release dists/stable > "$tmp"
chmod 644 "$tmp"
mv "$tmp" dists/stable/Release
