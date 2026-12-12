#!/usr/bin/env python3
"""Package the complete zig build release-all output, with verified recipe inputs."""
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TARGETS = json.loads((HERE / 'targets.json').read_text())
PROGRAMS = ('flooc', 'floos')
DOCUMENTS = (
    'README.md', 'LICENSE', 'CHANGELOG.md', 'MIGRATION_NOTES.md', 'AUDIT.md',
    'configs/README.md', 'configs/flooc.example.toml', 'configs/floos.example.toml',
    'configs/flooc.minimal.toml', 'configs/floos.minimal.toml',
)


def read_input(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise SystemExit(f'Missing or invalid release input: {path}')
    return path.read_bytes()


def document(name):
    data = read_input(ROOT / name)
    if not name.endswith('.md'):
        return data

    # Native packages also install the top-level README on its own. Keep its
    # links usable there, and preserve offline links inside the other guides.
    def link(match):
        path, _, fragment = match[1].partition('#')
        dest = (ROOT / name).parent / path
        if not dest.exists():
            raise SystemExit(f'Broken link in {name}: {path}')
        relative = dest.resolve().relative_to(ROOT).as_posix()
        if name != 'README.md' and relative in DOCUMENTS:
            return match[0]
        kind = 'tree' if dest.is_dir() else 'blob'
        revision = os.environ.get('GITHUB_SHA', 'main')
        anchor = '#' + fragment if fragment else ''
        return f'](https://github.com/YUX/floo/{kind}/{revision}/{relative}{anchor})'

    return re.sub(r'\]\((?!\w+:|#)([^()\s]+)\)', link, data.decode()).encode()


def write_archive(binaries, target, archive, docs):
    # Stable metadata keeps hashes independent of build time and host accounts.
    with gzip.GzipFile(str(archive), 'wb', mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode='w') as tar:
        for name in (*PROGRAMS, *docs):
            binary = name in PROGRAMS
            data = read_input(binaries / target / name) if binary else docs[name]
            info = tarfile.TarInfo(f'{target}/{name}')
            info.size = len(data)
            info.mode = 0o755 if binary else 0o644
            tar.addfile(info, io.BytesIO(data))


def pack(binaries, output):
    version = re.search(r'\.version\s*=\s*"([^"]+)"', (ROOT / 'build.zig.zon').read_text())[1]
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise SystemExit(f'Invalid release version {version}')
    actual = {d.name for d in binaries.iterdir() if d.is_dir()}
    mismatch = actual.symmetric_difference(TARGETS)
    if mismatch:
        raise SystemExit(f'Release targets differ from targets.json: {sorted(mismatch)}')
    docs = {name: document(name) for name in DOCUMENTS}
    # Require a new directory so a previous build cannot leak extra artifacts.
    output.mkdir(parents=True)
    hashes = {}
    for target in TARGETS:
        archive = output / f'floo-{target}.tar.gz'
        write_archive(binaries, target, archive, docs)
        hashes[target] = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / 'SHA256SUMS').write_text(''.join(
        f'{digest}  floo-{target}.tar.gz\n' for target, digest in hashes.items()
    ))
    for template in ('homebrew/floo.rb.in', 'aur/PKGBUILD.in'):
        source = HERE / template
        recipe = source.read_text().replace('@VERSION@', version)
        for target, digest in hashes.items():
            recipe = recipe.replace(f'@{target}@', digest)
        if re.search(r'@[\w-]+@', recipe):
            raise SystemExit(f'Unresolved placeholder in {template}')
        (output / source.stem).write_text(recipe)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: package-release.py zig-out/release release-assets')
    pack(*map(Path, sys.argv[1:]))
