# Packaging Floo

Run these commands from the repository root. Packages contain both programs. Upgrade both peers together. The recipes here describe the current tree, and older releases may have a different layout or protocol.

## Release archives

Build with Zig 0.17.1 and package with Python 3.9 or later. Start with a fresh output directory.

```sh
zig build release-all
./packaging/package-release.py zig-out/release zig-out/assets
(cd zig-out/assets && shasum -a 256 -c SHA256SUMS)
```

The packager checks the complete set of [targets](targets.json) and both executables per target. Each `floo-<target>.tar.gz` contains a `<target>/` directory with binaries, documentation and template configs. Links to source files use the build commit in GitHub Actions and `main` for local packaging. A SHA-256 manifest can detect changes relative to a trusted copy of that manifest.

To try an archive, extract it and enter the directory containing both binaries. For example, on an ARM64 Linux host run

```sh
tar -xzf zig-out/assets/floo-aarch64-linux-gnu.tar.gz -C zig-out
cd zig-out/aarch64-linux-gnu
./floos --version
./flooc --version
```

Use the included README for a local test. Replace the template credentials before running `--check`. Run `floos --doctor` before starting the relay and `flooc --doctor` once the relay is ready.

[Release](../.github/workflows/release.yml) runs [CI](../.github/workflows/ci.yml) on Linux and macOS before packaging. A `vX.Y.Z` tag must match [build.zig.zon](../build.zig.zon). Dispatch from a branch to build artifacts without publishing. The [nightly workflow](../.github/workflows/nightly.yml) runs the same checks on pushes to main and updates the nightly prerelease. Nightly packages stay out of the stable repositories.

## Choosing a CPU target

Use the archive without a CPU suffix for portable Linux installations or Intel Macs. Floo selects hardware AES for AEGIS and AES-GCM when the processor and OS support the required instructions. The portable path remains available on older machines. Both paths use Zig's standard library and interoperate on the same wire protocol. Run `flooc --check flooc.toml` or `floos --check floos.toml` on the destination host to see the selected implementation.

For a portable control build on Linux, run `zig build -Doptimize=fast -Dcpu=baseline -Dcpu_dispatch=false`. The dispatch option omits the extra object. It leaves the compiler target's own features intact. For deployments on the build machine, `zig build -Doptimize=fast -Dcpu=native` targets its CPU. Distribute that build only to compatible hosts.

Use the Haswell and Neoverse N1 archives only on compatible CPUs. The Raspberry Pi 4 archive retains Cortex-A72 scheduling and disables the optional Arm crypto extensions absent from [the Pi 4 BCM2711](https://forums.raspberrypi.com/viewtopic.php?t=259588). For CPUs without AES acceleration, evaluate `chacha20poly1305` with matching settings on both peers.

## Homebrew and Arch Linux

The packager fills [the formula](homebrew/floo.rb.in) and [PKGBUILD](aur/PKGBUILD.in) with the version and SHA-256 values for those exact archives. The generated files reference numbered GitHub releases. Use the generated `floo.rb` and `PKGBUILD` from the published release. To recompute its hashes, run `./packaging/calculate-checksums.sh vX.Y.Z` with the release tag.

For a Homebrew tap, put `floo.rb` in `Formula/` and test it on macOS. For an Arch package, run `makepkg --verifysource`, `makepkg` and `makepkg --printsrcinfo > .SRCINFO` beside the generated `PKGBUILD`. Publishing either recipe is a separate maintainer action.

## Debian and APT

On Debian or Ubuntu install `dpkg-dev`, `apt-utils` and `curl`. The Debian and Snap scripts take a numeric version without the leading `v`. They fetch the matching release archives and `SHA256SUMS` from GitHub by default. To package the local archives above, set `FLOO_ASSETS` to their absolute directory.

```sh
version=$(awk -F'"' '/\.version =/ {print $2}' build.zig.zon)
FLOO_ASSETS="$PWD/zig-out/assets" ./packaging/build-deb.sh "$version"
./packaging/setup-apt-repo.sh packaging/apt-repo "$version"
dpkg-deb --contents "packaging/build-deb/floo_${version}-1_amd64.deb"
```

`build-deb.sh` produces baseline amd64 and arm64 packages under `packaging/build-deb/`. The second command writes new package indexes and an **unsigned** Release file, replacing stale signatures. Sign the index before distributing the repository.

[APT CI](../.github/workflows/publish-apt.yml) runs for numbered releases and manual dispatches. It updates `YUX/floo-apt` only when both secrets are configured. `APT_REPO_TOKEN` must have write access to that repository. `GPG_PRIVATE_KEY` must contain a signing key usable by GnuPG in batch mode. The workflow creates and verifies `InRelease`, generates a detached signature and exports the public key. Provide the signing key fingerprint to users through a separately trusted channel.

## Snap

See the [Snap guide](snap/README.md) for building, configuring and starting the optional server.
