# Floo Snap

Build on a native amd64 or arm64 Linux host with Snapcraft, curl and dpkg installed. From the repository root, use the [local release archives](../README.md#release-archives) or omit `FLOO_ASSETS` to fetch the published release matching the source version.

```sh
FLOO_ASSETS="$PWD/zig-out/assets" ./packaging/build-snap.sh
```

The script verifies the native baseline archive and stages it under `packaging/build-snap/` before running Snapcraft. Pass a numeric release version to override the version in `build.zig.zon`.

After installation, run `floo.flooc --version` and `floo.floos --version`. Templates are in `/snap/floo/current/share/doc/floo/examples/`. Configure your own credentials and service addresses before using them. The foreground commands use strict confinement with the network, network-bind and home interfaces. Use `snap connections floo` to inspect them.

```sh
floo.flooc --doctor "$HOME/flooc.toml"
floo.flooc "$HOME/flooc.toml"
```

## Server service

The optional daemon is disabled on installation. It uses `$SNAP_COMMON/floos.toml`. Configure a server file, verify it and start the service.

```sh
floo.floos --doctor "$HOME/floos.toml"
sudo install -m 600 "$HOME/floos.toml" /var/snap/floo/common/floos.toml
sudo snap start --enable floo.server
sudo snap logs floo.server
```

Run `sudo snap restart floo.server` after config changes. Use `sudo snap stop --disable floo.server` to stop it and disable automatic startup.

## Distribution

[Snap CI](../../.github/workflows/publish-snap.yml) stages the release on separate native runners and uploads build artifacts. Manual dispatch builds only. Numbered releases publish to the stable channel when `SNAPCRAFT_TOKEN` is configured with exported Snapcraft credentials for this snap and channel.
