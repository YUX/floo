# Floo

Floo carries TCP connections and UDP datagrams through an encrypted TCP tunnel.
Run `floos` on a reachable relay and `flooc` on the machine that dials it.
The client initiates the tunnel in both directions.

| Mode | Where users connect | Where Floo connects to the service | Example |
|---|---|---|---|
| Forward TCP or UDP | Client | Relay | [Access a private database](examples/access-cloud-database/) |
| Reverse TCP | Relay | Client | [Publish a home web server](examples/expose-home-server/) |

**Upgrading an existing installation?** Read the [migration guide](MIGRATION_NOTES.md)
before restarting either peer. Use binaries from the same revision. Older builds
can report the same version and behave differently under load.

## Get the binaries

Build from the repository root on Linux or macOS using **Zig 0.17.1**.
Floo uses the Zig standard library and libc.

```sh
zig version
zig build -Doptimize=fast
bin=./zig-out/bin
"$bin/floos" --version
"$bin/flooc" --version
```

For a [prebuilt archive](https://github.com/YUX/floo/releases), choose a
[compatible CPU target](packaging/README.md#choosing-a-cpu-target).
Extract the archive, enter the directory containing `flooc` and `floos`, and
set `bin=.` for the example below. The latest stable release may predate
this guide. Check the README included with your download.

## Try a forward tunnel

This example serves a single text file on loopback. The request travels from
`curl` to the client on port 9001, through the relay on 8443 and finally to
the HTTP server on 8000.

Use the same shell where you set `bin`. You need Bash, OpenSSL, Python 3
and curl. Make sure the three ports are free. The block creates private
temporary files, prints `Hello through Floo` and cleans up on exit.

```bash
(
  set -eu
  umask 077
  demo=$(mktemp -d)
  trap '
    kill "${client_pid:-}" "${relay_pid:-}" "${http_pid:-}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$demo"
  ' EXIT

  psk=$(openssl rand -base64 32)
  token=$(openssl rand -base64 24)
  cat > "$demo/floos.toml" <<SERVER
bind = "127.0.0.1"
port = 8443
psk = "$psk"
token = "$token"

[services]
web = "127.0.0.1:8000"
SERVER

  cat > "$demo/flooc.toml" <<CLIENT
server = "127.0.0.1:8443"
psk = "$psk"
token = "$token"

[services]
web = "127.0.0.1:9001"

[advanced]
num_tunnels = 1
CLIENT

  "$bin/floos" --check "$demo/floos.toml"
  "$bin/flooc" --check "$demo/flooc.toml"
  mkdir "$demo/public"
  echo 'Hello through Floo' > "$demo/public/index.html"
  python3 -m http.server 8000 --bind 127.0.0.1 --directory "$demo/public" &
  http_pid=$!
  "$bin/floos" "$demo/floos.toml" &
  relay_pid=$!
  "$bin/flooc" "$demo/flooc.toml" &
  client_pid=$!

  # Wait for the HTTP server before sending traffic through the tunnel.
  fetch() {
    curl --noproxy '*' -fs --max-time 5 --retry 5 --retry-connrefused --retry-delay 1 "$@"
  }
  fetch http://127.0.0.1:8000/ > /dev/null
  fetch http://127.0.0.1:9001/
)
```

## Configure a deployment

Start with the [matching templates](configs/README.md) or choose a
[deployment example](examples/). The minimal templates demonstrate reverse
TCP. The example above demonstrates forward TCP.

- Generate a random pre-shared key (PSK) for the tunnel and a separate token
  for forward services. Both peers must use the same cipher. The default is
  AEGIS-128L. Plaintext mode exposes service tokens and all subsequent traffic.
- Keep listeners on loopback unless remote access is intentional. Anyone who
  can reach a service listener can use it without presenting Floo credentials.
- Every authenticated client on a relay must be trusted to serve every reverse
  target. Use separate relays and PSKs for different trust groups.
- Restart after changing configuration or target DNS records. The client
  looks up its relay or proxy again on reconnect.
- UDP delivery is best effort. TCP closes both directions on EOF. See
  [operating limits and measurements](AUDIT.md) before sizing a deployment.

## Diagnose a connection

`floos` and `flooc` default to `floos.toml` and `flooc.toml` in the working
directory. Pass a file path to override the default. Use `--help` for options.

| Command or signal | What it checks or changes |
|---|---|
| `--check FILE` | Validate locally and report the cipher implementation without opening sockets |
| `--doctor FILE` | Reserve listeners temporarily, connect to TCP targets and resolve UDP targets. The client also handshakes with the running relay |
| `flooc --ping FILE` | Measure relay connection and handshake time |
| `floos --ping FILE` | Probe TCP targets and resolve UDP targets and reverse listener addresses |
| `SIGUSR1` | Print throughput, UDP counters, admission drops and optional encryption timing to stderr |
| `SIGINT` or `SIGTERM` | Stop and join workers |

Run `--doctor` before starting the corresponding process. An existing process
can already hold the required ports. Use `--check` while it is running.
Set `FLOO_PROFILE_ENCRYPT=1` at startup to collect encryption timing.

## Development

```sh
zig fmt --check src build.zig build.zig.zon
zig build test
zig build test -Doptimize=safe
./scripts/e2e.sh                 # Python 3.9+, local sockets
./scripts/perf_matrix.sh --smoke # also requires iperf3
zig build release-all            # nine Linux and macOS targets
```

[Technical audit](AUDIT.md) · [Benchmark guide](bench/README.md) ·
[Packaging](packaging/README.md) · [Website](website/README.md) ·
[Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE)
