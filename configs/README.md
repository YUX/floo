# Floo configuration

The [minimal server](floos.minimal.toml) and [minimal client](flooc.minimal.toml)
publish one TCP service on the server's loopback interface. The
[server template](floos.example.toml) and [client template](flooc.example.toml)
also demonstrate forward TCP, forward UDP and optional tuning.

## Start with a matching pair

These instructions assume separate relay and client machines. Both use port
8080 in the minimal example. For a single-machine setup, change the relay's
`webapp` listener to an unused port such as 9001 and test that port in step 4.

```sh
umask 077
cp configs/floos.minimal.toml floos.toml
cp configs/flooc.minimal.toml flooc.toml
openssl rand -base64 32  # PSK
openssl rand -base64 24  # default token
```

Use the first generated string as `psk` and the second as `token` in both
files. Set `server` in `flooc.toml` to the relay's address and port. Keep each
file readable only by the service user. The commands below assume the binary
and its configuration are in the current directory.

Run `./floos --check floos.toml` and `./flooc --check flooc.toml` to validate
the files offline. Each command reports the service counts and, for encrypted
tunnels, the selected cipher implementation. It performs no DNS lookups or
network checks. The templates fail validation until you replace the credentials.

Use `--doctor` before starting each process. It temporarily binds the
configured listeners, connects to TCP targets and resolves UDP targets.
The client also performs a tunnel handshake. Test actual traffic afterward
to verify service tokens and UDP delivery.

1. Start the web application at `127.0.0.1:8080` on the client machine or
   edit its target in `flooc.toml`.
2. Run `./floos --doctor floos.toml` and then `./floos floos.toml` on the relay.
3. On the client, run `./flooc --doctor flooc.toml` and then `./flooc flooc.toml`.
4. On the relay, run `curl http://127.0.0.1:8080` to test the reverse route.

Floo resolves every configured service target before starting the workers.
TCP targets try additional resolved addresses after connection failures.
UDP uses the first address. Restart the corresponding process after editing
a file or changing target DNS records. The relay or proxy address is
resolved again on every client reconnect.

## File format

Floo reads a line-oriented, TOML-like format. Each setting appears on its
own line. Put the tunnel settings at the top or in `[tunnel]`. The other
sections are `[services]`, `[reverse_services]` and `[advanced]`. Quoted values
are literal single-line strings. Use single or double quotes. Escapes and
multiline strings are unsupported. A `#` outside quotes begins a comment.
Boolean values are `true` or `false`. Use decimal numbers for numeric settings.
Unknown settings, unsupported sections and duplicate keys are errors.

- The server binds `0.0.0.0` on port `8443` by default. Use `bind = "127.0.0.1"`
  for a local-only test.
- The client connects to `server = "localhost:8443"` by default. Examples
  include `"relay.example.com:8443"`, `"192.0.2.1:8443"` and
  `"[2001:db8::1]:8443"`. Ports range from 1 through 65535.
- Cipher names are case-insensitive. Choices are `aegis128l` (default),
  `aegis128x2`, `aegis128x4`, `aegis256`, `aegis256x2`, `aegis256x4`,
  `aes128gcm`, `aes256gcm` and `chacha20poly1305`. Both peers must agree.
  Reserve `none` for controlled tests. It requires a PSK but exposes tokens
  and payloads and provides no frame integrity.
- Each PSK and nonempty token must have at least 16 bytes and eight distinct
  byte values. The maximum token length is 501 bytes. These checks
  catch some mistakes. Use a random generator for every credential.
- Use at least one service. Names contain ASCII letters, digits, hyphens and
  underscores. They are case-sensitive and unique across both directions.
  Names must match between peers. Floo rejects colliding 32-bit service IDs.
  Rename one service on both peers if a collision occurs.

## Service direction and authentication

| Section | Server value | Client value | Transport |
|---|---|---|---|
| `[services]` | Target to connect to | Local listener | TCP by default or `/udp` on both sides |
| `[reverse_services]` | Listener on the relay | Target to connect to | TCP only |

A bare port on the client means `127.0.0.1` at that port. Set
`default_service` on the client to select the forward service for a local port
override (`-l PORT`). It defaults to the first listed forward service.

Forward connections use the global `token` unless the service has a token
override. The dotted `.token` key is a Floo extension that general TOML parsers
may reject. Put each override after the service definition and repeat it on
both peers. For example, on the server use

```toml
[services]
ssh = "127.0.0.1:22"
ssh.token = "REPLACE_WITH_A_SEPARATE_RANDOM_TOKEN"
```

Set `token = ""` only if every forward service has its own token and there are
no reverse services.

**Reverse forwarding trusts all authenticated tunnel peers.** Each client
must be able to serve every reverse target on the relay. Floo requires the
global token in a reverse configuration but does not exchange it on reverse
connections. Reverse entries reject `.token` and `/udp`.

Anyone who can reach a listener can use it without presenting Floo
credentials. Bind to loopback where possible. Protect public endpoints
with application authentication, firewall rules and TLS.

## Tuning

The full templates show the defaults for `[advanced]`. Only clients accept
`num_tunnels`, `reconnect_*` and `proxy_url`.

| Setting | Default | Behavior |
|---|---|---|
| `io_batch_bytes` | 524288 | Maximum TCP read size in bytes, from 4096 through 1048551 |
| `socket_buffer_size` | 4194304 | Requested TCP buffer size and client UDP receive buffer in bytes, subject to OS limits |
| `num_tunnels` | 0 | Use the CPU count capped at 64, or set an explicit value from 1 through 64 |
| `heartbeat_interval_seconds` | 30 | How often the relay sends a heartbeat |
| `heartbeat_timeout_seconds` | 40 | How long the client waits for a heartbeat |

Each file requires its timeout to exceed its interval. Also check that the
relay's interval is shorter than the client's timeout. New TCP connections
are distributed across active tunnels. The first client tunnel handles all
forward UDP services.

Forward UDP listeners wait up to 30 seconds for relay registration. A
rejection or timeout closes that listener until reconnect. Each endpoint
uses `udp_timeout_seconds` (default 60) to expire idle source mappings.
Traffic in either direction refreshes the timer. Client expiry also asks
the relay to release the matching socket. A new datagram can open a fresh
socket with a different source port.

## Client proxy

Set `proxy_url` in `[advanced]` to a `socks5://` or `http://` URL with an
explicit port. Leave it empty for a direct connection. Optional
credentials use `user:password@` before the host. SOCKS5 requires both fields
when credentials are provided, each at most 255 bytes. The HTTP Basic
`user:password` string may contain up to 512 bytes. Credentials are literal
and cannot contain `@`. Proxy authentication precedes tunnel encryption.
Use only a trusted connection to the proxy.

See the [deployment walkthroughs](https://github.com/YUX/floo/tree/main/examples)
for more configurations.
