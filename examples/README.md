# Floo examples

Choose a folder and use its matching server and client files. Replace the
`REPLACE_` values with two fresh secrets shared by all peers in that deployment.

```sh
openssl rand -base64 32  # psk
openssl rand -base64 24  # token
```

Set `server` to the relay's hostname or IP and port. Check the service
addresses on each machine. Protect the files from other users. Commands here
assume the executable and its configuration are in the working directory.
For source builds, the executables are in `zig-out/bin/`.

Use `--check` to validate a file offline. For live checks, start the target
applications first. Then follow this order, substituting the appropriate
client filenames for the two-site example.

| Machine | Validate offline | Check live | Start |
|---|---|---|---|
| Relay | `./floos --check floos.toml` | `./floos --doctor floos.toml` | `./floos floos.toml` |
| Client | `./flooc --check flooc.toml` | `./flooc --doctor flooc.toml` | `./flooc flooc.toml` |

## Choose a deployment

| Example | Direction | Purpose |
|---|---|---|
| [Cloud database](access-cloud-database/) | Forward | Connect local tools to a private PostgreSQL instance |
| [Home media](expose-home-server/) | Reverse | Serve Jellyfin through an HTTPS frontend |
| [Multiple services](expose-multiple-services/) | Reverse | Reach Emby and SSH from the relay |
| [Multiple clients](multi-client-loadbalancing/) | Reverse | Share new TCP connections between two origins |
| [Emby](reverse-forwarding-emby/) | Reverse | Test a minimal media tunnel |
| [Corporate proxy](through-corporate-proxy/) | Forward | Reach the relay through an approved SOCKS5 or HTTP CONNECT proxy |

All examples bind application listeners to loopback. The tunnel listener on
the relay accepts connections on port 8443. Restrict it to trusted networks
when possible. Reverse services are available to anyone who can reach their
listeners. They rely on trusted, PSK-authenticated tunnel peers and use no
per-service token. See the [configuration guide](../configs/) for limits.
