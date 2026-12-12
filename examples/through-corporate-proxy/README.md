# Use an approved corporate proxy

This pair forwards local port 9443 to an HTTPS service reachable from the
relay. Follow the [shared setup](../), set the relay's `intranet` target and
replace `proxy_url` in the client's `[advanced]` section with your approved
SOCKS5 or HTTP CONNECT endpoint. HTTPS proxy URLs are unsupported.
See [client proxy settings](../../configs/README.md#client-proxy) for
credential handling.

Start `./floos floos.toml` on the relay and `./flooc flooc.toml` on the
workstation. Test the local forward with the actual hostname from the
internal service's TLS certificate. For a service named `intranet.example.com`,
run

```sh
curl --resolve intranet.example.com:9443:127.0.0.1 https://intranet.example.com:9443/internal-status
```

If the service uses an internal certificate authority, supply its CA file
with `--cacert`.
