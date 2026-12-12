# Share reverse connections between two sites

Use one relay and two trusted clients serving the same application. The relay
assigns new reverse TCP connections round-robin across established tunnels.
Each client here uses exactly one tunnel. Distribution is per tunnel, so a
site with more tunnels would receive more connections.

1. Follow the [shared setup](../) with the same PSK and token for the relay
   and both clients. Replace the two private origin addresses as needed.
2. Start `./floos floos.toml` on the relay.
3. Start `./flooc flooc-site-a.toml` at Site A and
   `./flooc flooc-site-b.toml` at Site B.
4. On the relay, open a fresh connection for each request and inspect both
   origin logs. Reusing one HTTP connection would test only one site.

```sh
for i in 1 2 3 4; do curl -fsS http://127.0.0.1:8080/; done
```

Every connected client needs a working `webcluster` target. Reverse forwarding
has no per-service registration, backend health checks or session affinity.
Existing connections end if their assigned tunnel disconnects.
