# Reach Emby and SSH through one client

Follow the [shared setup](../) and check the two local targets on the home
machine. Start `./floos floos.toml` on the relay and `./flooc flooc.toml` at home.

On the relay, connect to the two reverse listeners with

```sh
curl -I http://127.0.0.1:8096
ssh -p 2222 user@127.0.0.1
```

The service names `emby` and `ssh` select the corresponding home ports, 8096
and 22. The relay's listeners bind to loopback. Any local user on the relay
can reach them. Use strong SSH authentication and protect the media server.
Reverse listeners cannot be gated with Floo service tokens.

For public browser access, configure an [HTTPS frontend](../expose-home-server/)
for the media service. Leave SSH restricted to trusted clients.
