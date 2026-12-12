# Minimal Emby reverse tunnel

Use the [shared setup](../) to set credentials and the relay address.
Confirm that Emby is listening at `127.0.0.1:8096` on the client machine.

1. Run `./floos floos.toml` on the relay.
2. Run `./flooc flooc.toml` on the Emby machine.
3. Run `curl -I http://127.0.0.1:8096` on the relay.

The reverse port is reachable only from the relay. Add an
[HTTPS frontend](../expose-home-server/) when browser access from outside the
relay is needed. Protect Emby with application authentication.
