# Upgrading Floo to the Zig 0.17.1 build

Floo still reports version `0.3.0` and uses protocol v2. Choose binaries built
from **the same revision** for both endpoints, even if their CPU targets differ.
Record the source commit or keep the matching release archives and checksums.
The version string alone cannot distinguish older builds of 0.3.0.

## Deployment order

1. Save both running binaries and their configs. Plan for active streams to disconnect when the processes restart.
2. Build with Zig 0.17.1 using `zig build -Doptimize=fast`. The previous `-Doptimize=ReleaseFast` spelling changes to `fast`. The other modes are `debug`, `safe` and `small`.
3. Run `floos --check floos.toml` and `flooc --check flooc.toml` with the new binaries. These checks are offline and can run alongside an existing deployment. Confirm the forward and reverse service counts and the selected cipher.
4. Stop the old processes. Run `floos --doctor floos.toml`, then start the relay. Run `flooc --doctor flooc.toml` before starting each client. A doctor check temporarily needs the configured listener ports and contacts the configured TCP targets.
5. Send application traffic in each configured direction. Check the logs for rejected services. Verify UDP with real datagrams. A successful handshake alone cannot confirm service tokens or application reachability.
6. If rollback is needed, restore the saved binaries and matching configs on both sides.

## Configuration changes

- Configs follow the [Floo file format](configs/README.md). Unknown keys, malformed endpoints, zero ports, duplicate settings, empty service sets and service ID collisions are errors. Give every service a unique name across both sections. Floo computes the ID from the name.
- Every PSK and nonempty token needs at least 16 bytes and eight distinct byte values. Use cryptographically random values. Forward tokens have a 501-byte limit. Remove per-service reverse tokens and reverse UDP entries, which v2 cannot enforce or transport. Review the trust boundary before continuing.
- Each relay reverse listener stays bound for the life of the process. It sends new connections to established tunnels in round-robin order and closes them if no tunnel is available. All clients with that PSK must be trusted and prepared to serve every reverse target. Use separate relays and PSKs for different trust groups.
- A reverse-only client opens no implicit forward listener. Forward UDP uses the first client tunnel. A listener closes if its registration is rejected or remains unanswered for 30 seconds. The client recreates listeners and session mappings on reconnect.
- Configured service target hostnames must resolve at startup. The process uses those addresses until restarted. TCP targets try additional resolved addresses on connection failure. UDP uses the first result. The client looks up its relay or proxy on each tunnel dial.
- The client accepts at most 64 tunnels. With `reconnect_enabled = false`, initial failures and disconnects both stop the affected worker. The client exits with failure when no workers remain.
- The transport closes a stream in both directions on EOF. Applications that require a TCP half-close need a different framing convention. UDP is best effort and shares the tunnel's TCP congestion and ordering behavior.

## Troubleshooting an upgrade

| Symptom | First check |
|---|---|
| A config that worked before fails `--check` | Check for unknown or duplicate keys, placeholder credentials and reverse-only restrictions in the [configuration guide](configs/README.md). |
| A listener fails `--doctor` | Stop the old process on that machine and check for another service using the same local port and transport. |
| The client cannot complete its handshake | Verify the relay is running and reachable. Match the cipher, PSK and build revision. |
| The tunnel connects but a forward service is rejected | Compare the case-sensitive service name and the effective token on both peers. Verify the target directly from the relay. |
| A reverse connection reaches an unexpected site | Check every authenticated client on the relay. Each established tunnel can receive new reverse connections. |

## Wire compatibility

Version 0.2.x used narrower service IDs. It cannot interoperate with v2. The v2 stream header contains a one-byte type followed by two big-endian 32-bit IDs. A service ID is the first four BLAKE3 digest bytes of the case-sensitive name interpreted little-endian. Zero and local collisions are rejected.

Encrypted frames have a big-endian 32-bit length, a big-endian 64-bit sequence and the ciphertext with a 16-byte tag. The full 12-byte prefix is authenticated. Each direction starts at sequence zero for the encrypted version exchange. The receiver requires consecutive sequences and rejects values at or above `2^40 - 1`. Older v2 senders could serialize concurrent writes out of sequence. Mixed builds may therefore disconnect under load even when an initial handshake succeeds.

Portable binaries can now [select hardware AES](packaging/README.md#choosing-a-cpu-target) during setup. This preserves the v2 cipher, nonce and tag formats. Keep the cipher setting identical on both peers.

When a UDP source expires, the client sends a v2 CLOSE for that service and session. The relay releases the corresponding target socket. Older relays may keep it until their own timeout. A shorter relay timeout can change the source port seen by the target when the next datagram creates a new socket.

Plaintext mode retains the mutual PSK proof, followed by a four-byte length and unprotected payload. It lacks an encrypted version check, integrity and payload confidentiality. Keep it confined to controlled tests.
