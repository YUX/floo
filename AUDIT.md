# Floo technical audit

Reviewed on 2026-12-11 against [the previous revision](https://github.com/YUX/floo/tree/037b2daec295475947006c971140a15ebcbabb30).
This review covers both executables, the wire format, configuration, tooling,
documentation, packaging and the website.

## What changed

- Each tunnel has one owner. No application mutex is needed for established
  stream forwarding. The kernel, memory allocation and setup still affect progress.
- Both peers enforce sequence order. Upgrade them together using the
  [deployment checklist](MIGRATION_NOTES.md#deployment-order).
- All nine release targets compiled with Zig 0.17.1. Seven ran locally.
  [Test coverage](#local-verification-on-2026-12-11) includes the limits of emulation.
- [UDP measurements](#paired-udp-trials) show significant loss at high load,
  especially on macOS. Use a representative workload to set a deployment limit.

## Findings and design decisions

| Area | Original failure mode | Revision and check |
|---|---|---|
| Build | The build stopped at `b.args` with Zig 0.17.1. Separate test roots ran shared suites repeatedly and skipped some runtime logic. | Reuse one application factory, read the ZON manifest directly, use argument passthrough and compile one [test root](src/tests.zig). Debug builds retain symbols. |
| Lifecycle | A listener could get a tunnel pointer, release a mutex and use the pointer after teardown. UDP had the same lifetime problem. The server performed handshakes on the accept thread. | A [worker](src/runtime/dispatch.zig) owns each connection. The acceptor sends a descriptor, service ID, epoch and deadline over a nonblocking local datagram socket. Failed sends retain ownership. A stale epoch closes the descriptor. Join precedes destruction. Full workers decline new handoffs. Socket handoff and ACK share a 30-second deadline, including time spent waiting behind queued writes. The handshake reader has a ten-second deadline and cannot prefetch traffic meant for the frame decoder. |
| Forwarding | Blocking side writes and cross-thread writes could stall unrelated streams. Two roles maintained largely identical state machines. | A shared [poll loop](src/runtime/poll_loop.zig) handles setup, ACK, DATA, CLOSE, timeout, heartbeat, UDP and teardown. Target connects wait for writability and check `SO_ERROR`. Poll snapshots use keys. Side events run before new inbound frames can replace their streams. An early DATA followed by CLOSE is drained after the target connects. Readable bytes are consumed before hangup, consistent with the [poll event semantics](https://man7.org/linux/man-pages/man2/poll.2.html). |
| Framing and cryptography | Concurrent senders could assign counters in a different order from socket writes. The receiver accepted sequence numbers without enforcing progression. Length arithmetic and partial writes needed boundary tests. | One owner orders nonce selection, AEAD, enqueue and write. The [cipher](src/noise.zig) advances receive state only after verification. The [channel](src/transport/channel.zig) retains the unwritten suffix even when a short write ends inside a prefix. Tests cover all nine ciphers, an independent handshake vector, tag corruption, replay, counter limits, partial prefixes and ring wrap. |
| UDP | A target session allocated a thread, races affected cleanup, and the original unconnected socket accepted replies from arbitrary senders. | [UDP routes](src/udp_session.zig) use one local listener per service and one connected target socket per active source. Registration requires a forward token. Polling starts on the matching ACK. Rejected listeners close. Activity in either direction refreshes expiry. Empty datagrams are valid. macOS rejected UDP sends above its default 9,216-byte socket limit. Both client and target sockets now request at least 64 KiB for sending. The loopback suite verifies 60,000-byte IPv4 and IPv6 datagrams. |
| Configuration and proxy | Misspelled settings could pass silently. Endpoint parsing confused DNS names with IP literals. A buffered proxy read could consume tunnel bytes. | [Config parsing](src/config.zig) validates role, sections, keys, ranges, credentials and collisions before workers start. The [resolver](src/common.zig) keeps at most 32 addresses in system order and frees the complete result. [Proxy negotiation](src/proxy.zig) has one deadline and reads exactly to the response boundary. |
| Operations | Optional signals were tested as declarations even though they are enum values. `SIGUSR1` could terminate the process. Separate listener probes could miss a port conflict. | Register the signals explicitly. Stats have one writer per worker. Offline `--check` validates without networking. Live `--doctor` holds concurrent listener reservations. |
| Delivery | Compiler versions, old binary layouts, example credentials and site performance claims had diverged. | CI builds on Linux and macOS, the [packager](packaging/package-release.py) verifies the target set and generates hashes and recipes, and the site reads versions and historical trial counts from project data. Placeholder examples must fail unchanged and validate after credential substitution. |

## Arithmetic and resource bounds

- **Framing.** The maximum body length is 1,048,576 bytes. Subtracting the nine-byte stream header and 16-byte authentication tag leaves 1,048,551 application bytes. The 12-byte encrypted prefix is outside that limit. The 512-byte CONNECT buffer has room for a nine-byte header, two-byte length and 501 token bytes. Multi-byte lengths are widened or checked against remaining input before indexing.
- **Sequence numbers.** The authenticated prefix contains a big-endian length and sequence. Each direction consumes sequence zero in the encrypted version exchange. Only the next sequence below the exclusive bound `2^40 - 1` is accepted. Floo preserves its own transcript initialization, nonce layout and PSK proof. The [Noise framework](https://noiseprotocol.org/noise.html) describes the underlying XX pattern. Floo's construction requires Floo peers and has no independent cryptographic certification.
- **Rate limiting.** One acceptor owns the bucket. One token costs one billion units. Add elapsed nanoseconds times the rate and clamp to one second of credit *before* spending. Capping elapsed time at one second bounds the pre-clamp sum by `2 × (2^32 − 1) × 10^9`, less than `2^64`. This preserves fractional credit and prevents a second burst after idle time. The relay admits up to 100 new tunnels per second with a 100-token burst and at most 256 concurrent workers including handshakes.
- **Addressing.** A truncated 32-bit hash cannot guarantee uniqueness. Index construction rejects zero and collisions across both directions. TCP identity is the service and stream pair. UDP source identity includes the service, IP address family, address and port. IDs are not silently recycled after wrap.
- **Backpressure.** A tunnel batches up to 16 frames and flushes at approximately 1 MiB. One lazy allocation covers the batch, padding and the final read. Its upper bound is 2 MiB plus 1,456 bytes. With the default 512 KiB reads this uses about 1.5 MiB once active. This increases the first allocation, while the previous 16-slot implementation could retain about 8 MiB at default settings. An incomplete write stops new side reads while inbound tunnel traffic and pending writes continue. Pending tunnel storage is capped at 3 MiB plus 12 bytes. Each TCP side buffer has an 8 MiB cap and all retained side buffer capacities share a 32 MiB limit per tunnel. An overloaded side stream closes individually. Exhausting the tunnel write budget ends the tunnel. Temporary allocations during growth, socket buffers and the decoder are separate.
- **Work per iteration.** Poll and the ready scan are linear in watched descriptors. The cached descriptor list is rebuilt on membership, interest or pressure changes. Stream and UDP maps use expected constant-time lookup. Each tunnel allows 4,096 TCP streams and 4,096 UDP sessions, subject to OS file limits. The loop rotates the first reader after a budget of 64 side reads, including up to 16 datagrams per UDP socket. Pending output and dial completion can still progress. After decoding 256 inbound frames, the loop polls again without waiting if bytes remain. Tests cover rotation and resumption without another network read.
- **UDP lifetime.** A 30-second registration deadline releases only unanswered listeners. On a maintenance tick, each side scans for idle sessions. Client expiry batches v2 CLOSE messages by service and session so an active target cannot indefinitely retain a forgotten socket. A shorter relay timeout leaves the service grant intact. One receive burst reuses the mapping for consecutive datagrams from the same source and publishes aggregate read counters.
- **Progress guarantees.** Established-stream lookup, encryption, decryption, sequence assignment and batched forwarding have no application mutex or competing writer. A regression test disables allocation and resizing after warm-up and runs 64 encrypted loopback exchanges, including the cached poll set, frame decoder, stream lookup and both writes. The process still waits in poll, the kernel can delay I/O, and setup, table growth, backpressure and teardown may allocate. This is a single-owner design with mutex-free steady-state forwarding. It provides no formal system-wide lock-free or wait-free guarantee.

## CPU selection

Portable Linux ARM64 and Linux or macOS x86-64 builds compile a separate [accelerated entry point](src/accelerated.zig) from the same [standard-library AEAD code](src/aead.zig). The [feature check](src/aes_cpu.zig) runs during setup. Linux ARM64 requires ASIMD, AES and PMULL in [ELF hardware capabilities](https://docs.kernel.org/arch/arm64/elf_hwcaps.html). On x86-64, CPUID must advertise the required SSE features, AES, PCLMUL, AVX, XSAVE and OSXSAVE before XGETBV checks XMM and YMM state. See the [Intel instruction reference](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).

The selected implementation stays with the cipher. Frame handling performs no further CPU probes. An authentication failure ends the operation without retry. Tests compare ciphertext and tags across implementations on capable hosts, including empty, in-place, block-boundary and corrupted inputs and both nonce layouts. ChaCha20-Poly1305 bypasses AES selection. `-Dcpu_dispatch=false` omits the optional object and keeps the target's own features.

Zig's Cortex-A72 CPU model also enables optional AES and SHA extensions. The [Raspberry Pi 4 lacks those extensions](https://forums.raspberrypi.com/viewtopic.php?t=259588). The release matrix disables them specifically for the Pi 4 artifact. Disassembly of both final Pi binaries contained zero AES, PMULL, SHA-1 or SHA-256 instructions. The same check detected 3,684 such instructions in the N1 client. Both builds passed the loopback suite in an ARM64 Linux VM. Physical Pi hardware remains untested.

## Reproducible checks

Run from the repository root with Zig 0.17.1, Python 3.9 or later, and iperf3 for performance measurements.

```sh
zig fmt --check src build.zig build.zig.zon
zig build
zig build test
zig build test -Doptimize=safe
zig build test -Doptimize=fast
zig build test -Dcpu=baseline
zig build test -Dcpu=baseline -Dcpu_dispatch=false
zig build -Doptimize=fast
FLOO_SKIP_BUILD=1 ./scripts/e2e.sh
python3 -B scripts/test_perf_matrix.py
./scripts/perf_matrix.sh --smoke
zig build release-all
(cd website && npm ci && npm run build && npm audit)
```

The [loopback harness](scripts/e2e.py) starts only local endpoints and checks byte equality, rejection, concurrent streams, slow readers, signal handling, process exit and recovery after restarting the relay. Set `FLOO_E2E_STRESS_ROUNDS` to repeat the burst and batch-close checks on established tunnels. Set `FLOO_E2E_CIPHERS` to a comma-separated list to extend cipher coverage. The [benchmark driver](scripts/perf_matrix.py) records raw iperf3 JSON, receiver rates, UDP loss and optional encryption timing. It computes decimal Gbit/s as eight times received bytes divided by elapsed seconds and one billion. Incomplete groups have no mean. The archived [baseline](bench/baseline.json) predates these changes.

## Local verification on 2026-12-11

| Check | Result and boundary |
|---|---|
| Apple Silicon macOS | Both executables built in debug and fast. All 102 tests passed in each of debug, safe and fast. The CLI run steps reported version 0.3.0. |
| Linux ARM64 | A container using Zig 0.17.1 built both programs and passed 102 debug tests with baseline CPU selection and again with runtime dispatch disabled. Debug and optimized binaries passed the loopback suite. |
| Linux x86-64 | Optimized glibc, Haswell and musl artifacts passed loopback testing under translation or emulation on ARM hardware. |
| CPU selection | The portable ARM64 release passed all ten modes against itself and against a client built without dispatch. The musl client selected hardware on emulated Sandy Bridge and Haswell, software on Nehalem and Westmere and software when AES, AVX or PCLMUL was hidden. A Haswell client and Westmere server exchanged data with AES-128-GCM and AEGIS-128L. |
| Loopback behavior | Tested IPv4, IPv6, forward and reverse TCP, two UDP services including empty datagrams, bad PSKs, bad service tokens, unknown services, stalled handshakes, concurrent and short connections, backpressure, signals, heartbeats, shutdown and reconnection. The macOS fast run exercised all nine encrypted suites plus plaintext. |
| Compatibility | A separate loopback check paired the original Zig 0.16.0 build at `037b2da` with this revision in both directions for all ten modes. Each of 20 checks transferred 131,079 bytes each way. This did not stress reordered writes from old peers. |
| Proxies and reverse routing | Local authenticated SOCKS5 and HTTP CONNECT servers each echoed 131,071 bytes and an invalid service token was rejected. Twelve connections alternated between two local reverse peers. |
| Configuration and documentation | All 17 template files failed with their placeholders and passed with generated credentials. The README demo returned HTTP 200 after the backend was ready. |
| Delivery tools | Workflow lint, shell lint, offline benchmark checks, website build and npm audit passed locally. An isolated packaging fixture exercised hash rejection, both Debian architectures, Arch installation logic, Snap staging and a locally signed APT index. |

With a one-second client timeout and a 60-second relay timeout, the Linux relay held two UDP target sockets. Keeping only one source busy reduced the count to one. Sending on the other source restored two. Idling both released both, and a new datagram reopened one socket on the same tunnel.

A fresh optimized run exposed a test assumption that all four UDP datagrams were immediately readable in send order. The revised test polls with a deadline, checks the per-read budget and matches each payload to its source. It passed 150 consecutive optimized runs.

During development the concurrent debug test encountered one connection reset on a heavily loaded host. In a separate reproduction with the Python backend's five-entry accept backlog, 9 of 640 debug exchanges and 17 of 224 optimized exchanges failed. With backlog 128, both builds passed 640 of 640 exchanges and neither lost a tunnel. This makes the backend queue a likely cause. The original event lacked enough logs for a definitive diagnosis.

Floo's separate descriptor handoff queue held only 32 items by default on this Mac. The worker now requests larger kernel buffers, expires stale handoffs, and gives queued connections a turn before active streams can refill a newly writable link. The unit suite checks a burst of 128 handoffs in order, refusal by a full worker and expiry during backpressure. The optimized end-to-end run passed ten rounds, each with 32 exchanges on eight threads followed by 64 open streams, grouped closes and service rejections.

## Paired UDP trials

Linux ARM64 used iperf3 3.18 in a VM. Apple Silicon used iperf3 3.22.1 on the host. Each row covers three five-second direct trials and three matching tunneled trials on loopback with one stream, one tunnel and 4 MiB iperf3 buffer requests. The high-rate test used 8 KiB datagrams and AES-128-GCM. The lower-rate test used 1,400-byte datagrams and AEGIS-128L. Both endpoints ran the selected build. No Floo compilation ran during these tests. Each run recorded binary hashes and load averages and passed the benchmark export checks.

| Platform and build | Target | Mean direct receiver | Direct bytes missing | Mean tunnel receiver | Tunnel bytes missing | Relay send errors |
|---|---:|---:|---:|---:|---:|---:|
| Linux ARM64, dispatch disabled | 2 Gbit/s | 1,999.60 Mbit/s | 0.009% | 353.24 Mbit/s | 81.561% | 650 |
| Linux ARM64, portable release | 2 Gbit/s | 1,997.85 Mbit/s | 0.061% | 1,987.23 Mbit/s | 0.615% | 0 |
| Linux ARM64, portable release | 100 Mbit/s | 99.98 Mbit/s | 0% | 99.98 Mbit/s | 0% | 0 |
| macOS, M1 release | 2 Gbit/s | 1,854.51 Mbit/s | 1.851% | 763.09 Mbit/s | 51.357% | 1 |
| macOS, M1 release | 100 Mbit/s | 99.96 Mbit/s | 0% | 99.91 Mbit/s | 0% | 0 |

The Linux VM ran the same source with dispatch disabled, enabled, enabled, disabled, disabled and enabled in that order. Both high-rate tunnel senders averaged 99.98% of the target. The accelerated receiver took 455,076 of 457,894 datagrams. The client read and the relay sent 455,076 after removing one startup packet per trial. At 100 Mbit/s all 133,992 tunneled datagrams arrived. These short samples on shared hardware establish neither a sustained rate nor loss-free delivery.

On the Mac the high-rate tunnel sender averaged only 81.93% of target. Of 378,029 sent datagrams the client read 185,085, the relay sent 185,084 and the receiver counted 183,883. The largest gap remains at client ingress under load. At 100 Mbit/s all 134,046 tunneled datagrams arrived. The higher-rate results preclude a 2 Gbit/s delivery claim. Host load, OS scheduling, iperf3 versions and kernel settings differ across these tests.

## Remaining deployment checks

Zig 0.17.1 completed 58 of 58 release build steps, producing 18 executables for nine targets. Seven target pairs ran in local loopback tests, including translated and emulated Linux binaries. Both Intel macOS pairs compiled, but this Apple Silicon host rejected Intel executables. Hosted CI, public package publishing, full Snap and Homebrew installs, production WAN conditions and sustained load remain unverified. Keep reverse clients in a single trust group per relay. Review the [upgrade notes](MIGRATION_NOTES.md) for plaintext, strict ordering, restart, DNS and half-close limitations.

## Earlier UDP experiments

Early one-second samples at a requested 2 Gbit/s reported 64.91% UDP loss before batching, then 15.21% and 48.04% after batching. These varied too much to establish a speedup. The benchmark now pairs direct and tunneled UDP with identical iperf3 arguments and counts all missing bytes, including trailing datagrams outside the receiver's last sequence.

### macOS loopback, iperf3 3.22.1

Three paired trials per setting, five seconds each, one stream of 8 KiB datagrams and one AES-128-GCM tunnel. The buffer column is the iperf3 endpoint request. Floo requested 8 MiB for its client receive socket. The host was heavily loaded with unrelated work. No Floo builds ran during these trials.

| Target | Buffer | Mean direct receiver | Direct bytes missing | Mean tunnel receiver | Tunnel bytes missing | Mean tunnel sender as % of target |
|---|---|---:|---:|---:|---:|---:|
| 2 Gbit/s | OS default | 742.28 Mbit/s | 62.69% | 285.61 Mbit/s | 78.14% | 67.44% |
| 2 Gbit/s | 4 MiB | 1,178.37 Mbit/s | 37.01% | 473.03 Mbit/s | 70.71% | 81.84% |
| 100 Mbit/s | OS default | 99.85 Mbit/s | 0.009% | 99.39 Mbit/s | 0.402% | 99.96% |

Rates are arithmetic means. Missing fractions use total missing bytes divided by total sent bytes. Packet counts below exclude one four-byte iperf3 startup datagram per trial, verified from the counters. A successful relay send confirms kernel acceptance. The receiver can still miss the datagram.

| Target and buffer | Sender packets | Client reads | Relay sends | Receiver packets |
|---|---:|---:|---:|---:|
| 2 Gbit/s default | 310,000 | 108,779 | 108,777 | 67,765 |
| 2 Gbit/s 4 MiB | 376,244 | 115,937 | 115,935 | 110,192 |
| 100 Mbit/s default | 22,907 | 22,907 | 22,907 | 22,815 |

The largest high-rate gap occurred before Floo read the local datagrams. The relay recorded two send errors per high-rate setting and no session rejections. With 100 Mbit/s, all 22,907 packets crossed the tunnel. The receiver missed 92 after successful local sends in one of three trials. The counters cannot distinguish kernel drops from packets still queued at shutdown. Direct loopback also lost traffic. The results limit what we can conclude about Floo alone. The [historical baseline](bench/baseline.json) retains the original measurements. See the [benchmark guide](bench/README.md).

### Linux ARM64 investigation before runtime CPU selection, iperf3 3.18

The same paired test used 4 MiB iperf3 buffers and an ARM64 virtual machine with AES and polynomial multiply instructions. These runs shared a loaded system. The first pair also overlapped the end of a Linux debug build and its tests. The two binary variants ran sequentially under different loads. The different loads rule out a reliable speedup estimate.

| Archive and target | Mean direct receiver | Mean tunnel receiver | Tunnel bytes missing | Relay send errors |
|---|---:|---:|---:|---:|
| ARM64 baseline, 100 Mbit/s | 98.97 Mbit/s | 99.47 Mbit/s | 0% | 0 |
| ARM64 baseline, 2 Gbit/s | 1,870.18 Mbit/s | 150.60 Mbit/s | 91.85% | 432 |
| Neoverse N1, 2 Gbit/s | 1,943.92 Mbit/s | 1,670.39 Mbit/s | 16.37% | 0 |

The earlier baseline binary used software AES even on this VM. The N1 build used AES and polynomial multiply instructions. The three N1 tunnel samples ranged from 1.25 to 1.93 Gbit/s. This discrepancy motivated runtime selection in the [portable builds](packaging/README.md#choosing-a-cpu-target).
