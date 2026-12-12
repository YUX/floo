# Measuring Floo

Use a quiet host, matching binaries, Python 3.9+ and iperf3. The driver binds all endpoints to IPv4 loopback. Results depend on CPU features, thermal limits, competing work and kernel socket settings. A loopback test cannot establish WAN throughput or latency.

## Run

```sh
./scripts/perf_matrix.sh --list
./scripts/perf_matrix.sh --smoke
./scripts/perf_matrix.sh -t 5 -r 3 --streams 1,4 --tunnels 1,auto \
  --lengths 128K --ciphers aegis128l,chacha20poly1305 \
  --narrow-ciphers aegis128l,chacha20poly1305
```

The smoke test uses one-second trials for raw TCP, forward and reverse TCP, UDP and encryption timing. It checks the measurement pipeline. Use longer trials and multiple repeats for comparisons. Set `FLOO_UDP_BANDWIDTH` to change the UDP offered rate from its default of `2G`. Run again at a lower rate to find where losses start.

The default build uses `zig build -Doptimize=fast`. Use `FLOO_BIN_DIR` and `--skip-build` together for previously compiled binaries. `./run_benchmarks.sh --list` shows the comparison plan. External tools must already be installed. The driver records unavailable tools as skipped.

## Compare UDP delivery

```sh
./scripts/perf_matrix.sh --udp-only -t 5 -r 3 --udp-bandwidth 100M
./scripts/perf_matrix.sh --udp-only -t 5 -r 3 --udp-bandwidth 2G --udp-buffer 4M
./scripts/perf_matrix.sh --udp-only -t 5 -r 3 --udp-bandwidth 100M \
  --udp-cipher aes128gcm --udp-cipher aegis128l
```

Each repeat begins with direct loopback (`raw_udp`), followed by a forward tunnel (`udp`) for each selected cipher. All trials use one iperf3 stream and the same datagram size, duration, target and socket buffer request. The default is AES-128-GCM. Use `--udp-cipher aegis128l` to select AEGIS-128L alone or repeat the flag to compare ciphers in order. These settings are independent of the TCP matrix options. Use `--list` to inspect the plan. The ordinary smoke test still runs one tunneled UDP trial.

- `--udp-length 1400` selects 1,400-byte datagrams on both paths. The default remains 8 KiB. At 2 Gbit/s these require approximately 178,571 and 30,518 packets per second respectively. Compare like sizes and check the sender's actual rate.
- `--udp-bandwidth` overrides `FLOO_UDP_BANDWIDTH`. Rates use decimal units. A target of `0` disables pacing, so the target percentages are null.
- `--udp-buffer` sets [iperf3's window option](https://software.es.net/iperf/invoking.html) for send and receive sockets at both endpoints. Sizes use binary units. For example, `4M` requests 4,194,304 bytes. Omit it to keep OS defaults. It leaves Floo socket settings unchanged. Client-side readbacks appear in `client_sndbuf_bytes` and `client_rcvbuf_bytes`. A host that rejects a request fails the trial.
- Read `sender_target_percent` first. It divides the actual sender bit rate by the requested rate, expressed as a percentage. If the sender reaches only 75%, the trial did not exercise the full offered load. The receiver has its own measurement interval and `receiver_target_percent`.
- `sent_bytes` and `received_bytes` are exact payload counts. `byte_loss_percent` uses their difference divided by bytes sent. iperf3 reports gaps before the highest received sequence in `lost_percent`. The remaining deficit is recorded as `missing_tail_packets` and `missing_tail_bytes`. For example, among ten sent packets, two gaps through sequence eight and two unseen trailing packets mean six packets arrived. The reported loss is 20% and the byte deficit is 40%. These counters cannot distinguish a dropped datagram from one still queued when measurement ended.

### Trace a delivery gap

Tunneled UDP trials collect the final `[PROFILE]` lines from both Floo processes. The raw JSON and TSV expose `client_udp_read_packets`, `client_udp_read_bytes`, `server_udp_sent_packets`, `server_udp_sent_bytes` and per-role `send_errors` and `rejected` counters. Older binaries may omit them. Compare the sender, client socket reads, relay socket sends and receiver in that order.

Floo counts all UDP payloads, including iperf3 setup traffic. Check the raw byte totals for that overhead before comparing packet counts. Successful UDP sends mean the OS accepted the datagram. The destination can still drop it or stop reading before it arrives. A live SIGUSR1 snapshot can sample different counters at slightly different instants, so the benchmark uses shutdown totals.

## Interpret

- The driver creates a temporary directory or uses a fresh `FLOO_BENCH_DIR`. Keep the entire directory for review. It contains the plan metadata, child logs, raw iperf3 output, per-trial JSON and TSV files, summary TSV and profiles.
- The rate is iperf3's receiver sum in decimal Gbit/s, checked against receiver bytes and elapsed seconds. A sender rate alone cannot prove delivery. Group means require all planned repeats.
- Inspect UDP loss alongside receiver throughput. A successful measurement can have high packet loss. Each exported UDP group retains its per-trial counts and percentages.
- Profiling adds clock reads per encrypted frame. Profile trials are separate from the throughput groups. `SIGUSR1` requests a snapshot on each side. The counts cover Floo frames including control messages.
- Compare equivalent workload, host and compiler settings. The `binary_sha256` metadata identifies the exact `flooc` and `floos` files, including when using `--skip-build`. The driver hashes both before and after the run. A mismatch prevents baseline export. Record Git revisions separately for source provenance.
- Where available, `loadavg_start` and `loadavg_end` capture the host's one-, five- and fifteen-minute load averages. Each trial includes `loadavg_1m` at startup. These rolling averages include other workloads and earlier trials. They cannot isolate Floo CPU utilization.

## Baseline

[baseline.json](baseline.json) records the August 2026 measurements. Local paths and the machine hostname have been removed. The website displays means only for complete groups. See the [paired UDP trials](../AUDIT.md#paired-udp-trials) for measurements of the Zig 0.17.1 revision.

Use `--export-baseline /path/to/results.json --baseline-path /path/to/candidate.json` to check a completed run and generate a separate candidate. The exporter verifies trial identities, receiver measurements, UDP send and delivery counts and profile counters. Review packet loss, variability, coverage and machine metadata before replacing the tracked baseline. An export with no explicit baseline path targets `bench/baseline.json`.
