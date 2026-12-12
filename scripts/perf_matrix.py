"""Run isolated loopback benchmarks and verify receiver statistics."""
import argparse
import csv
import errno
import hashlib
import itertools
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
BIN = Path(os.getenv("FLOO_BIN_DIR", ROOT / "zig-out/bin")).resolve()
HOST = "127.0.0.1"
CPUS = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
AUTO = max(1, min(64, CPUS))
CIPHERS = ("none", "aes128gcm", "aes256gcm", "aegis128l", "chacha20poly1305",
           "aegis128x2", "aegis128x4", "aegis256", "aegis256x2", "aegis256x4")
PROXIES = {"frp": ("frps", "frpc"), "rathole": ("rathole",)}
FIELDS = ("kind", "mode", "protocol", "cipher", "length", "streams", "tunnels")
UDP_FIELDS = ("sent_bytes", "sender_seconds", "sender_bits_per_second", "target_bits_per_second",
              "sender_target_percent", "receiver_target_percent", "sent_packets", "receiver_sequence",
              "reported_lost_packets", "lost_percent", "missing_tail_packets", "missing_tail_bytes",
              "missing_bytes", "byte_loss_percent", "delivered_percent", "buffer_bytes",
              "client_sndbuf_bytes", "client_rcvbuf_bytes")
SOCKET_COUNTERS = ("read_packets", "read_bytes", "sent_packets", "sent_bytes", "send_errors", "rejected")
FLOO_FIELDS = tuple(f"{role}_udp_{counter}" for role in ("client", "server") for counter in SOCKET_COUNTERS)
COLUMNS = ("cell", *FIELDS, "repeat", "status", "gbps", "bits_per_second", "role",
           "received_bytes", "receiver_seconds", *UDP_FIELDS, *FLOO_FIELDS, "loadavg_1m", "log")


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def host_load():
    try:
        return dict(zip(("1m", "5m", "15m"), os.getloadavg()))
    except (AttributeError, OSError):
        return {}


def binary_hashes():
    hashes = {}
    for name in ("flooc", "floos"):
        digest = hashlib.sha256()
        with (BIN / name).open("rb") as binary:
            while block := binary.read(1024 * 1024):
                digest.update(block)
        hashes[name] = digest.hexdigest()
    return hashes


def positive(value):
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise ValueError(f"expected a positive integer, got {value!r}")
    return int(value)


def byte_size(text):
    match = re.fullmatch(r"([1-9][0-9]*)([KMG]?)", text, re.I)
    if not match:
        raise ValueError(f"invalid byte size {text!r}")
    return int(match[1]) * {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}[match[2].upper()]


def target_rate(text):
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMG]?)", text, re.I)
    if not match:
        raise ValueError(f"invalid UDP bandwidth {text!r}")
    scale = {"": 1, "K": 1000, "M": 10**6, "G": 10**9}[match[2].upper()]
    rate = Decimal(match[1]) * scale
    if rate > (1 << 53) - 1 or rate != int(rate):
        raise ValueError("UDP bandwidth must be an exact integer bit rate")
    return int(rate)


def options(argv):
    compare = "--compare" in argv
    parser = argparse.ArgumentParser(
        prog="run_benchmarks.sh" if compare else "scripts/perf_matrix.sh",
        description="Loopback iperf3 matrix. Report the receiver sum in decimal Gbit/s.",
        epilog="FLOO_BENCH_DIR selects a fresh output directory (default: unique temporary directory). "
               "FLOO_BIN_DIR selects the executable directory. ZIG selects the compiler. "
               "FLOO_DURATION, FLOO_REPEATS, FLOO_STREAMS, FLOO_TUNNELS and FLOO_UDP_BANDWIDTH set defaults.")
    parser.add_argument("--compare", action="store_true", help="all ciphers in both directions, plus installed frp and rathole")
    parser.add_argument("-t", "--time", type=positive, default=os.getenv("FLOO_DURATION", "3" if compare else "5"))
    parser.add_argument("-r", "--repeats", type=positive, default=os.getenv("FLOO_REPEATS", "1" if compare else "2"))
    parser.add_argument("-P", "--streams", default=os.getenv("FLOO_STREAMS", "4" if compare else "1,4,16"))
    parser.add_argument("--lengths", default="128K" if compare else "8K,128K,1M")
    parser.add_argument("--tunnels", default=os.getenv("FLOO_TUNNELS", "auto" if compare else "1,auto"))
    parser.add_argument("--ciphers", default=",".join(CIPHERS if compare else CIPHERS[:5]))
    parser.add_argument("--narrow-ciphers", help="reverse cipher list (defaults to none,aes128gcm in matrix mode)")
    parser.add_argument("--udp-only", action="store_true", help="pair raw and tunneled UDP trials, skipping TCP and profiles")
    parser.add_argument("--udp-cipher", action="append", type=str.lower, choices=CIPHERS,
                        help="tunnel cipher for --udp-only (default: aes128gcm). Repeat to compare ciphers")
    parser.add_argument("--udp-length", help="UDP datagram size in bytes, e.g. 1400 or 8K (default: 8K)")
    parser.add_argument("--udp-bandwidth", default=os.getenv("FLOO_UDP_BANDWIDTH", "2G"),
                        help="UDP target bits/s, e.g. 100M or 2G (0 for unlimited)")
    parser.add_argument("--udp-buffer", metavar="SIZE", help="iperf3 socket buffer on both UDP endpoints, e.g. 4M")
    for name in ("build", "reverse", "udp", "profile"):
        parser.add_argument("--skip-" + name, action="store_true", default=os.getenv("FLOO_SKIP_" + name.upper()) == "1")
    parser.add_argument("--smoke", action="store_true", help="one second, one repeat, AES-128-GCM, four streams, one tunnel")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true", help="print planned trials without building or starting services")
    action.add_argument("--write-baseline", action="store_true", help="export only if all planned trials succeed")
    action.add_argument("--export-baseline", nargs="?", const="", metavar="JSON", help="export an existing results.json without running")
    parser.add_argument("--baseline-path", type=Path, default=os.getenv("FLOO_BASELINE_PATH", ROOT / "bench/baseline.json"))
    args = parser.parse_args(argv)
    if args.udp_only and (args.compare or args.skip_udp or args.smoke):
        parser.error("--udp-only conflicts with --compare, --skip-udp and --smoke")
    if args.udp_cipher and not args.udp_only:
        parser.error("--udp-cipher requires --udp-only")
    if (args.udp_buffer is not None or args.udp_length is not None) and (args.compare or args.skip_udp):
        parser.error("UDP buffer and length options require UDP trials")
    args.write_baseline |= os.getenv("FLOO_WRITE_BASELINE") == "1"
    return args


def values(text, parse=str):
    return list(dict.fromkeys(parse(value.strip()) for value in text.split(",")))


def matrix(args):
    udp = None
    if not args.skip_udp and not args.compare:
        target_rate(args.udp_bandwidth)
        buffer = byte_size(args.udp_buffer) if args.udp_buffer is not None else 0
        if buffer > 512 * 1024**2:
            raise ValueError("iperf3 socket buffer cannot exceed 512 MiB")
        udp_ciphers = list(dict.fromkeys(args.udp_cipher or ["aes128gcm"]))
        length = "8K" if args.udp_length is None else args.udp_length.upper()
        if not 16 <= byte_size(length) <= 65507:
            raise ValueError("UDP length must fit an iperf header and an IPv4 datagram (16 to 65507 bytes)")
        udp = dict(cipher=udp_ciphers[0], length=length, streams=1, tunnels=1,
                   bandwidth=args.udp_bandwidth, buffer_bytes=buffer)
        if len(udp_ciphers) > 1:
            udp["ciphers"] = udp_ciphers
    if args.udp_only:
        return dict(duration_s=args.time, repeats=args.repeats, metric="receiver_sum", cpu_count=CPUS,
                    udp_only=True, udp=udp)
    ciphers = values(args.ciphers, str.lower)
    reverse = values(args.narrow_ciphers, str.lower) if args.narrow_ciphers is not None else (
        ciphers if args.compare else ["none", "aes128gcm"])
    lengths = values(args.lengths, str.upper)
    tunnels = values(args.tunnels, lambda v: AUTO if v in ("auto", "cpu") else positive(v))
    streams = values(args.streams, positive)
    if not set(ciphers + reverse).issubset(CIPHERS):
        raise ValueError("allowed ciphers: " + ", ".join(CIPHERS))
    if any(not re.fullmatch(r"[1-9][0-9]*[KMG]?", length) for length in lengths):
        raise ValueError("invalid iperf3 length")
    if max(tunnels) > 64:
        raise ValueError("Floo supports at most 64 tunnels")
    if args.smoke:
        args.time = args.repeats = 1
        ciphers = reverse = ["aes128gcm"]
        lengths, streams, tunnels = ["128K"], [4], [1]
    return dict(duration_s=args.time, repeats=args.repeats, metric="receiver_sum", cpu_count=CPUS,
                ciphers=ciphers, narrow_ciphers=[] if args.skip_reverse else reverse,
                lengths=lengths, streams=streams, tunnels=tunnels,
                udp=udp,
                profile_tunnels=None if args.skip_profile or args.compare else (1 if args.smoke else AUTO),
                comparisons=list(PROXIES) if args.compare else [])


def trial(kind, cipher, length, streams, tunnels, repeat):
    mode = {"raw": "loopback", "raw_udp": "loopback", "udp": "forward", "profile": "forward"}.get(kind, kind)
    if kind in PROXIES:
        mode = "reverse"
    if kind == "profile":
        name = f"profile_{cipher}"
    elif cipher is None:
        name = f"{kind}_l{length}_P{streams}_r{repeat}"
    else:
        name = f"{kind}_{cipher}_l{length}_P{streams}_t{tunnels}_r{repeat}"
    return dict(cell=name, kind=kind, mode=mode, protocol="udp" if kind in ("raw_udp", "udp") else "tcp",
                cipher=cipher, length=length, streams=streams, tunnels=tunnels, repeat=repeat)


def plan(meta):
    repeats = range(1, meta["repeats"] + 1)
    udp = meta.get("udp")
    if meta.get("udp_only"):
        ciphers = udp.get("ciphers", [udp["cipher"]])
        if (not ciphers or ciphers[0] != udp["cipher"] or len(set(ciphers)) != len(ciphers)
                or not set(ciphers).issubset(CIPHERS)):
            raise ValueError("invalid UDP cipher plan")
        for repeat in repeats:
            yield trial("raw_udp", None, udp["length"], udp["streams"], None, repeat)
            for cipher in ciphers:
                yield trial("udp", cipher, udp["length"], udp["streams"], udp["tunnels"], repeat)
        return
    axes = meta["lengths"], meta["streams"], repeats
    for kind in ["raw", *meta.get("comparisons", [])]:
        for length, streams, repeat in itertools.product(*axes):
            yield trial(kind, None, length, streams, None, repeat)
    for mode, ciphers in (("forward", meta["ciphers"]), ("reverse", meta["narrow_ciphers"])):
        for cipher, tunnels, length, streams, repeat in itertools.product(ciphers, meta["tunnels"], *axes):
            yield trial(mode, cipher, length, streams, tunnels, repeat)
    if udp:
        for repeat in repeats:
            yield trial("udp", udp["cipher"], udp["length"], udp["streams"], udp["tunnels"], repeat)
    if meta.get("profile_tunnels"):
        for cipher in meta["ciphers"]:
            if cipher != "none":
                yield trial("profile", cipher, "128K", 4, meta["profile_tunnels"], 1)


def prepare(args, meta):
    if not shutil.which("iperf3"):
        raise ValueError("iperf3 is required")
    if not args.skip_build:
        subprocess.run([os.getenv("ZIG", "zig"), "build", "-Doptimize=fast", "--prefix-exe-dir", BIN],
                       cwd=ROOT, check=True)
    versions = []
    for name in ("flooc", "floos"):
        output = subprocess.check_output([BIN / name, "--version"], stderr=subprocess.STDOUT, text=True, timeout=5)
        match = re.search(rf"^{name} (\S+)$", output, re.M)
        if not match:
            raise ValueError(f"cannot determine version of {name}")
        versions.append(match[1])
    if versions[0] != versions[1]:
        raise ValueError("client and server version mismatch")
    iperf = subprocess.check_output(["iperf3", "--version"], text=True, timeout=5).partition("\n")[0]
    if not iperf:
        raise ValueError("cannot determine iperf3 version")
    meta.update(version=versions[0], floo_version=versions[0], iperf_version=iperf,
                binary_sha256=binary_hashes(), loadavg_start=host_load(),
                optimize="existing" if args.skip_build else "fast", started_at=utcnow(),
                uname=f"{platform.system()} {platform.release()} {platform.machine()}")


def allocate_ports(udp):
    # Hold distinct TCP sockets simultaneously. iperf3 UDP uses TCP control
    # and UDP data on the same port at both the target and listener.
    with ExitStack() as stack:
        ports = []
        while len(ports) < 3:
            sock = stack.enter_context(socket.socket())
            sock.bind((HOST, 0))
            addr = sock.getsockname()
            if udp and ports:
                datagram = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                try:
                    datagram.bind(addr)
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
            ports.append(addr[1])
        return ports


def floo_configs(row, tunnel, backend, listener, token):
    reverse = row["mode"] == "reverse"
    section = "reverse_services" if reverse else "services"
    secret = secrets.token_hex(32)
    def body(port):
        service = f'benchmark = "{HOST}:{port}"\n'
        if row["protocol"] == "udp":
            service += f'benchmark_udp = "{HOST}:{port}/udp"\n'
        return (f'cipher = "{row["cipher"]}"\npsk = "{secret}"\ntoken = "{token}"\n'
                f'[{section}]\n{service}[advanced]\ntcp_nodelay = true\nsocket_buffer_size = 8388608\n')
    server = f'bind = "{HOST}"\nport = {tunnel}\n' + body(listener if reverse else backend)
    client = f'server = "{HOST}:{tunnel}"\n' + body(backend if reverse else listener)
    client += f'num_tunnels = {row["tunnels"]}\nreconnect_enabled = false\nheartbeat_timeout_seconds = 60\n'
    return ([BIN / "floos"], server), ([BIN / "flooc"], client)


def proxy_configs(kind, tunnel, backend, listener, token):
    if kind == "frp":
        auth = f'auth.method = "token"\nauth.token = "{token}"\n'
        server = f'bindAddr = "{HOST}"\nproxyBindAddr = "{HOST}"\nbindPort = {tunnel}\n' + auth
        client = (f'serverAddr = "{HOST}"\nserverPort = {tunnel}\n{auth}'
                  f'[[proxies]]\nname = "iperf"\ntype = "tcp"\nlocalIP = "{HOST}"\n'
                  f'localPort = {backend}\nremotePort = {listener}\n')
        return (["frps", "-c"], server), (["frpc", "-c"], client)
    server = (f'[server]\nbind_addr = "{HOST}:{tunnel}"\n[server.services.iperf]\n'
              f'bind_addr = "{HOST}:{listener}"\ntoken = "{token}"\n')
    client = (f'[client]\nremote_addr = "{HOST}:{tunnel}"\n[client.services.iperf]\n'
              f'local_addr = "{HOST}:{backend}"\ntoken = "{token}"\n')
    return (["rathole", "--server"], server), (["rathole", "--client"], client)


def stop(child):
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def bound(port):
    # A bind probe avoids injecting an extra connection into iperf's control stream.
    with socket.socket() as sock:
        try:
            sock.bind((HOST, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return True
            raise
    return False


def check_alive(children):
    for child, log in children:
        if child.poll() is not None:
            raise RuntimeError(f"{child.args[0]} exited with {child.returncode}, see {log}")
        if "Tunnel ended (" in log.read_text(errors="replace"):
            raise RuntimeError(f"lost a tunnel, see {log}")


def wait_until(children, ready, label):
    deadline = time.monotonic() + 10
    while True:
        check_alive(children)
        if ready():
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"timed out waiting for {label}")
        time.sleep(0.05)


def start_session(stack, work, row):
    children = []
    profile = row["kind"] == "profile"
    env = dict(os.environ, FLOO_PROFILE_ENCRYPT="1" if profile else "0")
    def launch(name, command):
        log = work / "logs" / f"{row['cell']}_{name}.log"
        with log.open("w") as out:
            child = subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, env=env)
        stack.callback(stop, child)
        children.append((child, log))
        return log

    tunnel, backend, listener = allocate_ports(row["protocol"] == "udp")
    launch("iperf", ["iperf3", "-s", "-B", HOST, "-p", str(backend)])
    wait_until(children, lambda: bound(backend), "iperf3")
    if row["mode"] == "loopback":
        return backend, children

    token = secrets.token_hex(24)
    other = row["kind"] in PROXIES
    configs = (proxy_configs(row["kind"], tunnel, backend, listener, token) if other else
               floo_configs(row, tunnel, backend, listener, token))
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work)))
    for role, (command, content) in zip(("server", "client"), configs):
        config = directory / f"{role}.toml"
        config.write_text(content)
        log = launch(role, [*command, config])
        if other:
            port = tunnel if role == "server" else listener
            wait_until(children, lambda: bound(port), f"{role} port {port}")
        else:
            marker = "[READY] Server ready" if role == "server" else "[READY] client tunnel established"
            count = 1 if role == "server" else row["tunnels"]
            wait_until(children, lambda: log.read_text().count(marker) >= count, f"{marker} in {log}")
    return listener, children


def valid_rate(rate):
    return type(rate) in (float, int) and math.isfinite(rate) and rate > 0


def check_rate(bps, size, seconds, role):
    if not valid_rate(bps) or type(size) is not int or size <= 0 or not valid_rate(seconds):
        raise ValueError(f"missing or nonpositive {role} throughput")
    if not math.isclose(bps, 8 * size / seconds, rel_tol=1e-6):
        raise ValueError(f"{role} byte count and rate disagree")


def udp_metrics(row, udp):
    """Check original counters and derive delivery, including unseen trailing datagrams."""
    check_rate(row["sender_bits_per_second"], row["sent_bytes"], row["sender_seconds"], "sender")
    for key in ("sent_packets", "receiver_sequence", "reported_lost_packets", "target_bits_per_second",
                "buffer_bytes", "client_sndbuf_bytes", "client_rcvbuf_bytes"):
        if type(row[key]) is not int or row[key] < 0:
            raise ValueError(f"invalid UDP counter {key}")
    target = row["target_bits_per_second"]
    if target != target_rate(udp["bandwidth"]) or udp["streams"] != 1:
        raise ValueError("unexpected UDP rate or stream count")
    requested = udp["buffer_bytes"]
    if (row["buffer_bytes"] != requested or
            min(row["client_sndbuf_bytes"], row["client_rcvbuf_bytes"]) < max(1, requested)):
        raise ValueError("iperf3 did not apply the requested UDP socket buffer")
    sent = row["sent_packets"]
    sequence = row["receiver_sequence"]
    gaps = row["reported_lost_packets"]
    size = byte_size(udp["length"])
    # UDP uses fixed-size datagrams. iperf3's receiver packet count is the
    # highest sequence seen, including gaps but excluding a missing tail.
    if (not 0 <= gaps < sequence <= sent or row["sent_bytes"] != sent * size
            or row["received_bytes"] != (sequence - gaps) * size):
        raise ValueError("inconsistent UDP byte and packet counts")
    if (type(row["lost_percent"]) not in (int, float) or
            not math.isclose(row["lost_percent"], 100 * gaps / sent, abs_tol=1e-6)):
        raise ValueError("inconsistent UDP loss report")
    missing = row["sent_bytes"] - row["received_bytes"]
    return dict(sender_target_percent=100 * row["sender_bits_per_second"] / target if target else None,
                receiver_target_percent=100 * row["bits_per_second"] / target if target else None,
                missing_tail_packets=sent - sequence, missing_tail_bytes=(sent - sequence) * size,
                missing_bytes=missing, byte_loss_percent=100 * missing / row["sent_bytes"],
                delivered_percent=100 * row["received_bytes"] / row["sent_bytes"])


def parse_iperf(data, row, duration, udp=None):
    if not isinstance(data, dict):
        raise ValueError("malformed iperf3 result")
    if data.get("error"):
        raise ValueError(data["error"])
    start = data["start"]["test_start"]
    if (start["protocol"] != row["protocol"].upper() or start["num_streams"] != row["streams"]
            or start["duration"] != duration):
        raise ValueError("iperf3 ran with different parameters")
    # The sender and the older generic sum can overstate delivered throughput.
    receiver = data["end"]["sum_received"]
    bps = receiver["bits_per_second"]
    check_rate(bps, receiver["bytes"], receiver["seconds"], "receiver")
    result = dict(bits_per_second=bps, gbps=bps / 1e9, role="receiver",
                  received_bytes=receiver["bytes"], receiver_seconds=receiver["seconds"],
                  lost_percent=None)
    if row["protocol"] == "udp":
        if not udp or start["blksize"] != byte_size(udp["length"]):
            raise ValueError("unexpected UDP datagram size")
        sender = data["end"]["sum_sent"]
        result.update(sent_bytes=sender["bytes"], sender_seconds=sender["seconds"],
                      sender_bits_per_second=sender["bits_per_second"], sent_packets=sender["packets"],
                      target_bits_per_second=start["target_bitrate"], receiver_sequence=receiver["packets"],
                      reported_lost_packets=receiver["lost_packets"], lost_percent=receiver["lost_percent"],
                      buffer_bytes=data["start"]["sock_bufsize"], client_sndbuf_bytes=data["start"]["sndbuf_actual"],
                      client_rcvbuf_bytes=data["start"]["rcvbuf_actual"])
        result.update(udp_metrics(result, udp))
    return result


def profile_dump(work, children, row):
    lines = []
    for role, (child, log) in zip(("server", "client"), children[1:]):
        offset = log.stat().st_size
        child.send_signal(signal.SIGUSR1)
        pattern = re.compile(rf"\[PROFILE\] {role} encryption total=(\d+) ns calls=(\d+) avg=(\d+) ns")
        def snapshot():
            return pattern.search(log.read_bytes()[offset:].decode(errors="replace"))
        wait_until(children, snapshot, f"SIGUSR1 encryption counters in {log}")
        match = snapshot()
        total, calls, avg = map(int, match.groups())
        if calls <= 0 or total <= 0 or avg != total // calls:
            raise ValueError(f"inconsistent {role} encryption counters")
        lines.append(match.group())
        row[role + "_encrypt_total_ns"] = total
        row[role + "_encrypt_calls"] = calls
        row[role + "_encrypt_avg_ns"] = avg
    dump = work / "profiles" / (row["cipher"] + ".dump.txt")
    dump.write_text("\n".join(lines) + "\n")
    row["dump"] = str(dump)


def iperf_command(port, meta, row):
    command = ["iperf3", "-c", HOST, "-B", HOST, "-p", str(port), "-P", str(row["streams"]),
               "-t", str(meta["duration_s"]), "-l", row["length"], "-J", "--connect-timeout", "3000"]
    if row["protocol"] == "udp":
        udp = meta["udp"]
        command.extend(["-u", "-b", str(target_rate(udp["bandwidth"]))])
        if udp["buffer_bytes"]:
            command.extend(["-w", str(udp["buffer_bytes"])])
    return command


def udp_snapshot(role, output):
    """Return the shutdown snapshot, including iperf's UDP setup datagrams."""
    prefix = f"[PROFILE] {role} udp "
    for line in reversed(output.splitlines()):
        if line.startswith(prefix):
            fields = dict(item.split("=", 1) for item in line[len(prefix):].split())
            if any(not fields.get(k, "").isdecimal() for k in SOCKET_COUNTERS):
                raise ValueError(f"invalid {role} UDP counters")
            return {f"{role}_udp_{k}": int(fields[k]) for k in SOCKET_COUNTERS}
    return {}  # Older binaries have no UDP counters.


def run_trial(work, meta, row):
    missing = [name for name in PROXIES.get(row["kind"], ()) if not shutil.which(name)]
    if missing:
        row["status"] = "skipped (missing " + ", ".join(missing) + ")"
        return
    # Fresh endpoints per trial keep failed sessions and old UDP mappings out of later samples.
    with ExitStack() as stack:
        port, children = start_session(stack, work, row)
        output = work / "iperf" / (row["cell"] + ".json")
        row["log"] = str(output)
        command = iperf_command(port, meta, row)
        with output.open("w") as out, output.with_suffix(".stderr").open("w") as err:
            subprocess.run(command, timeout=meta["duration_s"] + 15, stdout=out, stderr=err, check=True)
        check_alive(children)
        measurements = parse_iperf(json.loads(output.read_text()), row, meta["duration_s"], meta.get("udp"))
        if row["kind"] == "profile":
            profile_dump(work, children, row)
    if row["kind"] == "udp":
        for role, (proc, path) in zip(("server", "client"), children[1:]):
            if proc.returncode != 0:
                raise RuntimeError(f"unclean {role} shutdown, see {path}")
            measurements.update(udp_snapshot(role, path.read_text(errors="replace")))
    row.update(status="ok", **measurements)


def identity(row):
    return tuple(row[field] for field in FIELDS)


def aggregate(cells, repeats):
    groups = {}
    for cell in cells:
        groups.setdefault(identity(cell), []).append(cell)
    for key, rows in groups.items():
        rates = [r["bits_per_second"] for r in rows if r["status"] == "ok"]
        mean = math.fsum(rates) / repeats if len(rates) == len(rows) == repeats else None
        desc = "{}/{}/{}/{}/l={}/P={}/tunnels={}".format(*(v if v is not None else "-" for v in key))
        group = dict(zip(FIELDS, key), key=desc, repeats=repeats, ok_repeats=len(rates),
                     gbps_values=[bps / 1e9 for bps in rates], bits_per_second_mean=mean,
                     gbps_mean=mean / 1e9 if mean is not None else None)
        if group["protocol"] == "udp":
            for field in ("received_bytes", "receiver_seconds", *UDP_FIELDS):
                group[field + "_values"] = [r[field] for r in rows if r["status"] == "ok"]
            for field in FLOO_FIELDS:
                if any(field in r for r in rows):
                    group[field + "_values"] = [r.get(field) for r in rows if r["status"] == "ok"]
        yield group


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False)
    try:
        with temp:
            json.dump(data, temp, indent=2, allow_nan=False)
            temp.write("\n")
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def export_baseline(source, destination):
    data = json.loads(source.read_text())
    meta = data["meta"]
    # Older results do not include hashes. Never assign today's binaries to a past run.
    if "binary_sha256" in meta:
        hashes = meta["binary_sha256"]
        if not isinstance(hashes, dict) or any(
                not re.fullmatch(r"[0-9a-f]{64}", hashes.get(name, "")) for name in ("flooc", "floos")):
            raise ValueError("invalid binary hashes, refusing baseline export")
    rows = data["cells"] + data["profiles"]
    def inventory(trials):
        return Counter((identity(row), row["repeat"]) for row in trials)
    if (not rows or meta["metric"] != "receiver_sum" or not meta.get("finished_at") or
            any(row["kind"] == "profile" for row in data["cells"]) or
            any(row["kind"] != "profile" for row in data["profiles"]) or
            inventory(rows) != inventory(plan(meta))):
        raise ValueError("missing or unexpected trials, refusing baseline export")
    for row in rows:
        if row["status"] != "ok" or row.get("role") != "receiver" or not valid_rate(row.get("bits_per_second")):
            raise ValueError(f"invalid trial {row['cell']}, refusing baseline export")
        check_rate(row["bits_per_second"], row["received_bytes"], row["receiver_seconds"], "receiver")
        if row["protocol"] == "udp":
            for key, expected in udp_metrics(row, meta["udp"]).items():
                if row[key] != expected:
                    raise ValueError(f"inconsistent UDP {key}, refusing baseline export")
        if row["kind"] == "profile":
            for role in ("client", "server"):
                total, calls, avg = (row[role + "_encrypt_" + key] for key in ("total_ns", "calls", "avg_ns"))
                if not valid_rate(calls) or not valid_rate(total) or avg != total // calls:
                    raise ValueError("invalid encryption profile, refusing baseline export")
    if source.resolve() == destination.resolve():
        raise ValueError("baseline and results paths must differ")
    profiles = [{k: v for k, v in p.items() if k not in ("dump", "log")} for p in data["profiles"]]
    write_json(destination, dict(version=meta["version"], metric=meta["metric"], source=source.name,
                                 created_at=utcnow(), meta=meta, cells=list(aggregate(data["cells"], meta["repeats"])), profiles=profiles))
    print(f"Wrote baseline {destination}")


def execute(args, meta):
    prepare(args, meta)
    directory = os.getenv("FLOO_BENCH_DIR")
    work = Path(directory or tempfile.mkdtemp(prefix="floo-bench-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    for sub in ("logs", "iperf", "profiles"):
        (work / sub).mkdir()
    print(f"Artifacts in {work}", flush=True)
    results = work / "results.json"
    data = dict(meta=meta, cells=[], profiles=[])
    write_json(work / "meta.json", meta)
    errors = 0
    try:
        with (work / "results.jsonl").open("w") as journal, (work / "results.tsv").open("w") as table:
            writer = csv.writer(table, delimiter="\t", lineterminator="\n")
            writer.writerow(COLUMNS)
            for row in plan(meta):
                row["loadavg_1m"] = host_load().get("1m")
                try:
                    run_trial(work, meta, row)
                except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    errors += 1
                    row["status"] = "error (" + " ".join(str(exc).split()) + ")"
                data["profiles" if row["kind"] == "profile" else "cells"].append(row)
                journal.write(json.dumps(row, allow_nan=False) + "\n")
                writer.writerow([row.get(field) for field in COLUMNS])
                journal.flush()
                table.flush()
                result = f"{row['gbps']:.6f} Gbit/s" if row["status"] == "ok" else row["status"]
                if row.get("lost_percent") is not None:
                    result += (f", {row['received_bytes']}/{row['sent_bytes']} bytes delivered"
                               f", {row['byte_loss_percent']:.3f}% missing"
                               f" ({row['lost_percent']:.3f}% reported, {row['missing_tail_packets']} trailing packets)")
                    if row["sender_target_percent"] is not None:
                        result += f", sender reached {row['sender_target_percent']:.2f}% of target"
                if row.get("client_udp_read_packets") is not None and row.get("server_udp_sent_packets") is not None:
                    result += (f", Floo client read {row['client_udp_read_packets']} packets"
                               f", server sent {row['server_udp_sent_packets']}"
                               f", send errors {row['server_udp_send_errors']}, rejected {row['server_udp_rejected']}")
                print(f"[{row['cell']}] {result}", flush=True)
        if binary_hashes() != meta["binary_sha256"]:
            raise ValueError("Floo binaries changed during the run, refusing baseline export")
        meta["finished_at"] = utcnow()
    finally:
        meta["loadavg_end"] = host_load()
        write_json(work / "meta.json", meta)
        write_json(results, data)
        with (work / "summary.tsv").open("w") as summary:
            writer = csv.writer(summary, delimiter="\t", lineterminator="\n")
            writer.writerow(("key", "ok_repeats", "repeats", "gbps_mean", "gbps_values"))
            for group in aggregate(data["cells"], meta["repeats"]):
                writer.writerow([group["key"], group["ok_repeats"], group["repeats"],
                                 group["gbps_mean"], ",".join(map(str, group["gbps_values"]))])
    print(f"Results in {results}")
    if errors:
        raise ValueError(f"{errors} failed trial(s), see {work}")
    if args.write_baseline:
        export_baseline(results, args.baseline_path)


def main(argv):
    args = options(argv)
    if args.export_baseline is not None:
        if not args.export_baseline and not os.getenv("FLOO_BENCH_DIR"):
            raise ValueError("pass a results.json path or set FLOO_BENCH_DIR")
        source = args.export_baseline or Path(os.environ["FLOO_BENCH_DIR"]) / "results.json"
        export_baseline(Path(source), args.baseline_path)
        return
    meta = matrix(args)
    print(f"Loopback receiver sum, {args.time}s x {args.repeats} repeats")
    if meta.get("udp"):
        udp = meta["udp"]
        print(f"UDP target {udp['bandwidth']} bit/s, socket buffer {udp['buffer_bytes'] or 'system default'}")
    if args.list:
        print("\t".join((*FIELDS, "repeat")))
        for row in plan(meta):
            print("\t".join(str(x) if x is not None else "-" for x in (*identity(row), row["repeat"])))
        return
    execute(args, meta)


def interrupted(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"fatal: {exc}")
