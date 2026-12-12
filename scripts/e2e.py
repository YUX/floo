"""Exercise real Floo processes on loopback. Requires only Python 3.9+.

Set FLOO_E2E_STRESS_ROUNDS to repeat the concurrent TCP tests on the same tunnels.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from check_examples import check_examples


BIN = Path(os.environ.get("FLOO_BIN_DIR", "zig-out/bin")).resolve()
SIZE = int(os.environ.get("FLOO_E2E_BYTES", 4 * 1024 * 1024))
STRESS_ROUNDS = int(os.environ.get("FLOO_E2E_STRESS_ROUNDS", "1"))
HOST = "127.0.0.1"
PSK = secrets.token_hex(32)
TOKEN = secrets.token_hex(24)
CLOSE = bytes(4)


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def read_all(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(min(65536, size - len(data)))
        if not chunk:
            raise EOFError(f"expected {size} bytes, received {len(data)}")
        data.extend(chunk)
    return bytes(data)


class EchoServer(socketserver.ThreadingTCPServer):
    # Keep Python's default backlog of five from rejecting a test burst.
    request_queue_size = 128


class DatagramServer(socketserver.UDPServer):
    # socketserver otherwise truncates datagrams at 8192 bytes.
    max_packet_size = 65536

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        super().server_bind()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        # Floo v2 has full CLOSE only. A zero length tells the backend
        # to close after its final reply without relying on half-close.
        with self.request as conn:
            conn.settimeout(20)
            try:
                while True:
                    n = int.from_bytes(read_all(conn, 4), "big")
                    if not n:
                        return
                    check(n <= max(SIZE, 8 << 20), "unexpected request length")
                    conn.sendall(read_all(conn, n))
            except (EOFError, OSError):
                pass  # doctor probes, canceled and slow-reader connections


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def backend(stack, server, handler, host=HOST):
    srv = stack.enter_context(server((host, 0), handler))
    srv.daemon_threads = True
    thread = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    stack.callback(thread.join)
    stack.callback(srv.shutdown)
    return srv.server_address[1]


def reserve_ports():
    # Hold the reservations concurrently to prevent duplicates. Reserve
    # both protocols as UDP and TCP ephemeral ranges can overlap.
    with ExitStack() as stack:
        ports = []
        while len(ports) < 7:
            tcp = stack.enter_context(socket.socket())
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
            udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            try:
                udp.bind((HOST, port))
            except OSError:
                continue
            ports.append(port)
        return ports


class Process:
    def __init__(self, stack, config, binary):
        self.log = config.with_suffix(".log")
        with self.log.open("wb") as output:
            self.proc = subprocess.Popen([BIN / binary, config], stdout=output, stderr=output)
        stack.callback(self.stop)
        self.stopped = False

    def wait(self, text, count=1, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            if self.log.read_text(errors="replace").count(text) >= count:
                return
            time.sleep(0.025)
        raise AssertionError(f"waiting for {text!r} x{count}\n{self.log.read_text()[-3000:]}")

    def stop(self):
        if self.stopped:
            return
        self.stopped = True
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            status = self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise AssertionError(f"shutdown timed out: {self.log.name}")
        output = self.log.read_text(errors="replace")
        if sys.exc_info()[0] is not None:
            print(f"{self.log.name}\n{output[-3000:]}", file=sys.stderr)
        check(status == 0 and "leaked" not in output and "panic" not in output,
              f"{self.log.name} exited {status}\n{output[-3000:]}")


def probe(binary, path, mode="--doctor", success=True):
    proc = subprocess.run([BIN / binary, mode, path], timeout=12, capture_output=True, text=True)
    check(proc.returncode == (0 if success else 1), f"{binary} {mode}: {proc.stderr}")
    if not success:
        check("Connection attempt failed" in proc.stderr, "expected handshake rejection")


def exchange(port, size, host=HOST):
    data = os.urandom(size)
    with socket.create_connection((host, port), timeout=20) as conn:
        conn.sendall(size.to_bytes(4, "big") + data)
        check(read_all(conn, size) == data, f"TCP mismatch on {port}")
        conn.sendall(CLOSE)


def udp_echo(port, host=HOST, *, large=False):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        sock.settimeout(4)
        # Send large datagrams individually. A fan-out burst also tests
        # kernel queue capacity and could drop a packet on a busy runner.
        lengths = [0, 9, 1400, 8192]
        if large:
            lengths.append(60000)
        for length in lengths:
            data = os.urandom(length)
            sock.sendto(data, (host, port))
            try:
                reply, _ = sock.recvfrom(65536)
            except socket.timeout as exc:
                raise AssertionError(f"UDP timeout on {host}:{port} ({length} bytes)") from exc
            check(reply == data, f"UDP mismatch on {host}:{port} ({length} bytes, got {len(reply)})")


def check_rejections(peer, bad, unknown, count):
    for port, reason in ((bad, "authentication_failed"), (unknown, "unknown_service")):
        with socket.create_connection((HOST, port), timeout=5) as conn:
            try:
                conn.sendall(b"\0\0\0\4test")
                check(not conn.recv(4), f"rejected service on {port} forwarded data")
            except (ConnectionResetError, BrokenPipeError):
                pass
        # A reset or an exhausted queue alone cannot establish that the
        # remote peer rejected this particular request.
        peer.wait(f"rejected ({reason})", count)


def batch_close(local, reverse, bad, unknown, peer, rejection_count):
    # Establish every stream before any close. Each half contains both
    # directions and spans both tunnels, regardless of thread scheduling.
    with ExitStack() as stack:
        streams = []
        for port in (local, reverse) * 32:
            streams.append(stack.enter_context(socket.create_connection((HOST, port), timeout=10)))
        for index, conn in enumerate(streams):
            conn.sendall(b"\0\0\0\1" + bytes([index]))
        for index, conn in enumerate(streams):
            check(read_all(conn, 1) == bytes([index]), f"wrong initial stream {index}")

        check_rejections(peer, bad, unknown, rejection_count)

        # Issue all requests in a group before reading any responses. Each
        # target closes immediately after its last DATA. Siblings must stay
        # usable and every byte must arrive before the corresponding EOF.
        for start in (0, 32):
            group = streams[start:start + 32]
            payloads = [os.urandom(32768 + i) for i in range(start, start + len(group))]
            for conn, data in zip(group, payloads):
                conn.sendall(len(data).to_bytes(4, "big") + data + CLOSE)
            for index, (conn, data) in enumerate(zip(group, payloads), start):
                check(read_all(conn, len(data)) == data, f"wrong final stream {index}")
                check(conn.recv(1) == b"", f"expected EOF on stream {index}")


def exercise(work, tcp, udp, cipher, full):
    link, local, reverse, udp_a, udp_b, bad, failing = reserve_ports()
    server = work / "server.toml"
    client = work / "client.toml"
    tunnels = 2 if full else 1
    common = f"""
psk = "{PSK}"
token = "{TOKEN}"
cipher = "{cipher}"
"""
    tuning = """
heartbeat_interval_seconds = 1
heartbeat_timeout_seconds = 5
udp_timeout_seconds = 1
socket_buffer_size = 262144
"""
    server.write_text(f"""bind = "{HOST}"
port = {link}
{common}
[services]
echo = "localhost:{tcp}"
a = "{HOST}:{udp}/udp"
b = "{HOST}:{udp}/udp"
denied = "{HOST}:{tcp}"
denied.token = "{secrets.token_hex(24)}"
[reverse_services]
reverse = "{HOST}:{reverse}"
[advanced]
{tuning}""")
    client.write_text(f"""server = "localhost:{link}"
{common}
[services]
echo = "{HOST}:{local}"
a = "{HOST}:{udp_a}/udp"
b = "{HOST}:{udp_b}/udp"
denied = "{HOST}:{bad}"
unknown = "{HOST}:{failing}"
[reverse_services]
reverse = "{HOST}:{tcp}"
[advanced]
num_tunnels = {tunnels}
reconnect_initial_delay_ms = 100
reconnect_max_delay_ms = 300
{tuning}""")

    with ExitStack() as stack:
        probe("floos", server)
        if full:
            # Individually free ports can still conflict within one config.
            conflict = work / "conflict.toml"
            conflict.write_text(server.read_text().replace(f":{reverse}", f":{link}"))
            probe("floos", conflict, "--check")
            result = subprocess.run([BIN / "floos", "--doctor", conflict], timeout=10,
                                    capture_output=True, text=True)
            check(result.returncode == 1 and "AddressInUse" in result.stderr,
                  "doctor missed conflicting listeners")
        relay = Process(stack, server, "floos")
        relay.wait("Server ready")
        # A stalled handshake must not block acceptance of other tunnels.
        idle = stack.enter_context(socket.create_connection((HOST, link), timeout=5))
        probe("flooc", client)
        if full:
            relay.proc.send_signal(signal.SIGHUP)
            relay.wait("Restart Floo")
        idle.close()
        bad_psk = work / "bad.toml"
        bad_psk.write_text(client.read_text().replace(PSK, secrets.token_hex(32)))
        probe("flooc", bad_psk, "--ping", success=False)
        peer = Process(stack, client, "flooc")
        peer.wait("client tunnel established", tunnels)
        exchange(local, SIZE if full else 65537)
        exchange(reverse, SIZE if full else 65537)
        udp_echo(udp_a, large=full)
        udp_echo(udp_b)
        check_rejections(peer, bad, failing, 1)
        exchange(local, 51)
        print(f"[ok] {cipher} forward, reverse, two UDP services, wrong PSK/token and unknown service", flush=True)
        if not full:
            return

        with ThreadPoolExecutor(max_workers=8) as pool:
            for iteration in range(STRESS_ROUNDS):
                list(pool.map(lambda i: exchange(local if i % 2 else reverse, 32000 + i), range(32)))
                batch_close(local, reverse, bad, failing, peer, iteration + 2)
            list(pool.map(udp_echo, [udp_a, udp_b] * 4))
        print(f"[ok] 32 exchanges on 8 threads and 64 open streams × {STRESS_ROUNDS}, "
              "batched close, isolated rejection and independent UDP sources", flush=True)
        # Force backpressure, then abandon a stream mid-response.
        with socket.create_connection((HOST, local), timeout=15) as stalled:
            stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            n = 4 << 20
            stalled.sendall(n.to_bytes(4, "big") + bytes(n))
            time.sleep(0.2)
            for _ in range(4):
                exchange(local, 901)
        for _ in range(32):
            exchange(local, 17)
        for process in (relay, peer):
            process.proc.send_signal(signal.SIGUSR1)
            process.wait("throughput tx=")
        print("[ok] slow reader, rapid churn, live statistics", flush=True)

        # Leave peers connected beyond the configured heartbeat timeout.
        time.sleep(5.2)
        exchange(reverse, 16384)
        check(peer.log.read_text().count("client tunnel established") == tunnels,
              "unexpected tunnel reconnect before restart")
        relay.stop()
        replacement = Process(stack, server, "floos")
        replacement.wait("Server ready")
        peer.wait("client tunnel established", 2 * tunnels)
        exchange(local, 65537)
        exchange(reverse, 65537)
        udp_echo(udp_a)
        udp_echo(udp_b)
        print("[ok] heartbeat, relay restart and TCP/UDP reattachment", flush=True)


def ipv6(work):
    # Use numeric endpoints so the address-family choice is deterministic.
    host = "::1"
    class Tcp6(EchoServer):
        address_family = socket.AF_INET6

    class Udp6(DatagramServer):
        address_family = socket.AF_INET6

    with ExitStack() as stack:
        try:
            probe6 = stack.enter_context(socket.socket(socket.AF_INET6))
            probe6.bind((host, 0))
        except OSError as exc:
            if exc.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT):
                raise
            print("[skip] IPv6 loopback unavailable")
            return
        link = probe6.getsockname()[1]
        targets = backend(stack, Tcp6, Echo, host), backend(stack, Udp6, Datagram, host)
        with socket.socket(socket.AF_INET6) as reservation:
            reservation.bind((host, 0))
            local = reservation.getsockname()[1]
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as reservation:
            reservation.bind((host, 0))
            datagram = reservation.getsockname()[1]
        def services(tcp, udp):
            return f'psk = "{PSK}"\ntoken = "{TOKEN}"\n[services]\ntcp = "[::1]:{tcp}"\nudp = "[::1]:{udp}/udp"\n'
        server = work / "ipv6-server.toml"
        client = work / "ipv6-client.toml"
        server.write_text(f'bind = "::1"\nport = {link}\n' + services(*targets))
        client.write_text(f'server = "[::1]:{link}"\n' + services(local, datagram) + "[advanced]\nnum_tunnels = 1\n")
        probe6.close()
        Process(stack, server, "floos").wait("Server ready")
        Process(stack, client, "flooc").wait("client tunnel established")
        exchange(local, 65537, host)
        udp_echo(datagram, host, large=True)
        print("[ok] IPv6 tunnel, TCP target and UDP source mapping through 60000 bytes")


def main():
    check(1 <= STRESS_ROUNDS <= 100, "FLOO_E2E_STRESS_ROUNDS must be 1 through 100")
    check_examples(BIN)
    with tempfile.TemporaryDirectory(prefix="floo-e2e-") as tmp, ExitStack() as stack:
        ipv6(Path(tmp))
        tcp = backend(stack, EchoServer, Echo)
        udp = backend(stack, DatagramServer, Datagram)
        ciphers = os.environ.get("FLOO_E2E_CIPHERS", "aegis128l,chacha20poly1305,aes256gcm,none")
        for index, cipher in enumerate(ciphers.split(",")):
            exercise(Path(tmp), tcp, udp, cipher, index == 0)
    print("[ok] all processes exited cleanly")


if __name__ == "__main__":
    main()
