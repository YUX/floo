"""Offline regression tests for the benchmark calculations and export gate."""
import json
import os
from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import perf_matrix as bench


class MetadataTests(unittest.TestCase):
    def test_same_version_binary_replacement_blocks_export(self):
        args = bench.options(["--skip-build", "--smoke", "--skip-udp", "--skip-profile", "--write-baseline"])
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            args.baseline_path = directory / "candidate.json"
            for name in ("flooc", "floos"):
                (directory / name).write_bytes(b"abc")
            def replace_client(work, meta, row):
                row["status"] = "skipped"
                (directory / "flooc").write_bytes(b"replacement")
            with patch.object(bench, "BIN", directory), patch.dict(os.environ, {"FLOO_BENCH_DIR": temp}), \
                    patch("shutil.which", return_value="iperf3"), patch("subprocess.check_output", side_effect=[
                        "flooc 0.3.0", "floos 0.3.0", "iperf3 test"]), patch.object(bench, "run_trial", replace_client), \
                    patch("os.getloadavg", return_value=(1, 2, 3), create=True), redirect_stdout(StringIO()):
                with self.assertRaisesRegex(ValueError, "binaries changed"):
                    bench.execute(args, bench.matrix(args))
            results = json.loads((directory / "results.json").read_text())
            meta = results["meta"]
            for name in ("flooc", "floos"):
                self.assertEqual(meta["binary_sha256"][name],
                                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            self.assertEqual(meta["loadavg_start"], {"1m": 1, "5m": 2, "15m": 3})
            self.assertEqual(meta["loadavg_end"], meta["loadavg_start"])
            self.assertEqual(results["cells"][0]["loadavg_1m"], 1)
            self.assertNotIn("finished_at", meta)
            self.assertFalse(args.baseline_path.exists())

    def test_no_load_average_available(self):
        with patch("os.getloadavg", side_effect=OSError, create=True):
            self.assertEqual(bench.host_load(), {})


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.trial = bench.trial("forward", "aes128gcm", "128K", 4, 1, 1)
        self.receiver = dict(bits_per_second=2e9, bytes=500_000_000, seconds=2)
        self.result = {
            "start": {"test_start": dict(protocol="TCP", num_streams=4, duration=2)},
            "end": {"sum_sent": dict(bits_per_second=4e9), "sum_received": self.receiver},
        }

    def test_receiver_sum_with_decimal_units(self):
        self.assertEqual(bench.parse_iperf(self.result, self.trial, 2)["gbps"], 2.0)
        del self.result["end"]["sum_received"]
        with self.assertRaises(KeyError):
            bench.parse_iperf(self.result, self.trial, 2)

    def test_invalid_measurements(self):
        for rate in (0, -1, float("nan"), float("inf"), 4e9):
            self.receiver["bits_per_second"] = rate
            with self.assertRaises(ValueError):
                bench.parse_iperf(self.result, self.trial, 2)

    def test_incomplete_repeats_have_no_mean(self):
        self.trial.update(status="ok", bits_per_second=2e9)
        rows = [self.trial, dict(self.trial, repeat=2, status="error")]
        group, = bench.aggregate(rows, 2)
        self.assertIsNone(group["gbps_mean"])
        self.assertEqual(group["ok_repeats"], 1)

    def test_export_rejects_duplicates_and_changed_measurements(self):
        meta = bench.matrix(bench.options(["--smoke", "--skip-udp", "--skip-profile"]))
        meta.update(version="test", finished_at="now", duration_s=2)
        cells = list(bench.plan(meta))
        for row in cells:
            row.update(status="ok", **bench.parse_iperf(self.result, row, 2))
        data = dict(meta=meta, cells=cells, profiles=[])
        with TemporaryDirectory() as temp:
            source, target = (Path(temp) / name for name in ("run.json", "baseline.json"))
            source.write_text(json.dumps(data))
            bench.export_baseline(source, target)
            original = target.read_bytes()
            for invalid in (cells[:-1], cells + [cells[0]], [dict(cells[0], received_bytes=1), *cells[1:]]):
                source.write_text(json.dumps(dict(data, cells=invalid)))
                with self.assertRaises(ValueError):
                    bench.export_baseline(source, target)
                self.assertEqual(target.read_bytes(), original)


class UdpTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"FLOO_SKIP_UDP": "0", "FLOO_SKIP_PROFILE": "0", "FLOO_SKIP_REVERSE": "0"})
        env.start()
        self.addCleanup(env.stop)
        self.meta = bench.matrix(bench.options([
            "--udp-only", "-t", "1", "-r", "1", "--udp-bandwidth", "1M", "--udp-buffer", "4M",
        ]))
        self.raw, self.tunnel = bench.plan(self.meta)
        self.data = {
            "start": dict(test_start=dict(protocol="UDP", duration=1, num_streams=1,
                                          target_bitrate=1_000_000, blksize=8192),
                          sock_bufsize=4 << 20, sndbuf_actual=8 << 20, rcvbuf_actual=8 << 20),
            "end": {
                "sum_sent": dict(bytes=81920, seconds=1, bits_per_second=655360, packets=10),
                "sum_received": dict(bytes=49152, seconds=2, bits_per_second=196608,
                                     packets=8, lost_packets=2, lost_percent=20),
            },
        }

    def parse(self, data):
        return bench.parse_iperf(data, self.tunnel, 1, self.meta["udp"])

    def test_final_udp_socket_counters_are_per_role(self):
        fmt = ("[PROFILE] {} udp read_packets={} read_bytes=10240 sent_packets=1 "
               "sent_bytes=4 send_errors=0 rejected=0")
        log = "\n".join((fmt.format("client", 4), fmt.format("client", 10), fmt.format("server", 1)))
        self.assertEqual(bench.udp_snapshot("client", log)["client_udp_read_packets"], 10)
        self.assertEqual(bench.udp_snapshot("server", log)["server_udp_read_packets"], 1)
        self.assertEqual(bench.udp_snapshot("client", ""), {})
        with self.assertRaises(ValueError):
            bench.udp_snapshot("client", fmt.format("client", -1))

    def test_plan_and_commands_match(self):
        self.assertEqual(self.raw["mode"], "loopback")
        self.assertEqual(self.tunnel["mode"], "forward")
        self.assertEqual(self.tunnel["cipher"], "aes128gcm")
        command = bench.iperf_command(1234, self.meta, self.raw)
        self.assertEqual(command, bench.iperf_command(1234, self.meta, self.tunnel))
        self.assertEqual(command[-5:], ["-u", "-b", "1000000", "-w", "4194304"])
        repeated = list(bench.plan(dict(self.meta, repeats=3)))
        self.assertEqual([row["repeat"] for row in repeated], [1, 1, 2, 2, 3, 3])
        smoke = bench.matrix(bench.options(["--smoke"]))
        self.assertEqual([row["kind"] for row in bench.plan(smoke)], ["raw", "forward", "reverse", "udp", "profile"])
        self.assertNotIn("-w", bench.iperf_command(1234, smoke, self.tunnel))

    def test_udp_length_is_applied_to_each_trial(self):
        for length in ("1400", "8k"):
            meta = bench.matrix(bench.options(["--udp-only", "--udp-length", length]))
            for row in bench.plan(meta):
                command = bench.iperf_command(9000, meta, row)
                self.assertEqual(command[command.index("-l") + 1], length.upper())
        for bad in ("0", "15", "65508", "64K", "-1K", "1MB"):
            with self.assertRaises(ValueError):
                bench.matrix(bench.options(["--udp-only", "--udp-length=" + bad]))

    def test_select_udp_ciphers(self):
        args = ["--udp-only", "-r", "1", "--udp-cipher", "AEGIS128L"]
        single = bench.matrix(bench.options(args))
        raw, tunnel = bench.plan(single)
        self.assertIsNone(raw["cipher"])
        self.assertEqual(single["udp"]["cipher"], "aegis128l")
        for _, config in bench.floo_configs(tunnel, 1, 2, 3, "test"):
            self.assertIn('cipher = "aegis128l"', config)
        multi = bench.matrix(bench.options(args + ["--udp-cipher", "aes128gcm", "--udp-cipher", "aegis128l"]))
        rows = list(bench.plan(multi))
        self.assertEqual([r["cipher"] for r in rows], [None, "aegis128l", "aes128gcm"])
        self.assertEqual(len({r["cell"] for r in rows}), 3)
        self.assertEqual(len({tuple(bench.iperf_command(1234, multi, r)) for r in rows}), 1)

    def test_delivery_includes_missing_tail(self):
        result = self.parse(self.data)
        self.assertEqual(result["sent_bytes"], 81920)
        self.assertEqual(result["received_bytes"], 49152)
        self.assertEqual(result["missing_tail_packets"], 2)
        self.assertEqual(result["missing_tail_bytes"], 16384)
        self.assertEqual(result["missing_bytes"], 32768)
        self.assertEqual(result["lost_percent"], 20)
        self.assertEqual(result["byte_loss_percent"], 40)
        self.assertEqual(result["delivered_percent"], 60)
        self.assertAlmostEqual(result["sender_target_percent"], 65.536)
        self.assertAlmostEqual(result["receiver_target_percent"], 19.6608)

    def test_unlimited_bandwidth_and_complete_delivery(self):
        self.meta["udp"]["bandwidth"] = "0"
        self.data["start"]["test_start"]["target_bitrate"] = 0
        self.data["end"]["sum_received"] = dict(self.data["end"]["sum_sent"], lost_packets=0, lost_percent=0)
        result = self.parse(self.data)
        self.assertIsNone(result["sender_target_percent"])
        self.assertIsNone(result["receiver_target_percent"])
        self.assertEqual(result["delivered_percent"], 100)
        self.assertEqual(result["missing_tail_packets"], 0)

    def test_bad_parameters_and_counters(self):
        self.assertEqual(bench.target_rate("1.25G"), 1_250_000_000)
        for option, value in (("--udp-buffer", "0"), ("--udp-buffer", "1G"), ("--udp-buffer", "4MB"),
                              ("--udp-bandwidth", "0.1"), ("--udp-bandwidth", "nan")):
            with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                bench.matrix(bench.options(["--udp-only", option, value]))
        for section, key, value in (
            ("sum_sent", "bytes", 81920.5), ("sum_sent", "bits_per_second", 1),
            ("sum_sent", "packets", 9), ("sum_received", "packets", 11),
            ("sum_received", "lost_packets", -1), ("sum_received", "lost_percent", 25),
            ("start", "sock_bufsize", 0), ("start", "rcvbuf_actual", 4096),
            ("test_start", "blksize", 4096), ("test_start", "target_bitrate", 1000),
        ):
            data = deepcopy(self.data)
            sections = dict(data["end"], start=data["start"], test_start=data["start"]["test_start"])
            sections[section][key] = value
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                self.parse(data)

    def test_export_preserves_counts_and_rejects_edits(self):
        self.meta.update(version="test", finished_at="now")
        measurements = self.parse(self.data)
        rows = [dict(row, status="ok", **measurements) for row in (self.raw, self.tunnel)]
        with TemporaryDirectory() as temp:
            source = Path(temp) / "run.json"
            target = Path(temp) / "baseline.json"
            source.write_text(json.dumps(dict(meta=self.meta, cells=rows, profiles=[])))
            bench.export_baseline(source, target)
            original = target.read_bytes()
            raw, tunnel = json.loads(original)["cells"]
            self.assertEqual(raw["sent_bytes_values"], [81920])
            self.assertEqual(tunnel["received_bytes_values"], [49152])
            self.assertEqual(tunnel["missing_tail_packets_values"], [2])
            for field in ("sent_bytes", "missing_tail_packets", "sender_target_percent", "reported_lost_packets",
                          "buffer_bytes", "byte_loss_percent", "target_bits_per_second"):
                bad = [rows[0], dict(rows[1], **{field: 0})]
                source.write_text(json.dumps(dict(meta=self.meta, cells=bad, profiles=[])))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    bench.export_baseline(source, target)
                self.assertEqual(target.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
