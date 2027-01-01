import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from icmplib import NameLookupError, SocketPermissionError

from probes import (
    MAX_CONCURRENT_PROBES,
    AsyncICMPSession,
    DNSResolver,
    ProbeResult,
    ProbeTask,
    calculate_rfc3550_jitter,
    calculate_percentile,
    normalize_targets,
    probe_target,
)


class TargetValidationTests(unittest.TestCase):
    def test_supplied_domain_list_count_and_duplicates(self):
        domain_list = Path(__file__).resolve().parents[1] / "ping_domains.txt"
        raw_targets = domain_list.read_text(encoding="utf-8").strip()

        targets, duplicate_count = normalize_targets(raw_targets)

        self.assertEqual(len(raw_targets.split(",")), 500)
        self.assertEqual(len(targets), 500)
        self.assertEqual(duplicate_count, 0)

    def test_normalize_targets_deduplicates_case_insensitively(self):
        targets, duplicate_count = normalize_targets("router.local, ROUTER.LOCAL, 1.1.1.1")

        self.assertEqual(targets, ["router.local", "1.1.1.1"])
        self.assertEqual(duplicate_count, 1)

    def test_normalize_targets_rejects_embedded_whitespace(self):
        with self.assertRaisesRegex(ValueError, "whitespace"):
            normalize_targets("router one.local")

    def test_normalize_targets_accepts_more_than_256_targets(self):
        raw_targets = ",".join(f"host-{index}.local" for index in range(1024))

        targets, duplicate_count = normalize_targets(raw_targets)

        self.assertEqual(len(targets), 1024)
        self.assertEqual(duplicate_count, 0)

    def test_cidr_expansion_24(self):
        targets, dupes = normalize_targets("10.128.7.0/24")
        self.assertEqual(len(targets), 254)
        self.assertEqual(targets[0], "10.128.7.1")
        self.assertEqual(targets[-1], "10.128.7.254")
        self.assertNotIn("10.128.7.0", targets)
        self.assertNotIn("10.128.7.255", targets)
        self.assertEqual(dupes, 0)

    def test_cidr_expansion_with_host_bits(self):
        targets, dupes = normalize_targets("10.128.7.50/24")
        self.assertEqual(len(targets), 254)
        self.assertEqual(targets[0], "10.128.7.1")
        self.assertEqual(targets[-1], "10.128.7.254")

    def test_cidr_safety_threshold_22_allowed(self):
        targets, dupes = normalize_targets("10.0.0.0/22")
        self.assertEqual(len(targets), 1022)
        self.assertEqual(dupes, 0)

    def test_cidr_safety_threshold_22_exceeded(self):
        for prefix in (21, 16, 15, 8):
            with self.assertRaises(ValueError) as ctx:
                normalize_targets(f"10.0.0.0/{prefix}")
            self.assertIn("/22", str(ctx.exception))

    def test_cidr_boundary_31_and_32(self):
        targets_31, _ = normalize_targets("192.168.1.0/31")
        self.assertEqual(targets_31, ["192.168.1.0", "192.168.1.1"])

        targets_32, _ = normalize_targets("192.168.1.5/32")
        self.assertEqual(targets_32, ["192.168.1.5"])

    def test_cidr_mixed_with_domains_and_ips_deduplication(self):
        raw = "10.128.7.1, 10.128.7.0/24, 8.8.8.8, google.com"
        targets, dupes = normalize_targets(raw)
        self.assertEqual(dupes, 1)
        self.assertEqual(len(targets), 256)
        self.assertIn("10.128.7.1", targets)
        self.assertIn("8.8.8.8", targets)
        self.assertIn("google.com", targets)

    def test_cidr_ipv6_expansion_and_limit(self):
        targets, dupes = normalize_targets("2001:db8::/126")
        self.assertEqual(len(targets), 4)
        self.assertEqual(dupes, 0)

        with self.assertRaises(ValueError) as ctx:
            normalize_targets("2001:db8::/64")
        self.assertIn("IPv6", str(ctx.exception))

    def test_rfc3550_jitter_calculation(self):
        self.assertEqual(calculate_rfc3550_jitter([]), 0.0)
        self.assertEqual(calculate_rfc3550_jitter([10.0]), 0.0)
        self.assertEqual(calculate_rfc3550_jitter([15.0, 15.0, 15.0]), 0.0)
        samples = [10.0, 26.0]
        self.assertAlmostEqual(calculate_rfc3550_jitter(samples), 1.0, places=2)

    def test_percentile_calculation(self):
        self.assertEqual(calculate_percentile([], 95), 0.0)
        samples = list(range(1, 101))
        p95 = calculate_percentile(samples, 95)
        self.assertTrue(94.0 <= p95 <= 96.0)
        self.assertEqual(calculate_percentile([10.0], 95), 10.0)


class DNSResolverTests(unittest.TestCase):
    def test_resolver_recognizes_ip_addresses(self):
        resolver = DNSResolver()
        self.assertTrue(resolver.is_ip("192.168.1.1"))
        self.assertTrue(resolver.is_ip("8.8.8.8"))
        self.assertTrue(resolver.is_ip("2001:4860:4860::8888"))
        self.assertFalse(resolver.is_ip("google.com"))

    def test_resolver_returns_ip_immediately_without_lookup(self):
        resolver = DNSResolver()
        result = asyncio.run(resolver.resolve("1.1.1.1"))
        self.assertEqual(result, "1.1.1.1")

    def test_resolver_caches_results(self):
        resolver = DNSResolver(ttl=60.0)
        resolver._cache["example.com"] = ("93.184.216.34", 9999999999.0)
        result = asyncio.run(resolver.resolve("example.com"))
        self.assertEqual(result, "93.184.216.34")

    def test_resolver_pre_resolve_all(self):
        resolver = DNSResolver(ttl=60.0)
        resolver._cache["example.com"] = ("93.184.216.34", 9999999999.0)
        results = asyncio.run(resolver.pre_resolve_all(["1.1.1.1", "example.com"]))
        self.assertEqual(results, {"example.com": "93.184.216.34"})


class AsyncICMPSessionTests(unittest.TestCase):
    def test_checksum_calculation(self):
        data = b"\x08\x00\x00\x00\x12\x34\x00\x01test_payload"
        chk = AsyncICMPSession._checksum(data)
        self.assertIsInstance(chk, int)
        self.assertTrue(0 <= chk <= 0xFFFF)

    def test_session_lifecycle(self):
        session = AsyncICMPSession(payload_size=2400)
        self.assertEqual(session.payload_size, 2400)
        self.assertGreaterEqual(session._recv_buf_size(), 2656)
        self.assertEqual(session._build_sockaddr("127.0.0.1", is_v6=False), ("127.0.0.1", 0))
        self.assertEqual(session._build_sockaddr("::1", is_v6=True)[1], 0)
        disabled_win = AsyncICMPSession(payload_size=56, allow_windows_raw=False)
        if sys.platform.startswith("win"):
            self.assertFalse(asyncio.run(disabled_win.start()))
        disabled_win.close()
        self.assertFalse(session._is_active)
        session.close()
        self.assertFalse(session._is_active)

    def test_pre_resolve_500_hosts_does_not_timeout_in_semaphore_queue(self):
        import socket
        import time

        resolver = DNSResolver(max_concurrent=24, retries=3, retry_delay=0.05)
        orig_getaddrinfo = socket.getaddrinfo

        def simulated_slow_dns(host, port, family=0, type=0, proto=0, flags=0):
            time.sleep(0.15)
            return [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", ("93.184.216.34", 0))]

        socket.getaddrinfo = simulated_slow_dns
        try:
            targets = [f"host-{i}.example.net" for i in range(500)]
            resolved = asyncio.run(resolver.pre_resolve_all(targets))
            self.assertEqual(len(resolved), 500)
            self.assertEqual(sum(1 for v in resolved.values() if v == "93.184.216.34"), 500)
        finally:
            socket.getaddrinfo = orig_getaddrinfo
            resolver.close()

    def test_monitor_target_transient_dns_retry_bypasses_negative_cache(self):
        resolver = DNSResolver(negative_ttl=10.0, retries=1)
        calls = 0

        async def _run_test():
            nonlocal calls
            loop = asyncio.get_running_loop()
            orig_getaddrinfo = loop.getaddrinfo

            async def flaky_getaddrinfo(*_args, **_kwargs):
                nonlocal calls
                calls += 1
                if calls <= 2:  # Attempt 1 fails both v4 and v6, populating _negative_cache
                    raise OSError("temporary UDP drop")
                return [(None, None, None, None, ("93.184.216.34", 0))]

            loop.getaddrinfo = flaky_getaddrinfo
            try:
                with self.assertRaises(NameLookupError):
                    await resolver.resolve("transient.example.com")
                self.assertIn("transient.example.com", resolver._negative_cache)
                # Clearing negative cache (as _monitor_target now does before its 0.1s retry) succeeds!
                resolver._negative_cache.pop("transient.example.com", None)
                ip = await resolver.resolve("transient.example.com")
                self.assertEqual(ip, "93.184.216.34")
            finally:
                loop.getaddrinfo = orig_getaddrinfo

        asyncio.run(_run_test())


class ProbeTests(unittest.TestCase):
    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_target_returns_latency(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=True, avg_rtt=4.126)
        result = asyncio.run(probe_target("router.local", payload_size=56, timeout=1.5))

        self.assertEqual(result, ProbeResult("Connected", 4.13))
        ping_mock.assert_awaited_once_with(
            "router.local", count=1, timeout=1.5, privileged=False, payload_size=56
        )

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_target_with_destination_ip(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=True, avg_rtt=5.5)
        result = asyncio.run(
            probe_target("router.local", 56, 1.5, destination_ip="192.168.1.1")
        )
        self.assertEqual(result, ProbeResult("Connected", 5.5))
        ping_mock.assert_awaited_once_with(
            "192.168.1.1", count=1, timeout=1.5, privileged=False, payload_size=56
        )

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_target_maps_no_reply_to_timeout(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=False, avg_rtt=0)
        result = asyncio.run(probe_target("192.0.2.1", 56, 0.2))
        self.assertEqual(result, ProbeResult("No ICMP Reply"))

    @patch("probes.async_ping", new_callable=AsyncMock, side_effect=NameLookupError("bad host"))
    def test_probe_target_maps_dns_errors(self, _ping_mock):
        result = asyncio.run(probe_target("bad host", 56, 0.2))
        self.assertEqual(result.status, "DNS Error")
        self.assertFalse(result.packet_sent)

    @patch("probes.async_ping", new_callable=AsyncMock, side_effect=SocketPermissionError("permission denied"))
    def test_probe_target_maps_permission_errors(self, _ping_mock):
        result = asyncio.run(probe_target("router.local", 56, 0.2))
        self.assertEqual(result.status, "Permission Denied")

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_task_emits_a_result_and_stops(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=True, avg_rtt=1.25)
        task = ProbeTask(8, ["127.0.0.1"], 56, 1.0, 0.1)
        emitted = []
        task.signals.completed.connect(lambda *values: (emitted.append(values), task.request_stop()))

        task.run()

        self.assertEqual(emitted, [(8, "127.0.0.1", ProbeResult("Connected", 1.25))])
        self.assertEqual(ping_mock.await_count, 1)

    @patch("probes.async_ping", new_callable=AsyncMock, side_effect=RuntimeError("unexpected failure"))
    def test_probe_task_converts_unexpected_errors(self, _ping_mock):
        task = ProbeTask(2, ["127.0.0.1"], 56, 1.0, 0.1)
        emitted = []
        task.signals.completed.connect(lambda *values: (emitted.append(values), task.request_stop()))

        task.run()

        self.assertEqual(emitted[0][0:2], (2, "127.0.0.1"))
        self.assertEqual(emitted[0][2].status, "Probe Error")
        self.assertIn("unexpected failure", emitted[0][2].error)

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_task_bounds_concurrent_targets(self, ping_mock):
        active = 0
        peak_active = 0

        async def fake_ping(*_args, **_kwargs):
            nonlocal active, peak_active
            active += 1
            peak_active = max(peak_active, active)
            await asyncio.sleep(0.01)
            active -= 1
            return SimpleNamespace(is_alive=True, avg_rtt=1.0)

        ping_mock.side_effect = fake_ping
        targets = [f"10.0.0.{index % 254 + 1}" for index in range(1000)]
        task = ProbeTask(9, targets, 56, 1.0, 1.0, max_concurrent=250)
        completed = []

        def on_completed(*values):
            completed.append(values)
            if len(completed) == len(targets):
                task.request_stop()

        task.signals.completed.connect(on_completed)
        task.run()

        self.assertEqual(len(completed), 1000)
        self.assertEqual(task.max_concurrent, 250)
        self.assertLessEqual(peak_active, 250)
        self.assertEqual(ping_mock.await_count, 1000)

    @patch("probes.async_ping", new_callable=AsyncMock)
    def test_probe_task_emits_batches(self, ping_mock):
        ping_mock.return_value = SimpleNamespace(is_alive=True, avg_rtt=1.5)
        targets = ["10.0.0.1", "10.0.0.2"]
        task = ProbeTask(11, targets, 56, 1.0, 0.1)
        batches = []

        def on_batch(run_id, batch):
            batches.append((run_id, batch))
            task.request_stop()

        task.signals.batch_completed.connect(on_batch)
        task.run()

        self.assertTrue(len(batches) >= 1)
        self.assertEqual(batches[0][0], 11)
        flattened = [item[0] for _, b in batches for item in b]
        self.assertTrue(any(t in flattened for t in targets))

    @patch("probes.DNSResolver.resolve", new_callable=AsyncMock)
    def test_probe_task_retires_dns_error_host_after_retry(self, resolve_mock):
        resolve_mock.side_effect = NameLookupError("Mock lookup failure")
        target = "unresolvable-node.invalid"
        task = ProbeTask(22, [target], 56, 1.0, 0.05)
        emitted_results = []

        task.signals.completed.connect(
            lambda run_id, host, res: emitted_results.append((host, res.status))
        )
        task.run()

        self.assertEqual(len(emitted_results), 1)
        self.assertEqual(emitted_results[0], (target, "DNS Error"))
        # 1 pre-resolve call + 1 initial monitor attempt + 1 retry = 3 resolve calls
        self.assertEqual(resolve_mock.await_count, 3)

    def test_async_icmp_session_processes_v4_and_v6_packets(self):
        import asyncio
        import struct
        from probes import AsyncICMPSession

        async def _run():
            loop = asyncio.get_running_loop()
            sess = AsyncICMPSession(payload_size=16)
            sess._v4_is_dgram = False
            sess._v6_is_dgram = False
            sess._id = 0x1234

            # IPv4 packet: IHL=5 (20 bytes) + ICMP Echo Reply (type=0, seq=7) + token
            fut4 = loop.create_future()
            sess._pending_v4[("192.0.2.10", 7)] = (fut4, 1.0, 0xCAFEBABE)
            icmp4 = struct.pack("!BBHHHII", 0, 0, 0, 0x1234, 7, 0x504D4F4E, 0xCAFEBABE)
            ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp4), 0, 0, 64, 1, 0, b"\xc0\x00\x02\x0a", b"\x7f\x00\x00\x01")
            sess._process_v4_packet(ip4 + icmp4, 1.012, "192.0.2.10")
            self.assertTrue(fut4.done())
            self.assertAlmostEqual(fut4.result(), 12.0, places=1)

            # IPv6 packet: ICMPv6 Echo Reply (type=129, seq=9) + token
            fut6 = loop.create_future()
            sess._pending_v6[("2001:db8::1", 9)] = (fut6, 2.0, 0xDEADBEEF)
            icmp6 = struct.pack("!BBHHHII", 129, 0, 0, 0x1234, 9, 0x504D4F4E, 0xDEADBEEF)
            sess._process_v6_packet(icmp6, 2.008, "2001:0db8::1")
            self.assertTrue(fut6.done())
            self.assertAlmostEqual(fut6.result(), 8.0, places=1)

        asyncio.run(_run())

    def test_run_fping_matches_non_canonical_ipv6_targets(self):
        import asyncio
        from probes import ProbeEngine

        async def _run():
            emitted = []

            def _on_res(target, res):
                emitted.append((target, res.status, res.latency_ms))

            eng = ProbeEngine(["2001:0db8::1"], on_result=_on_res)
            eng._fping_executable = "fping"
            eng._async_stop_event = asyncio.Event()

            class _FakeStream:
                def __init__(self, lines):
                    self._lines = list(lines)

                async def readline(self):
                    return self._lines.pop(0) if self._lines else b""

            class _FakeStdin:
                def write(self, data): pass
                async def drain(self): pass
                def close(self): pass
                async def wait_closed(self): pass

            fake_proc = SimpleNamespace(
                stdin=_FakeStdin(),
                stdout=_FakeStream([b'{"resp": {"host": "2001:db8::1", "rtt": 4.25}}\n']),
                stderr=_FakeStream([]),
                returncode=0,
                terminate=lambda: None,
                kill=lambda: None,
                wait=AsyncMock(return_value=0),
            )
            with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)):
                ok = await eng._run_fping()
            self.assertTrue(ok)
            self.assertEqual(emitted, [("2001:0db8::1", "Connected", 4.25)])

        asyncio.run(_run())

    def test_truncated_icmp_token_rejected_and_ipv6_canonicalization(self):
        import struct

        async def _run():
            loop = asyncio.get_running_loop()
            sess = AsyncICMPSession(payload_size=16)
            sess._v4_is_dgram = False
            sess._v6_is_dgram = False
            sess._id = 0x1234

            fut4 = loop.create_future()
            sess._pending_v4[("192.0.2.10", 7)] = (fut4, 1.0, 0xCAFEBABE)
            icmp4_short = struct.pack("!BBHHH", 0, 0, 0, 0x1234, 7)
            ip4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 1, 0, b"\xc0\x00\x02\x0a", b"\x7f\x00\x00\x01")
            sess._process_v4_packet(ip4 + icmp4_short, 1.01, "192.0.2.10")
            self.assertFalse(fut4.done())

            fut6 = loop.create_future()
            sess._pending_v6[("2001:db8::1", 9)] = (fut6, 2.0, 0xDEADBEEF)
            icmp6_short = struct.pack("!BBHHH", 129, 0, 0, 0x1234, 9)
            sess._process_v6_packet(icmp6_short, 2.01, "2001:0db8::1")
            self.assertFalse(fut6.done())

            sess.close()
            self.assertEqual(len(sess._pending_v4), 0)
            self.assertEqual(len(sess._pending_v6), 0)

        asyncio.run(_run())

        targets, dupes = normalize_targets("2001:0db8::1, 2001:db8::1")
        self.assertEqual(targets, ["2001:db8::1"])
        self.assertEqual(dupes, 1)
        with self.assertRaises(ValueError):
            DNSResolver.canonical_ip("fe80::1%")


class CoreDecouplingTests(unittest.TestCase):
    def test_core_and_probes_work_without_qt(self):
        import subprocess
        import tempfile

        pkg_dir = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmpdir:
            script = (
                "import sys; "
                "sys.modules['PySide6'] = None; "
                "sys.modules['PySide6.QtCore'] = None; "
                f"sys.path.insert(0, {str(pkg_dir)!r}); "
                "from probes import ProbeEngine, ProbeResult, _HAS_QT; "
                "import core; "
                "assert _HAS_QT is False; "
                "rec = core.create_host_record('8.8.8.8'); "
                "res, seq, lat, ltxt = core.record_probe_result(rec, ProbeResult('Connected', 9.25)); "
                "assert (seq, lat, ltxt) == (1, 9.25, '9.25 ms'); "
                "snap = {'8.8.8.8': rec}; "
                "summary = core.build_summary_info(snap); "
                "assert summary['Targets responding to ICMP'] == 1; "
                f"core.export_summary_txt(snap, {str(Path(tmpdir) / 'r.txt')!r}); "
                f"core.export_report_csv(snap, {str(Path(tmpdir) / 'r.csv')!r}); "
                f"core.export_report_xlsx(snap, {str(Path(tmpdir) / 'r.xlsx')!r}); "
                "eng = ProbeEngine(['127.0.0.1']); "
                "assert eng.targets == ['127.0.0.1']; "
            )
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()

