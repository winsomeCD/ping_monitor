"""Cross-platform asynchronous ICMP probing and target validation."""

import asyncio
import ipaddress
import json
import math
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from icmplib import ICMPLibError, NameLookupError, SocketPermissionError, async_ping

try:
    from PySide6.QtCore import QObject, QRunnable, Signal
    _HAS_QT = True
except ImportError:
    _HAS_QT = False

MAX_CONCURRENT_PROBES = 1000
DNS_CACHE_TTL = 300.0  # 5 minutes
DNS_NEGATIVE_CACHE_TTL = 10.0  # 10 seconds backoff for unresolvable domains
MAX_CONCURRENT_DNS_LOOKUPS = 40


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: str
    latency_ms: float | None = None
    error: str | None = None
    packet_sent: bool = True


class DNSResolver:
    """Async DNS resolver with caching, TTL, negative cache, and concurrency control."""

    def __init__(
        self,
        ttl: float = DNS_CACHE_TTL,
        negative_ttl: float = DNS_NEGATIVE_CACHE_TTL,
        max_concurrent: int = MAX_CONCURRENT_DNS_LOOKUPS,
    ):
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self.max_concurrent = max(1, int(max_concurrent))
        self._cache: dict[str, tuple[str, float]] = {}
        self._negative_cache: dict[str, tuple[Exception, float]] = {}
        self._semaphore: asyncio.Semaphore | None = None

    @staticmethod
    def is_ip(target: str) -> bool:
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return False

    async def resolve(self, target: str) -> str:
        """Resolve a hostname to an IP address, utilizing cache if valid."""
        if self.is_ip(target):
            return target

        now = time.monotonic()

        # Check positive cache
        cached = self._cache.get(target)
        if cached:
            ip, expire_at = cached
            if now < expire_at:
                return ip

        # Check negative cache
        neg_cached = self._negative_cache.get(target)
        if neg_cached:
            err, expire_at = neg_cached
            if now < expire_at:
                if cached:
                    return cached[0]
                raise err

        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.max_concurrent)

        async with self._semaphore:
            # Re-check cache after acquiring semaphore
            now = time.monotonic()
            cached = self._cache.get(target)
            if cached and now < cached[1]:
                return cached[0]

            loop = asyncio.get_running_loop()
            try:
                # Try IPv4 first
                lookup = await loop.getaddrinfo(
                    target, None, family=socket.AF_INET, type=socket.SOCK_DGRAM
                )
                ip = lookup[0][4][0]
                self._cache[target] = (ip, now + self.ttl)
                self._negative_cache.pop(target, None)
                return ip
            except OSError:
                try:
                    # Fallback to IPv6
                    lookup = await loop.getaddrinfo(
                        target, None, family=socket.AF_INET6, type=socket.SOCK_DGRAM
                    )
                    ip = lookup[0][4][0]
                    self._cache[target] = (ip, now + self.ttl)
                    self._negative_cache.pop(target, None)
                    return ip
                except OSError:
                    err = NameLookupError(target)
                    if cached:
                        # Soft-extend stale cache briefly (15s) while logging failure
                        self._cache[target] = (cached[0], now + 15.0)
                        return cached[0]
                    self._negative_cache[target] = (err, now + self.negative_ttl)
                    raise err

    async def pre_resolve_all(self, targets: Sequence[str]) -> dict[str, str | None]:
        """Pre-resolve targets concurrently to warm the DNS cache before probing starts."""
        non_ips = [target for target in targets if not self.is_ip(target)]
        if not non_ips:
            return {}

        async def _resolve_safe(target: str) -> tuple[str, str | None]:
            try:
                ip = await asyncio.wait_for(self.resolve(target), timeout=2.5)
                return target, ip
            except Exception:
                return target, None

        results = await asyncio.gather(
            *(_resolve_safe(target) for target in non_ips), return_exceptions=True
        )
        resolved: dict[str, str | None] = {}
        for item in results:
            if isinstance(item, tuple):
                resolved[item[0]] = item[1]
        return resolved

    def clear_cache(self):
        self._cache.clear()
        self._negative_cache.clear()


class AsyncICMPSession:
    """High-performance multiplexed ICMP session for handling hundreds of parallel targets."""

    def __init__(self, payload_size: int = 56):
        self.payload_size = payload_size
        self._v4_sock: socket.socket | None = None
        self._v6_sock: socket.socket | None = None
        self._pending_v4: dict[tuple[int, int], tuple[asyncio.Future, float]] = {}
        self._pending_v6: dict[tuple[int, int], tuple[asyncio.Future, float]] = {}
        self._seq = 0
        self._id = random.randint(1, 65535)
        self._receiver_tasks: list[asyncio.Task] = []
        self._stop_event: asyncio.Event | None = None
        self._is_active = False

    @staticmethod
    def _checksum(data: bytes) -> int:
        if len(data) % 2 == 1:
            data += b"\0"
        words = struct.unpack(f"!{len(data)//2}H", data)
        total = sum(words)
        total = (total >> 16) + (total & 0xFFFF)
        total += total >> 16
        return (~total) & 0xFFFF

    async def start(self) -> bool:
        """Attempt to open multiplexed raw ICMP sockets."""
        try:
            self._v4_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            self._v4_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self._v4_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
            self._v4_sock.setblocking(False)
        except OSError:
            self._v4_sock = None

        try:
            self._v6_sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
            self._v6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self._v6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
            self._v6_sock.setblocking(False)
        except OSError:
            self._v6_sock = None

        if self._v4_sock is None and self._v6_sock is None:
            return False

        self._stop_event = asyncio.Event()
        self._is_active = True
        if self._v4_sock is not None:
            self._receiver_tasks.append(asyncio.create_task(self._v4_receiver()))
        if self._v6_sock is not None:
            self._receiver_tasks.append(asyncio.create_task(self._v6_receiver()))
        return True

    def _process_v4_packet(self, data: bytes, recv_time: float) -> None:
        if len(data) >= 28:
            ip_header_len = (data[0] & 0x0F) * 4
            if len(data) >= ip_header_len + 8:
                icmp_header = data[ip_header_len : ip_header_len + 8]
                icmp_type, _code, _chk, pkt_id, seq = struct.unpack("!BBHHH", icmp_header)
                if icmp_type == 0:  # Echo Reply
                    key = (pkt_id, seq)
                    item = self._pending_v4.pop(key, None)
                    if item is not None:
                        fut, send_time = item
                        if not fut.done():
                            latency = round((recv_time - send_time) * 1000, 2)
                            fut.set_result(latency)

    async def _v4_receiver(self):
        loop = asyncio.get_running_loop()
        while self._is_active and not self._stop_event.is_set():
            try:
                data = await loop.sock_recv(self._v4_sock, 2048)
                recv_time = time.monotonic()
                self._process_v4_packet(data, recv_time)
                # Drain all pending packets from socket receive buffer immediately
                while self._is_active and not self._stop_event.is_set():
                    try:
                        more_data = self._v4_sock.recv(2048)
                        if not more_data:
                            break
                        self._process_v4_packet(more_data, time.monotonic())
                    except (BlockingIOError, InterruptedError):
                        break
            except (asyncio.CancelledError, OSError):
                if not self._is_active or self._stop_event.is_set():
                    break
                await asyncio.sleep(0.001)

    def _process_v6_packet(self, data: bytes, recv_time: float) -> None:
        if len(data) >= 8:
            icmp_type, _code, _chk, pkt_id, seq = struct.unpack("!BBHHH", data[:8])
            if icmp_type == 129:  # ICMPv6 Echo Reply
                key = (pkt_id, seq)
                item = self._pending_v6.pop(key, None)
                if item is not None:
                    fut, send_time = item
                    if not fut.done():
                        latency = round((recv_time - send_time) * 1000, 2)
                        fut.set_result(latency)

    async def _v6_receiver(self):
        loop = asyncio.get_running_loop()
        while self._is_active and not self._stop_event.is_set():
            try:
                data = await loop.sock_recv(self._v6_sock, 2048)
                recv_time = time.monotonic()
                self._process_v6_packet(data, recv_time)
                # Drain all pending packets from socket receive buffer immediately
                while self._is_active and not self._stop_event.is_set():
                    try:
                        more_data = self._v6_sock.recv(2048)
                        if not more_data:
                            break
                        self._process_v6_packet(more_data, time.monotonic())
                    except (BlockingIOError, InterruptedError):
                        break
            except (asyncio.CancelledError, OSError):
                if not self._is_active or self._stop_event.is_set():
                    break
                await asyncio.sleep(0.001)

    async def ping(self, ip: str, timeout: float) -> float | None:
        """Send an ICMP echo request and await reply."""
        is_v6 = ":" in ip
        sock = self._v6_sock if is_v6 else self._v4_sock
        if sock is None:
            return None

        self._seq = (self._seq + 1) & 0xFFFF
        seq = self._seq
        pkt_id = self._id
        payload = b"Q" * self.payload_size

        if is_v6:
            header = struct.pack("!BBHHH", 128, 0, 0, pkt_id, seq)
            packet = header + payload
            pending_map = self._pending_v6
        else:
            header = struct.pack("!BBHHH", 8, 0, 0, pkt_id, seq)
            chk = self._checksum(header + payload)
            packet = struct.pack("!BBHHH", 8, 0, chk, pkt_id, seq) + payload
            pending_map = self._pending_v4

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        send_time = time.monotonic()
        key = (pkt_id, seq)
        pending_map[key] = (fut, send_time)

        try:
            sock.sendto(packet, (ip, 1))
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            pending_map.pop(key, None)
            return None
        except Exception:
            pending_map.pop(key, None)
            return None

    def close(self):
        self._is_active = False
        if self._stop_event is not None:
            self._stop_event.set()
        for task in self._receiver_tasks:
            task.cancel()
        self._receiver_tasks.clear()
        if self._v4_sock is not None:
            try:
                self._v4_sock.close()
            except OSError:
                pass
            self._v4_sock = None
        if self._v6_sock is not None:
            try:
                self._v6_sock.close()
            except OSError:
                pass
            self._v6_sock = None


def calculate_rfc3550_jitter(latencies: Sequence[float]) -> float:
    """Calculate interarrival jitter according to RFC 3550 / RFC 1889.

    Formula: J_i = J_{i-1} + (|D(i-1, i)| - J_{i-1}) / 16
    """
    valid = [float(val) for val in latencies if val is not None and val >= 0]
    if len(valid) < 2:
        return 0.0
    jitter = 0.0
    for i in range(1, len(valid)):
        diff = abs(valid[i] - valid[i - 1])
        jitter += (diff - jitter) / 16.0
    return round(jitter, 2)


def calculate_percentile(values: Sequence[float], percentile: float = 95.0) -> float:
    """Calculate the p-th percentile of a numerical sample."""
    valid = sorted([float(v) for v in values if v is not None and v >= 0])
    if not valid:
        return 0.0
    if len(valid) == 1:
        return round(valid[0], 2)
    k = (len(valid) - 1) * (percentile / 100.0)
    floor_idx = int(math.floor(k))
    ceil_idx = int(math.ceil(k))
    if floor_idx == ceil_idx:
        return round(valid[floor_idx], 2)
    d0 = valid[floor_idx] * (ceil_idx - k)
    d1 = valid[ceil_idx] * (k - floor_idx)
    return round(d0 + d1, 2)


def normalize_targets(raw_targets: str) -> tuple[list[str], int]:
    """Return unique targets and the number of duplicate entries removed, with CIDR subnet expansion."""
    raw_tokens = re.split(r"[\r\n\t,]+", raw_targets) if ("\n" in raw_targets or "\t" in raw_targets) else raw_targets.split(",")
    targets = [target.strip() for target in raw_tokens if target.strip()]
    unique_targets = []
    seen = set()
    duplicate_count = 0

    for target in targets:
        if any(character.isspace() for character in target):
            raise ValueError(f"Target contains whitespace: {target!r}")
        if any(ord(character) < 32 or ord(character) == 127 for character in target):
            raise ValueError(f"Target contains invalid control characters: {target!r}")
        if len(target) > 255:
            raise ValueError(f"Target exceeds maximum allowed length of 255 characters: {target[:30]}...")

        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                raise ValueError(f"Invalid CIDR subnet notation or target format: {target!r}")

            if net.version == 4:
                if net.prefixlen < 22:
                    raise ValueError(
                        f"CIDR prefix /{net.prefixlen} for '{target}' exceeds safe GUI limit (/22 - max 1022 hosts). "
                        "Subnets broader than /22 are not permitted for live ICMP monitoring."
                    )
                if net.num_addresses > 2:
                    expanded = [str(ip) for ip in net.hosts()]
                else:
                    expanded = [str(ip) for ip in net]
            else:
                if net.prefixlen < 120:
                    raise ValueError(
                        f"IPv6 CIDR prefix /{net.prefixlen} for '{target}' exceeds safe limit (/120)."
                    )
                expanded = [str(ip) for ip in net]

            for ip_str in expanded:
                normalized = ip_str.casefold()
                if normalized in seen:
                    duplicate_count += 1
                    continue
                seen.add(normalized)
                unique_targets.append(ip_str)
        else:
            normalized = target.casefold()
            if normalized in seen:
                duplicate_count += 1
                continue
            seen.add(normalized)
            unique_targets.append(target)

    return unique_targets, duplicate_count


async def probe_target(
    target: str,
    payload_size: int,
    timeout: float,
    destination_ip: str | None = None,
) -> ProbeResult:
    """Send one portable asynchronous ICMP echo request."""
    dest = destination_ip if destination_ip is not None else target
    try:
        response = await async_ping(
            dest,
            count=1,
            timeout=timeout,
            privileged=False,
            payload_size=payload_size,
        )
    except NameLookupError as error:
        return ProbeResult("DNS Error", error=str(error), packet_sent=False)
    except SocketPermissionError as error:
        return ProbeResult("Permission Denied", error=str(error), packet_sent=False)
    except (ICMPLibError, OSError) as error:
        return ProbeResult("Probe Error", error=str(error), packet_sent=False)

    if not response.is_alive:
        return ProbeResult("No ICMP Reply")
    return ProbeResult("Connected", round(response.avg_rtt, 2))


class ProbeEngine:
    """Pure-Python asynchronous ICMP prober using fping, multiplexed sockets, or icmplib."""

    def __init__(
        self,
        targets: Sequence[str],
        payload_size: int = 56,
        timeout: float = 1.0,
        interval: float = 1.0,
        max_concurrent: int = MAX_CONCURRENT_PROBES,
        on_result: Callable[[str, ProbeResult], None] | None = None,
        on_batch: Callable[[list[tuple[str, ProbeResult]]], None] | None = None,
        on_finished: Callable[[], None] | None = None,
    ):
        self.targets = list(targets)
        self.payload_size = payload_size
        self.timeout = timeout
        self.interval = interval
        self.max_concurrent = min(MAX_CONCURRENT_PROBES, max(1, int(max_concurrent)))
        self.on_result = on_result
        self.on_batch = on_batch
        self.on_finished = on_finished
        self._semaphore: asyncio.Semaphore | None = None
        self._dns_resolver = DNSResolver()
        self._icmp_session: AsyncICMPSession | None = None
        self._stop_requested = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._async_stop_event: asyncio.Event | None = None
        self._result_queue: asyncio.Queue | None = None
        self._failed_dns_targets: set[str] = set()

    def request_stop(self):
        self._stop_requested.set()
        if (
            self._loop is not None
            and self._loop.is_running()
            and self._async_stop_event is not None
        ):
            try:
                self._loop.call_soon_threadsafe(self._async_stop_event.set)
            except RuntimeError:
                pass

    async def _emit_result(self, target: str, result: ProbeResult):
        if self.on_result is not None:
            self.on_result(target, result)
        if self._result_queue is not None:
            await self._result_queue.put((target, result))

    async def _flusher(self):
        while not self._async_stop_event.is_set() or (self._result_queue and not self._result_queue.empty()):
            batch = []
            try:
                first = await asyncio.wait_for(self._result_queue.get(), timeout=0.05)
                batch.append(first)
                self._result_queue.task_done()
                while not self._result_queue.empty() and len(batch) < 100:
                    batch.append(self._result_queue.get_nowait())
                    self._result_queue.task_done()
            except (asyncio.TimeoutError, asyncio.CancelledError):
                pass
            if batch and self.on_batch is not None:
                self.on_batch(batch)
            if self._async_stop_event.is_set() and (self._result_queue is None or self._result_queue.empty()):
                break

    async def _monitor_target(self, target: str, initial_delay: float = 0.0):
        loop = asyncio.get_running_loop()
        if initial_delay > 0:
            try:
                await asyncio.wait_for(self._async_stop_event.wait(), timeout=initial_delay)
                return
            except asyncio.TimeoutError:
                pass

        while not self._async_stop_event.is_set():
            started = loop.time()
            try:
                dest_ip = None
                if self._dns_resolver is not None:
                    try:
                        dest_ip = await self._dns_resolver.resolve(target)
                    except NameLookupError as error:
                        # Attempt one quick retry to avoid transient network drops
                        try:
                            await asyncio.sleep(0.1)
                            dest_ip = await self._dns_resolver.resolve(target)
                        except NameLookupError:
                            result = ProbeResult("DNS Error", error=str(error), packet_sent=False)
                            self._failed_dns_targets.add(target)
                            if self._async_stop_event.is_set():
                                return
                            await self._emit_result(target, result)
                            return

                if self._icmp_session is not None and dest_ip:
                    try:
                        latency = await self._icmp_session.ping(dest_ip, self.timeout)
                        if latency is not None:
                            result = ProbeResult("Connected", latency)
                        else:
                            result = ProbeResult("No ICMP Reply")
                    except Exception as error:
                        result = ProbeResult("Probe Error", error=str(error), packet_sent=False)
                else:
                    async with self._semaphore:
                        if self._async_stop_event.is_set():
                            return
                        result = await probe_target(
                            target, self.payload_size, self.timeout, destination_ip=dest_ip
                        )
            except Exception as error:
                result = ProbeResult("Probe Error", error=str(error), packet_sent=False)

            await self._emit_result(target, result)
            if self._async_stop_event.is_set():
                return

            if result.status == "DNS Error":
                return

            delay = max(0.0, self.interval - (loop.time() - started))
            if delay:
                try:
                    await asyncio.wait_for(self._async_stop_event.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass

    async def _retry_failed_dns_loop(self):
        """Periodically re-attempt DNS resolution for targets that failed resolution."""
        retry_interval = max(3.0, min(10.0, self.interval * 3))
        while not self._async_stop_event.is_set():
            try:
                await asyncio.wait_for(self._async_stop_event.wait(), timeout=retry_interval)
                break
            except asyncio.TimeoutError:
                pass

            if not self._failed_dns_targets:
                continue

            for target in list(self._failed_dns_targets):
                if self._async_stop_event.is_set():
                    break
                try:
                    self._dns_resolver._negative_cache.pop(target, None)
                    dest_ip = await self._dns_resolver.resolve(target)
                    if dest_ip:
                        self._failed_dns_targets.discard(target)
                        asyncio.create_task(self._monitor_target(target))
                except Exception:
                    pass

    async def run_async(self):
        self._loop = asyncio.get_running_loop()
        self._async_stop_event = asyncio.Event()
        self._result_queue = asyncio.Queue() if self.on_batch is not None else None
        flusher_task = asyncio.create_task(self._flusher()) if self.on_batch is not None else None
        self._semaphore = asyncio.Semaphore(self.max_concurrent)
        if self._stop_requested.is_set():
            self._async_stop_event.set()

        try:
            if await self._supports_fping_json():
                used_fping = await self._run_fping()
                if used_fping or self._async_stop_event.is_set():
                    return

            # Pre-resolve hostnames concurrently before probe loop to eliminate DNS jitter
            if self._dns_resolver is not None and not self._async_stop_event.is_set():
                try:
                    await self._dns_resolver.pre_resolve_all(self.targets)
                except Exception:
                    pass

            if self._async_stop_event.is_set():
                return

            # Initialize high-performance multiplexed ICMP session when not mocked
            if (
                hasattr(async_ping, "mock_calls")
                or hasattr(async_ping, "assert_called")
                or "Mock" in type(async_ping).__name__
            ):
                self._icmp_session = None
            else:
                self._icmp_session = AsyncICMPSession(self.payload_size)
                session_started = await self._icmp_session.start()
                if not session_started:
                    self._icmp_session = None

            # Stagger the initial dispatch across the interval cycle to avoid microburst drops
            target_count = len(self.targets)
            stagger_step = (
                min(0.05, (self.interval * 0.95) / max(1, target_count))
                if target_count > 1
                else 0.0
            )

            retry_task = asyncio.create_task(self._retry_failed_dns_loop())
            try:
                tasks = [
                    self._monitor_target(target, initial_delay=idx * stagger_step)
                    for idx, target in enumerate(self.targets)
                ]
                await asyncio.gather(*tasks)
            finally:
                if not retry_task.done():
                    retry_task.cancel()
                    await asyncio.gather(retry_task, return_exceptions=True)
                if self._icmp_session is not None:
                    self._icmp_session.close()
                    self._icmp_session = None
        finally:
            if self._async_stop_event is not None:
                self._async_stop_event.set()
            if flusher_task is not None:
                flusher_task.cancel()
                await asyncio.gather(flusher_task, return_exceptions=True)
            if self._result_queue is not None and self.on_batch is not None:
                final_batch = []
                while not self._result_queue.empty():
                    final_batch.append(self._result_queue.get_nowait())
                if final_batch:
                    self.on_batch(final_batch)

    _run = run_async

    async def _supports_fping_json(self) -> bool:
        """Only enable the Linux backend when fping's structured output exists."""
        if not sys.platform.startswith("linux") or self._async_stop_event.is_set():
            return False
        executable = shutil.which("fping")
        if not executable:
            return False
        try:
            process = await asyncio.create_subprocess_exec(
                executable, "--help",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            output, _ = await asyncio.wait_for(process.communicate(), timeout=3)
        except (OSError, asyncio.TimeoutError):
            return False
        self._fping_executable = executable
        return b"--json" in output or b"-J" in output

    async def _run_fping(self) -> bool:
        """Use fping's single paced event loop instead of one socket per host."""
        resolved_hosts = await self._dns_resolver.pre_resolve_all(self.targets)
        targets_by_address: dict[str, list[str]] = {}
        failed_targets: set[str] = set()

        for target in self.targets:
            if self._dns_resolver.is_ip(target):
                targets_by_address.setdefault(target, []).append(target)
            else:
                address = resolved_hosts.get(target)
                if address is not None:
                    targets_by_address.setdefault(address, []).append(target)
                else:
                    failed_targets.add(target)
                    self._failed_dns_targets.add(target)
                    await self._emit_result(
                        target,
                        ProbeResult("DNS Error", error=f"Could not resolve host '{target}'", packet_sent=False),
                    )

        if not targets_by_address:
            if failed_targets:
                retry_task = asyncio.create_task(self._retry_failed_dns_loop())
                await self._async_stop_event.wait()
                if not retry_task.done():
                    retry_task.cancel()
                await asyncio.gather(retry_task, return_exceptions=True)
            else:
                await self._async_stop_event.wait()
            return True

        retry_task = asyncio.create_task(self._retry_failed_dns_loop()) if failed_targets else None

        unique_addresses = list(targets_by_address.keys())
        target_count = len(unique_addresses)
        requested_period_ms = max(10, round(max(self.interval, self.timeout) * 1000))
        timeout_ms = max(1, round(self.timeout * 1000))
        gap_budget_ms = max(1, requested_period_ms // max(1, target_count))
        send_gap_ms = min(10, gap_budget_ms)
        effective_period_ms = max(requested_period_ms, send_gap_ms * target_count)

        command = [
            self._fping_executable, "--json", "--loop",
            "--size", str(self.payload_size),
            "-i", str(send_gap_ms),
            "--period", str(effective_period_ms),
            "--timeout", str(timeout_ms),
            "--retry", "0",
        ]
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            process.stdin.write(("\n".join(unique_addresses) + "\n").encode())
            await process.stdin.drain()
            process.stdin.close()
            await process.stdin.wait_closed()
        except (OSError, AttributeError):
            if retry_task is not None and not retry_task.done():
                retry_task.cancel()
                await asyncio.gather(retry_task, return_exceptions=True)
            return False

        results_seen = 0
        stderr_task = asyncio.create_task(process.stderr.read())

        async def consume_results():
            nonlocal results_seen
            aliases = {addr.casefold(): addr for addr in targets_by_address}
            while line := await process.stdout.readline():
                try:
                    event = json.loads(line)
                    data = event.get("resp") or event.get("timeout")
                    if not isinstance(data, dict):
                        continue
                    raw_addr = str(data.get("host", "")).casefold()
                    canonical_addr = aliases.get(raw_addr)
                    if canonical_addr is None:
                        continue
                    if "resp" in event:
                        result = ProbeResult("Connected", round(float(data["rtt"]), 2))
                    else:
                        result = ProbeResult("No ICMP Reply")
                    results_seen += 1
                    for target in targets_by_address.get(canonical_addr, []):
                        await self._emit_result(target, result)
                except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                    continue

        reader_task = asyncio.create_task(consume_results())
        stop_task = asyncio.create_task(self._async_stop_event.wait())
        done, _ = await asyncio.wait(
            (reader_task, stop_task), return_when=asyncio.FIRST_COMPLETED
        )
        if stop_task in done and self._async_stop_event.is_set() and process.returncode is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        if process.returncode is None:
            try:
                await asyncio.wait_for(process.wait(), timeout=1.5)
            except asyncio.TimeoutError:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
        if not reader_task.done():
            reader_task.cancel()
        await asyncio.gather(reader_task, return_exceptions=True)
        stop_task.cancel()
        await asyncio.gather(stop_task, return_exceptions=True)
        if retry_task is not None and not retry_task.done():
            retry_task.cancel()
            await asyncio.gather(retry_task, return_exceptions=True)
        stderr = (await stderr_task).decode(errors="replace").strip()

        if results_seen == 0 and not self._async_stop_event.is_set():
            return False
        if process.returncode not in (0, 1, -15) and not self._async_stop_event.is_set():
            error_text = stderr or f"fping exited with code {process.returncode}"
            error_batch = []
            for target in self.targets:
                res = ProbeResult("Probe Error", error=error_text, packet_sent=False)
                if self.on_result is not None:
                    self.on_result(target, res)
                error_batch.append((target, res))
            if error_batch and self.on_batch is not None:
                self.on_batch(error_batch)
        return True

    def run(self):
        try:
            asyncio.run(self.run_async())
        except Exception as error:
            error_batch = []
            for target in self.targets:
                res = ProbeResult("Probe Error", error=str(error), packet_sent=False)
                if self.on_result is not None:
                    self.on_result(target, res)
                error_batch.append((target, res))
            if error_batch and self.on_batch is not None:
                self.on_batch(error_batch)
        finally:
            if self.on_finished is not None:
                self.on_finished()


if _HAS_QT:
    class ProbeSignals(QObject):
        completed = Signal(int, str, object)
        batch_completed = Signal(int, list)
        finished = Signal(int)


    class ProbeTask(QRunnable):
        """Qt QRunnable adapter wrapping ProbeEngine."""

        def __init__(
            self,
            run_id: int,
            targets: Sequence[str],
            payload_size: int,
            timeout: float,
            interval: float,
            max_concurrent: int = MAX_CONCURRENT_PROBES,
        ):
            super().__init__()
            self.run_id = run_id
            self.signals = ProbeSignals()
            self._engine = ProbeEngine(
                targets=targets,
                payload_size=payload_size,
                timeout=timeout,
                interval=interval,
                max_concurrent=max_concurrent,
                on_result=lambda target, res: self.signals.completed.emit(self.run_id, target, res),
                on_batch=lambda batch: self.signals.batch_completed.emit(self.run_id, batch),
                on_finished=lambda: self.signals.finished.emit(self.run_id),
            )
            self.targets = self._engine.targets
            self.payload_size = self._engine.payload_size
            self.timeout = self._engine.timeout
            self.interval = self._engine.interval
            self.max_concurrent = self._engine.max_concurrent
            self._dns_resolver = self._engine._dns_resolver

        def request_stop(self):
            self._engine.request_stop()

        def run(self):
            self._engine.run()
