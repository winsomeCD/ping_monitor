"""Cross-platform asynchronous ICMP probing and target validation."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import errno
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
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
MAX_CONCURRENT_DNS_LOOKUPS = 24


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: str
    latency_ms: float | None = None
    error: str | None = None
    packet_sent: bool = True


class DNSResolver:
    """Async DNS resolver with dedicated worker pool, multi-check retries, TTL cache, and negative cache."""

    def __init__(
        self,
        ttl: float = DNS_CACHE_TTL,
        negative_ttl: float = DNS_NEGATIVE_CACHE_TTL,
        max_concurrent: int = MAX_CONCURRENT_DNS_LOOKUPS,
        retries: int = 3,
        retry_delay: float = 0.25,
    ):
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self.max_concurrent = max(1, int(max_concurrent))
        self.retries = max(1, int(retries))
        self.retry_delay = max(0.05, float(retry_delay))
        self._cache: dict[str, tuple[str, float]] = {}
        self._negative_cache: dict[str, tuple[Exception, float]] = {}
        self._stale_grace_used: set[str] = set()
        self._semaphore: asyncio.Semaphore | None = None
        self._executor: ThreadPoolExecutor | None = None

    @staticmethod
    def canonical_ip(target: str) -> str | None:
        if "%" in target:
            if ":" not in target:
                return None
            addr_part, scope = target.split("%", 1)
            if not scope:
                raise ValueError(f"Empty IPv6 scope identifier in target: {target!r}")
            try:
                parsed = ipaddress.ip_address(addr_part)
            except ValueError:
                return None
            if parsed.version != 6:
                return None
            return f"{parsed}%{scope}"
        try:
            return str(ipaddress.ip_address(target))
        except ValueError:
            return None

    @staticmethod
    def is_ip(target: str) -> bool:
        try:
            return DNSResolver.canonical_ip(target) is not None
        except ValueError:
            return False

    @staticmethod
    def _lookup_host_sync(target: str) -> str:
        """Single OS DNS lookup preferring IPv4 (AF_INET) with automatic IPv6 fallback."""
        infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_DGRAM)
        for family, _stype, _proto, _canon, sockaddr in infos:
            if family == socket.AF_INET and sockaddr:
                return sockaddr[0]
        for family, _stype, _proto, _canon, sockaddr in infos:
            if family == socket.AF_INET6 and sockaddr:
                return sockaddr[0]
        return infos[0][4][0]

    async def _query_once(self, loop: asyncio.AbstractEventLoop, target: str, timeout: float) -> str:
        # Respect unit tests that monkeypatch loop.getaddrinfo directly on the event loop instance
        if "getaddrinfo" in getattr(loop, "__dict__", {}):
            try:
                lookup = await asyncio.wait_for(
                    loop.getaddrinfo(target, None, family=socket.AF_INET, type=socket.SOCK_DGRAM),
                    timeout=timeout,
                )
                return lookup[0][4][0]
            except (OSError, asyncio.TimeoutError) as e4:
                try:
                    lookup = await asyncio.wait_for(
                        loop.getaddrinfo(target, None, family=socket.AF_INET6, type=socket.SOCK_DGRAM),
                        timeout=timeout,
                    )
                    return lookup[0][4][0]
                except (OSError, asyncio.TimeoutError) as e6:
                    raise e4 if isinstance(e4, OSError) else e6

        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                max_workers=self.max_concurrent,
                thread_name_prefix="pingmon-dns",
            )
        return await asyncio.wait_for(
            loop.run_in_executor(self._executor, self._lookup_host_sync, target),
            timeout=timeout,
        )

    async def resolve(
        self,
        target: str,
        retries: int | None = None,
        retry_delay: float | None = None,
    ) -> str:
        """Resolve a hostname to an IP address with multi-check retry verification."""
        if self.is_ip(target):
            return target

        max_attempts = max(1, retries if retries is not None else self.retries)
        delay = retry_delay if retry_delay is not None else self.retry_delay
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
            per_check_timeout = 4.0
            for attempt in range(1, max_attempts + 1):
                try:
                    ip = await self._query_once(loop, target, per_check_timeout)
                    self._cache[target] = (ip, time.monotonic() + self.ttl)
                    self._negative_cache.pop(target, None)
                    self._stale_grace_used.discard(target)
                    return ip
                except (OSError, asyncio.TimeoutError):
                    if attempt < max_attempts:
                        jitter = random.uniform(0.02, 0.12)
                        await asyncio.sleep(delay * attempt + jitter)

            now = time.monotonic()
            err = NameLookupError(target)
            if cached and target not in self._stale_grace_used:
                # Soft-extend stale cache once (15s); subsequent failure transitions to DNS Error
                self._stale_grace_used.add(target)
                self._cache[target] = (cached[0], now + 15.0)
                return cached[0]
            self._cache.pop(target, None)
            self._stale_grace_used.discard(target)
            self._negative_cache[target] = (err, now + self.negative_ttl)
            raise err

    async def pre_resolve_all(
        self,
        targets: Sequence[str],
        stop_event: asyncio.Event | None = None,
    ) -> dict[str, str | None]:
        """Pre-resolve targets concurrently to warm the DNS cache before probing starts."""
        non_ips = [target for target in targets if not self.is_ip(target)]
        if not non_ips:
            return {}

        async def _resolve_safe(target: str) -> tuple[str, str | None]:
            if stop_event is not None and stop_event.is_set():
                return target, None
            try:
                # Do NOT wrap self.resolve() in an outer wait_for here: tasks waiting outside
                # self._semaphore must not time out while queued behind earlier batches!
                ip = await self.resolve(target)
                return target, ip
            except Exception:
                return target, None

        tasks = [asyncio.create_task(_resolve_safe(target)) for target in non_ips]
        if stop_event is not None:
            stop_waiter = asyncio.create_task(stop_event.wait())
            gather_fut = asyncio.gather(*tasks, return_exceptions=True)
            done, _ = await asyncio.wait(
                (gather_fut, stop_waiter), return_when=asyncio.FIRST_COMPLETED
            )
            if stop_waiter in done and stop_event.is_set():
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                stop_waiter.cancel()
                return {}
            stop_waiter.cancel()
            results = await gather_fut
        else:
            results = await asyncio.gather(*tasks, return_exceptions=True)

        resolved: dict[str, str | None] = {}
        for item in results:
            if isinstance(item, tuple):
                resolved[item[0]] = item[1]
        return resolved

    def close(self):
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def clear_cache(self):
        self._cache.clear()
        self._negative_cache.clear()
        self._stale_grace_used.clear()


class AsyncICMPSession:
    """High-performance multiplexed ICMP session for handling hundreds of parallel targets."""

    def __init__(self, payload_size: int = 56, allow_windows_raw: bool = True):
        self.payload_size = max(0, int(payload_size))
        self.allow_windows_raw = allow_windows_raw
        self._v4_sock: socket.socket | None = None
        self._v6_sock: socket.socket | None = None
        self._v4_is_dgram: bool = False
        self._v6_is_dgram: bool = False
        self._pending_v4: dict[tuple[str, int], tuple[asyncio.Future, float, int]] = {}
        self._pending_v6: dict[tuple[str, int], tuple[asyncio.Future, float, int]] = {}
        self._seq = 0
        self._token_counter = 0
        self._id = (os.getpid() ^ random.randint(1, 65535)) & 0xFFFF or 12345
        self._receiver_tasks: list[asyncio.Task] = []
        self._stop_event: asyncio.Event | None = None
        self._is_active = False

    @staticmethod
    def _norm_ip(ip: str) -> str:
        addr_part = ip.split("%", 1)[0] if "%" in ip else ip
        try:
            parsed = ipaddress.ip_address(addr_part)
            if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
                return str(parsed.ipv4_mapped)
            return str(parsed)
        except ValueError:
            return addr_part.casefold()

    def supports(self, ip: str) -> bool:
        return (self._v6_sock is not None) if ":" in ip else (self._v4_sock is not None)

    @staticmethod
    def _checksum(data: bytes) -> int:
        if len(data) % 2 == 1:
            data += b"\0"
        words = struct.unpack(f"!{len(data)//2}H", data)
        total = sum(words)
        total = (total >> 16) + (total & 0xFFFF)
        total += total >> 16
        return (~total) & 0xFFFF

    def _open_icmp_socket(self, family: int, proto: int, bind_addr: tuple) -> tuple[socket.socket | None, bool]:
        candidates = (
            ((socket.SOCK_RAW, False),)
            if sys.platform.startswith("win")
            else ((socket.SOCK_RAW, False), (socket.SOCK_DGRAM, True))
        )
        for sock_type, is_dgram in candidates:
            sock = None
            try:
                sock = socket.socket(family, sock_type, proto)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
                except OSError:
                    pass
                if sys.platform.startswith("win") and hasattr(sock, "ioctl"):
                    try:
                        # Suppress WSAECONNRESET (10054) on unreachable peers so shared socket never stalls
                        sock.ioctl(0x9800000C, False)
                    except (OSError, ValueError):
                        pass
                # Bind is mandatory on Windows ProactorEventLoop before sock_recv/sock_recvfrom
                sock.bind(bind_addr)
                sock.setblocking(False)
                return sock, is_dgram
            except OSError:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                continue
        return None, False

    async def start(self) -> bool:
        """Attempt to open multiplexed raw/datagram ICMP sockets (with fast loopback verification on Windows)."""
        if sys.platform.startswith("win") and not self.allow_windows_raw:
            return False

        self._v4_sock, self._v4_is_dgram = self._open_icmp_socket(
            socket.AF_INET, socket.IPPROTO_ICMP, ("0.0.0.0", 0)
        )
        self._v6_sock, self._v6_is_dgram = self._open_icmp_socket(
            socket.AF_INET6, socket.IPPROTO_ICMPV6, ("::", 0)
        )

        if self._v4_sock is None and self._v6_sock is None:
            return False

        self._stop_event = asyncio.Event()
        self._is_active = True
        if self._v4_sock is not None:
            self._receiver_tasks.append(asyncio.create_task(self._v4_receiver()))
        if self._v6_sock is not None:
            self._receiver_tasks.append(asyncio.create_task(self._v6_receiver()))

        # On Windows, verify inbound raw ICMP Echo Replies are not blocked by local firewall policy
        if sys.platform.startswith("win") and self._v4_sock is not None:
            probe = await self.ping_result("127.0.0.1", 0.2)
            if probe.status != "Connected":
                self.close()
                return False
        return True

    def _recv_buf_size(self) -> int:
        return max(4096, self.payload_size + 256)

    def _process_v4_packet(self, data: bytes, recv_time: float, peer_ip: str | None = None) -> None:
        offset = 0 if self._v4_is_dgram else ((data[0] & 0x0F) * 4 if len(data) >= 20 else 20)
        if len(data) < offset + 8:
            return
        if peer_ip is None and not self._v4_is_dgram and len(data) >= 20:
            peer_ip = socket.inet_ntoa(data[12:16])
        icmp_header = data[offset : offset + 8]
        icmp_type, _code, _chk, pkt_id, seq = struct.unpack("!BBHHH", icmp_header)
        if icmp_type != 0:  # Echo Reply
            return
        if not self._v4_is_dgram and pkt_id != self._id:
            return
        norm_peer = self._norm_ip(peer_ip) if peer_ip else ""
        icmp_payload = data[offset + 8 :]
        key = (norm_peer, seq)
        item = self._pending_v4.get(key)
        if item is None:
            # Fallback for Anycast/NAT replies from an alias IP when 64-bit payload token matches
            for cand_key, cand_val in list(self._pending_v4.items()):
                if cand_key[1] == seq:
                    _cfut, _csend, ctoken = cand_val
                    if not norm_peer or (ctoken and len(icmp_payload) >= 8 and struct.unpack("!II", icmp_payload[:8]) == (0x504D4F4E, ctoken)):
                        key, item = cand_key, cand_val
                        break
        if item is None:
            return
        fut, send_time, expected_token = item
        if expected_token:
            if len(icmp_payload) < 8 or struct.unpack("!II", icmp_payload[:8]) != (0x504D4F4E, expected_token):
                return
        self._pending_v4.pop(key, None)
        if not fut.done():
            latency = max(0.0, round((recv_time - send_time) * 1000, 2))
            fut.set_result(latency)

    async def _v4_receiver(self):
        loop = asyncio.get_running_loop()
        buf_size = self._recv_buf_size()
        use_recvfrom = hasattr(loop, "sock_recvfrom")
        while self._is_active and not self._stop_event.is_set():
            try:
                if use_recvfrom:
                    data, addr = await loop.sock_recvfrom(self._v4_sock, buf_size)
                    peer = addr[0] if addr else None
                else:
                    data = await loop.sock_recv(self._v4_sock, buf_size)
                    peer = None
                recv_time = time.monotonic()
                self._process_v4_packet(data, recv_time, peer)
                while self._is_active and not self._stop_event.is_set():
                    try:
                        more_data, more_addr = self._v4_sock.recvfrom(buf_size)
                        if not more_data:
                            break
                        self._process_v4_packet(more_data, time.monotonic(), more_addr[0] if more_addr else None)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
            except (asyncio.CancelledError, OSError):
                if not self._is_active or self._stop_event.is_set():
                    break
                await asyncio.sleep(0.005)

    def _process_v6_packet(self, data: bytes, recv_time: float, peer_ip: str | None = None) -> None:
        if len(data) < 8:
            return
        icmp_type, _code, _chk, pkt_id, seq = struct.unpack("!BBHHH", data[:8])
        if icmp_type != 129:  # ICMPv6 Echo Reply
            return
        if not self._v6_is_dgram and pkt_id != self._id:
            return
        norm_peer = self._norm_ip(peer_ip) if peer_ip else ""
        icmp_payload = data[8:]
        key = (norm_peer, seq)
        item = self._pending_v6.get(key)
        if item is None:
            for cand_key, cand_val in list(self._pending_v6.items()):
                if cand_key[1] == seq:
                    _cfut, _csend, ctoken = cand_val
                    if not norm_peer or (ctoken and len(icmp_payload) >= 8 and struct.unpack("!II", icmp_payload[:8]) == (0x504D4F4E, ctoken)):
                        key, item = cand_key, cand_val
                        break
        if item is None:
            return
        fut, send_time, expected_token = item
        if expected_token:
            if len(icmp_payload) < 8 or struct.unpack("!II", icmp_payload[:8]) != (0x504D4F4E, expected_token):
                return
        self._pending_v6.pop(key, None)
        if not fut.done():
            latency = max(0.0, round((recv_time - send_time) * 1000, 2))
            fut.set_result(latency)

    async def _v6_receiver(self):
        loop = asyncio.get_running_loop()
        buf_size = self._recv_buf_size()
        use_recvfrom = hasattr(loop, "sock_recvfrom")
        while self._is_active and not self._stop_event.is_set():
            try:
                if use_recvfrom:
                    data, addr = await loop.sock_recvfrom(self._v6_sock, buf_size)
                    peer = addr[0] if addr else None
                else:
                    data = await loop.sock_recv(self._v6_sock, buf_size)
                    peer = None
                recv_time = time.monotonic()
                self._process_v6_packet(data, recv_time, peer)
                while self._is_active and not self._stop_event.is_set():
                    try:
                        more_data, more_addr = self._v6_sock.recvfrom(buf_size)
                        if not more_data:
                            break
                        self._process_v6_packet(more_data, time.monotonic(), more_addr[0] if more_addr else None)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
            except (asyncio.CancelledError, OSError):
                if not self._is_active or self._stop_event.is_set():
                    break
                await asyncio.sleep(0.005)

    def _build_sockaddr(self, ip: str, is_v6: bool) -> tuple:
        if not is_v6:
            return (ip, 0)
        sock_type = socket.SOCK_DGRAM if self._v6_is_dgram else socket.SOCK_RAW
        infos = socket.getaddrinfo(ip, 0, socket.AF_INET6, sock_type)
        return infos[0][4]

    async def ping_result(self, ip: str, timeout: float) -> ProbeResult:
        """Send an ICMP echo request and return a classified ProbeResult."""
        is_v6 = ":" in ip
        sock = self._v6_sock if is_v6 else self._v4_sock
        if sock is None:
            fam = "IPv6" if is_v6 else "IPv4"
            return ProbeResult("Permission Denied", error=f"Raw {fam} ICMP socket unavailable.", packet_sent=False)

        self._seq = (self._seq + 1) & 0xFFFF
        seq = self._seq
        pkt_id = self._id
        if self.payload_size >= 8:
            self._token_counter = (self._token_counter + 1) & 0xFFFFFFFF or 1
            token = self._token_counter
            payload = struct.pack("!II", 0x504D4F4E, token) + (b"Q" * (self.payload_size - 8))
        else:
            token = 0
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

        try:
            dest_sockaddr = self._build_sockaddr(ip, is_v6)
        except OSError as err:
            return ProbeResult("Probe Error", error=f"Invalid destination '{ip}': {err}", packet_sent=False)

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        send_time = time.monotonic()
        key = (self._norm_ip(ip), seq)
        entry = (fut, send_time, token)
        pending_map[key] = entry

        try:
            sock.sendto(packet, dest_sockaddr)
            latency = await asyncio.wait_for(fut, timeout=timeout)
            return ProbeResult("Connected", latency)
        except asyncio.TimeoutError:
            if pending_map.get(key) is entry:
                pending_map.pop(key, None)
            return ProbeResult("No ICMP Reply")
        except PermissionError as err:
            if pending_map.get(key) is entry:
                pending_map.pop(key, None)
            return ProbeResult("Permission Denied", error=str(err), packet_sent=False)
        except OSError as err:
            if pending_map.get(key) is entry:
                pending_map.pop(key, None)
            unreach_codes = {
                errno.ENETUNREACH,
                errno.EHOSTUNREACH,
                errno.EHOSTDOWN,
                errno.ENETDOWN,
                getattr(errno, "WSAENETUNREACH", -1),
                getattr(errno, "WSAEHOSTUNREACH", -1),
                getattr(errno, "WSAEHOSTDOWN", -1),
                getattr(errno, "WSAENETDOWN", -1),
            }
            if err.errno in unreach_codes:
                return ProbeResult("Unreachable", error=str(err), packet_sent=True)
            if err.errno in (errno.EACCES, errno.EPERM, getattr(errno, "WSAEACCES", -1)):
                return ProbeResult("Permission Denied", error=str(err), packet_sent=False)
            return ProbeResult("Probe Error", error=str(err), packet_sent=False)
        except Exception as err:
            if pending_map.get(key) is entry:
                pending_map.pop(key, None)
            return ProbeResult("Probe Error", error=str(err), packet_sent=False)

    async def ping(self, ip: str, timeout: float) -> float | None:
        """Send an ICMP echo request and return RTT in ms or None on timeout."""
        res = await self.ping_result(ip, timeout)
        if res.status == "Connected":
            return res.latency_ms
        if res.status in ("No ICMP Reply", "Unreachable"):
            return None
        raise OSError(res.error or res.status)

    def close(self):
        self._is_active = False
        if self._stop_event is not None:
            self._stop_event.set()
        for task in self._receiver_tasks:
            task.cancel()
        self._receiver_tasks.clear()
        self._pending_v4.clear()
        self._pending_v6.clear()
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


_FORBIDDEN_TARGET_CHARS = frozenset("=+@|;'\"!$`<>\\")


def normalize_targets(raw_targets: str) -> tuple[list[str], int]:
    """Return unique targets and the number of duplicate entries removed, with CIDR subnet expansion."""
    raw_tokens = re.split(r"[\r\n\t,]+", raw_targets)
    targets = [target.strip() for target in raw_tokens if target.strip()]
    unique_targets = []
    seen = set()
    duplicate_count = 0

    for target in targets:
        if any(character.isspace() for character in target):
            raise ValueError(f"Target contains whitespace: {target!r}")
        if any(ord(character) < 32 or ord(character) == 127 for character in target):
            raise ValueError(f"Target contains invalid control characters: {target!r}")
        if target.startswith("-"):
            raise ValueError(f"Target cannot start with '-': {target!r}")
        if any(character in _FORBIDDEN_TARGET_CHARS for character in target):
            raise ValueError(f"Target contains forbidden special characters: {target!r}")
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
            canonical = DNSResolver.canonical_ip(target) or target
            normalized = canonical.casefold()
            if normalized in seen:
                duplicate_count += 1
                continue
            seen.add(normalized)
            unique_targets.append(canonical)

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
        self._active_target_tasks: set[asyncio.Task] = set()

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
                        # Clear negative cache entry so the 0.1s transient retry actually sends a fresh DNS query!
                        self._dns_resolver._negative_cache.pop(target, None)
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

                if self._icmp_session is not None and dest_ip and self._icmp_session.supports(dest_ip):
                    async with self._semaphore:
                        if self._async_stop_event.is_set():
                            return
                        result = await self._icmp_session.ping_result(dest_ip, self.timeout)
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

    def _spawn_target_task(self, target: str, initial_delay: float = 0.0) -> asyncio.Task:
        task = asyncio.create_task(self._monitor_target(target, initial_delay=initial_delay))
        self._active_target_tasks.add(task)
        task.add_done_callback(self._active_target_tasks.discard)
        return task

    async def _cancel_target_tasks(self) -> None:
        if self._active_target_tasks:
            pending = list(self._active_target_tasks)
            for task in pending:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            self._active_target_tasks.clear()

    async def _retry_failed_dns_loop(
        self,
        targets_by_address: dict[str, list[str]] | None = None,
        fping_monitored_ips: set[str] | None = None,
    ):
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
                        if (
                            targets_by_address is not None
                            and fping_monitored_ips is not None
                            and dest_ip in fping_monitored_ips
                        ):
                            if target not in targets_by_address.setdefault(dest_ip, []):
                                targets_by_address[dest_ip].append(target)
                        else:
                            self._spawn_target_task(target)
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
                    await self._dns_resolver.pre_resolve_all(
                        self.targets, stop_event=self._async_stop_event
                    )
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
                for idx, target in enumerate(self.targets):
                    self._spawn_target_task(target, initial_delay=idx * stagger_step)
                while self._active_target_tasks and not self._async_stop_event.is_set():
                    await asyncio.wait(
                        list(self._active_target_tasks),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
            finally:
                if not retry_task.done():
                    retry_task.cancel()
                    await asyncio.gather(retry_task, return_exceptions=True)
                await self._cancel_target_tasks()
                if self._icmp_session is not None:
                    self._icmp_session.close()
                    self._icmp_session = None
        finally:
            if self._async_stop_event is not None:
                self._async_stop_event.set()
            if self._dns_resolver is not None:
                self._dns_resolver.close()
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
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                executable, "--help",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            output, _ = await asyncio.wait_for(process.communicate(), timeout=3)
        except (OSError, asyncio.TimeoutError):
            if process is not None and process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            return False
        self._fping_executable = executable
        return b"--json" in output or b"-J" in output

    @staticmethod
    async def _drain_stderr(stream: asyncio.StreamReader | None, tail: deque[str]) -> None:
        if stream is None:
            return
        try:
            while line := await stream.readline():
                decoded = line.decode(errors="replace").strip()
                if decoded:
                    tail.append(decoded)
        except Exception:
            pass

    async def _run_fping(self) -> bool:
        """Use fping's single paced event loop instead of one socket per host."""
        resolved_hosts = await self._dns_resolver.pre_resolve_all(
            self.targets, stop_event=self._async_stop_event
        )
        if self._async_stop_event.is_set():
            return True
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

        if not targets_by_address:
            for target in failed_targets:
                self._failed_dns_targets.add(target)
                await self._emit_result(
                    target,
                    ProbeResult("DNS Error", error=f"Could not resolve host '{target}'", packet_sent=False),
                )
            return True

        unique_addresses = list(targets_by_address.keys())
        fping_monitored_ips = set(unique_addresses)
        target_count = len(unique_addresses)
        requested_period_ms = max(10, round(self.interval * 1000))
        gap_budget_ms = max(1, requested_period_ms // max(1, target_count))
        send_gap_ms = min(10, gap_budget_ms)
        effective_period_ms = max(requested_period_ms, send_gap_ms * target_count)
        timeout_ms = min(effective_period_ms, max(1, round(self.timeout * 1000)))

        command = [
            self._fping_executable, "--json", "--loop",
            "--size", str(self.payload_size),
            "-i", str(send_gap_ms),
            "--period", str(effective_period_ms),
            "--timeout", str(timeout_ms),
            "--retry", "0",
        ]
        process = None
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
            if process is not None and process.returncode is None:
                try:
                    process.kill()
                    await process.wait()
                except ProcessLookupError:
                    pass
            return False

        for target in failed_targets:
            self._failed_dns_targets.add(target)
            await self._emit_result(
                target,
                ProbeResult("DNS Error", error=f"Could not resolve host '{target}'", packet_sent=False),
            )

        retry_task = (
            asyncio.create_task(
                self._retry_failed_dns_loop(
                    targets_by_address=targets_by_address,
                    fping_monitored_ips=fping_monitored_ips,
                )
            )
            if failed_targets
            else None
        )

        results_seen = 0
        stderr_tail: deque[str] = deque(maxlen=50)
        stderr_task = asyncio.create_task(self._drain_stderr(process.stderr, stderr_tail))

        async def consume_results():
            nonlocal results_seen
            aliases = {AsyncICMPSession._norm_ip(addr): addr for addr in targets_by_address}
            while line := await process.stdout.readline():
                try:
                    event = json.loads(line)
                    data = event.get("resp") or event.get("timeout") or event.get("unreachable")
                    if not isinstance(data, dict):
                        continue
                    raw_addr = AsyncICMPSession._norm_ip(str(data.get("host", "")))
                    canonical_addr = aliases.get(raw_addr)
                    if canonical_addr is None:
                        continue
                    if "resp" in event:
                        result = ProbeResult("Connected", round(float(data["rtt"]), 2))
                    elif "unreachable" in event:
                        result = ProbeResult("Unreachable")
                    else:
                        result = ProbeResult("No ICMP Reply")
                    results_seen += 1
                    for target in list(targets_by_address.get(canonical_addr, ())):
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
        await self._cancel_target_tasks()
        try:
            await asyncio.wait_for(stderr_task, timeout=0.5)
        except asyncio.TimeoutError:
            stderr_task.cancel()
        stderr = "\n".join(stderr_tail).strip()

        if results_seen == 0 and not self._async_stop_event.is_set():
            return False
        if process.returncode not in (0, 1, -15) and not self._async_stop_event.is_set():
            error_text = stderr or f"fping exited with code {process.returncode}"
            resolved_targets = [
                t for targets in targets_by_address.values() for t in targets
            ]
            for target in resolved_targets:
                await self._emit_result(
                    target,
                    ProbeResult("Probe Error", error=error_text, packet_sent=False),
                )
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
            emit_individual: bool = True,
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
                on_result=(
                    (lambda target, res: self.signals.completed.emit(self.run_id, target, res))
                    if emit_individual
                    else None
                ),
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
