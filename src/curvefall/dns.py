"""A tiny async stub resolver (A records over UDP to public recursive resolvers).

The system resolver on macOS serialises badly under load: at 64 parallel
lookups a third of them time out. The census only needs "an IPv4 address for
this name", so we ask recursive resolvers directly and keep the event loop free.
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct

RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class DnsError(Exception):
    """Name does not resolve (NXDOMAIN, no A record, SERVFAIL or no answer)."""


def build_query(name: str, qid: int, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD set
    q = b"".join(bytes([len(p)]) + p.encode("idna") for p in name.rstrip(".").split(".")) + b"\0"
    return header + q + struct.pack("!HH", qtype, 1)


def _skip_name(buf: bytes, off: int) -> int:
    while True:
        n = buf[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def parse_response(buf: bytes, qid: int) -> tuple[int, list[str]]:
    """Return (rcode, IPv4 addresses) from a DNS response."""
    if len(buf) < 12:
        raise DnsError("short response")
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", buf[:12])
    if rid != qid:
        raise DnsError("id mismatch")
    rcode = flags & 0xF
    off = 12
    for _ in range(qd):
        off = _skip_name(buf, off) + 4
    addrs = []
    for _ in range(an):
        off = _skip_name(buf, off)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            addrs.append(socket.inet_ntoa(buf[off:off + 4]))
        off += rdlen
    return rcode, addrs


class _Proto(asyncio.DatagramProtocol):
    def __init__(self):
        self.fut = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc):
        if not self.fut.done():
            self.fut.set_exception(exc)


async def query_a(name: str, server: str, timeout: float) -> tuple[int, list[str]]:
    loop = asyncio.get_running_loop()
    qid = random.getrandbits(16)
    transport, proto = await loop.create_datagram_endpoint(_Proto, remote_addr=(server, 53))
    try:
        transport.sendto(build_query(name, qid))
        data = await asyncio.wait_for(proto.fut, timeout)
        return parse_response(data, qid)
    finally:
        transport.close()


async def resolve_a(name: str, timeout: float = 2.0, attempts: int = 3) -> str:
    """First IPv4 address for ``name``; raises DnsError or TimeoutError."""
    last: Exception | None = None
    for i in range(attempts):
        server = RESOLVERS[i % len(RESOLVERS)]
        try:
            rcode, addrs = await query_a(name, server, timeout)
        except (asyncio.TimeoutError, TimeoutError, OSError, DnsError) as e:
            last = e
            continue
        if rcode == 3:
            raise DnsError("NXDOMAIN")
        if rcode == 0:
            if addrs:
                return addrs[0]
            raise DnsError("no A record")
        last = DnsError(f"rcode {rcode}")
    if isinstance(last, DnsError):
        raise last
    raise TimeoutError(f"no DNS answer for {name}")
