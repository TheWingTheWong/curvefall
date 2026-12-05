"""One TLS handshake per endpoint, shaped like Chrome's ClientHello where it matters.

What matters for this project is *which certificate chain the server picks*.
Servers that hold both an ECDSA and an RSA certificate choose by looking at the
client's signature algorithms and cipher suites, so we offer them in Chrome's
order (ECDSA P-256 first). We never verify here: the chain is stored raw and
judged later, offline, by :mod:`curvefall.paths`.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import ssl
import time
from dataclasses import dataclass, field

# Chrome 13x ClientHello, translated to OpenSSL names.
CHROME_TLS13_SUITES = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
CHROME_TLS12_CIPHERS = ":".join([
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-SHA", "AES256-SHA",
])
CHROME_SIGALGS = ":".join([
    "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256",
    "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha384",
    "rsa_pss_rsae_sha512", "rsa_pkcs1_sha512",
])
CHROME_GROUPS = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]


class ProbeSetupError(RuntimeError):
    """The local Python/OpenSSL cannot express Chrome's ClientHello."""


def chrome_context(strict: bool = True) -> tuple[ssl.SSLContext, list[str]]:
    """Return a client context shaped like Chrome, and a list of compromises made.

    With ``strict`` the function raises if the cipher/sigalg order cannot be set,
    because then dual-certificate hosts might hand us the wrong chain.
    """
    notes: list[str] = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        ctx.set_ciphers(CHROME_TLS12_CIPHERS)
        if hasattr(ctx, "set_ciphersuites"):
            ctx.set_ciphersuites(CHROME_TLS13_SUITES)
        else:
            notes.append("tls13-suite-order:default")
        # Naming trap: in a client context, set_server_sigalgs() is the list sent in the
        # ClientHello signature_algorithms extension (the algorithms we accept from the
        # server). set_client_sigalgs() only governs client-certificate signatures and
        # does not change which certificate a dual-cert server picks.
        if hasattr(ctx, "set_server_sigalgs"):
            ctx.set_server_sigalgs(CHROME_SIGALGS)
        else:
            raise ProbeSetupError("ssl.SSLContext.set_server_sigalgs is missing (needs Python 3.15)")
    except (ssl.SSLError, ProbeSetupError) as e:
        if strict:
            raise ProbeSetupError(f"cannot shape ClientHello like Chrome: {e}") from e
        notes.append(f"sigalgs:default ({e})")
    groups = list(CHROME_GROUPS)
    if hasattr(ctx, "get_groups"):
        # get_groups() reports e.g. "x25519" in lower case; match case-insensitively.
        available = {g.lower() for g in ctx.get_groups()}
        groups = [g for g in groups if g.lower() in available]
        if len(groups) < len(CHROME_GROUPS):
            notes.append("missing-groups:" + ",".join(g for g in CHROME_GROUPS if g not in groups))
        if "X25519MLKEM768" not in groups:
            notes.append("no-mlkem")
    if hasattr(ctx, "set_groups"):
        # Chrome sends key shares for both X25519MLKEM768 and X25519. OpenSSL only sends
        # one unless the group is starred; without the second share, servers lacking
        # ML-KEM answer with a HelloRetryRequest for their own favourite (often P-256).
        starred = ":".join(("*" + g) if g in ("X25519MLKEM768", "X25519") else g for g in groups)
        try:
            ctx.set_groups(starred)
        except ssl.SSLError:
            ctx.set_groups(":".join(groups))
            notes.append("single-keyshare")
    else:
        notes.append("groups:default")
    return ctx, notes


@dataclass
class Handshake:
    host: str
    port: int = 443
    ok: bool = False
    error: str | None = None          # category: dns, refused, timeout, reset, tls, other
    detail: str | None = None
    ip: str | None = None
    version: str | None = None
    group: str | None = None
    cipher: str | None = None
    chain: list[bytes] = field(default_factory=list)  # DER, as served, leaf first
    ms: int = 0


def classify_error(exc: BaseException) -> str:
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, ConnectionResetError):
        return "reset"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, OSError) and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
        return "unreachable"
    if isinstance(exc, (asyncio.IncompleteReadError, EOFError)):
        return "reset"
    return "other"


async def resolve(host: str, port: int, timeout: float, public_dns: bool = False) -> str:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return host
    except OSError:
        pass
    if public_dns:
        from .dns import DnsError, resolve_a
        try:
            return await resolve_a(host)
        except DnsError as e:
            raise socket.gaierror(socket.EAI_NONAME, str(e)) from e
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout)
    # Prefer IPv4: home connections often have broken v6 and Chrome races both anyway.
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    return infos[0][4][0]


async def handshake(host: str, port: int = 443, ctx: ssl.SSLContext | None = None,
                    timeout: float = 10.0, sni: str | None = None, public_dns: bool = False) -> Handshake:
    """Connect, complete the TLS handshake, grab the served chain, close.

    ``public_dns`` resolves through public recursive resolvers instead of the
    system resolver (used by the census; ``check`` keeps the system resolver so
    internal names work)."""
    if ctx is None:
        ctx, _ = chrome_context(strict=False)
    hs = Handshake(host=host, port=port)
    t0 = time.monotonic()
    writer = None
    try:
        try:
            hs.ip = await resolve(host, port, timeout, public_dns)
        except (asyncio.TimeoutError, TimeoutError):
            hs.error, hs.detail = "dns", "resolver timeout"
            hs.ms = int((time.monotonic() - t0) * 1000)
            return hs
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(hs.ip, port, ssl=ctx, server_hostname=sni or host,
                                    ssl_handshake_timeout=timeout),
            timeout)
        sobj: ssl.SSLObject = writer.get_extra_info("ssl_object")
        hs.version = sobj.version()
        c = sobj.cipher()
        hs.cipher = c[0] if c else None
        hs.group = sobj.group() if hasattr(sobj, "group") else None
        chain = sobj.get_unverified_chain() or []
        hs.chain = [c.public_bytes(ssl.Encoding.DER) if hasattr(c, "public_bytes") else bytes(c)
                    for c in chain]
        hs.ok = bool(hs.chain)
        if not hs.ok:
            hs.error, hs.detail = "tls", "empty chain"
    except BaseException as e:  # noqa: BLE001 - every failure is data here
        if isinstance(e, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
            raise
        hs.error = classify_error(e)
        hs.detail = f"{type(e).__name__}: {e}"[:200]
    finally:
        hs.ms = int((time.monotonic() - t0) * 1000)
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 2)
            except BaseException:  # noqa: BLE001
                pass
    return hs
