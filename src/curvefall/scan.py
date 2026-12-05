"""Census driver: Tranco domains in, raw handshakes out (JSON lines + a certificate store).

Nothing here judges anything. Each record keeps the served chain as certificate
fingerprints; the DER bytes go to ``certs.jsonl`` once per unique certificate.
The rule engine runs later, offline, in :mod:`curvefall.report`, so it can be
fixed and re-run without touching the network again.
"""

from __future__ import annotations

import asyncio
import csv
import json
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .pki import Cert, b64
from .probe import Handshake, chrome_context, handshake

# Same ClientHello but without ecdsa_secp256r1_sha256: a dual-certificate server
# must then pick its other (RSA or P-384) certificate. Used only to tell operators
# "you already have a non-P-256 chain, just stop serving the other one".
# Offering RSA and P-384 together makes some stacks (Cloudflare, GitHub) abort, so we
# ask twice: RSA only, then ECDSA P-384/P-521 only.
ALT_SIGALGS = [
    "rsa_pss_rsae_sha256:rsa_pkcs1_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    "ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
]
RETRYABLE = {"timeout", "reset", "other", "unreachable"}


def read_tranco(path: Path, top: int, start: int = 1) -> list[tuple[int, str]]:
    out = []
    with open(path, newline="") as f:
        for row in csv.reader(f):
            rank = int(row[0])
            if rank < start:
                continue
            if rank > top:
                break
            out.append((rank, row[1].strip().lower()))
    return out


class Store:
    """Append-only scan output: ``scan.jsonl`` (one line per attempt, last wins) and ``certs.jsonl``."""

    def __init__(self, outdir: Path):
        self.dir = outdir
        outdir.mkdir(parents=True, exist_ok=True)
        self.scan_path = outdir / "scan.jsonl"
        self.certs_path = outdir / "certs.jsonl"
        self.fps: set[str] = set()
        if self.certs_path.exists():
            with open(self.certs_path) as f:
                for line in f:
                    self.fps.add(json.loads(line)["fp"])
        self._scan_f = open(self.scan_path, "a")
        self._certs_f = open(self.certs_path, "a")

    def records(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        if self.scan_path.exists():
            with open(self.scan_path) as f:
                for line in f:
                    if line.strip():
                        r = json.loads(line)
                        out[r["domain"]] = r
        return out

    def add_chain(self, chain: list[bytes]) -> list[str]:
        fps = []
        for der in chain:
            c = Cert.from_der(der) if der else None
            if c is None:
                continue
            if c.fp not in self.fps:
                self.fps.add(c.fp)
                self._certs_f.write(json.dumps({"fp": c.fp, "der": b64(der)}) + "\n")
            fps.append(c.fp)
        return fps

    def write(self, rec: dict) -> None:
        self._scan_f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    def flush(self) -> None:
        self._scan_f.flush()
        self._certs_f.flush()

    def close(self) -> None:
        self._scan_f.close()
        self._certs_f.close()


def _hs_json(hs: Handshake, fps: list[str]) -> dict:
    return {"host": hs.host, "ok": hs.ok, "error": hs.error, "detail": hs.detail, "ip": hs.ip,
            "version": hs.version, "group": hs.group, "cipher": hs.cipher, "chain": fps, "ms": hs.ms}


def _served_has_p256_ca(chain: list[bytes]) -> bool:
    for der in chain[1:]:
        try:
            if Cert.from_der(der).is_p256:
                return True
        except ValueError:
            pass
    return False


def _leaf_matches(chain: list[bytes], host: str) -> bool:
    try:
        return bool(chain) and Cert.from_der(chain[0]).matches_host(host)
    except ValueError:
        return False


async def probe_domain(rank: int, domain: str, ctx: ssl.SSLContext, alt_ctxs: list[ssl.SSLContext],
                       store: Store, timeout: float) -> dict:
    """Try the apex, then www. Keep the first handshake whose certificate names the host."""
    attempts = []
    chosen = None
    for host in (domain, f"www.{domain}") if not domain.startswith("www.") else (domain,):
        hs = await handshake(host, ctx=ctx, timeout=timeout, public_dns=True)
        attempts.append(hs)
        if hs.ok and _leaf_matches(hs.chain, host):
            chosen = hs
            break
    if chosen is None:
        oks = [a for a in attempts if a.ok]
        chosen = oks[0] if oks else attempts[-1]
    rec = {"rank": rank, "domain": domain, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    rec.update(_hs_json(chosen, store.add_chain(chosen.chain)))
    rec["tried"] = [{"host": a.host, "error": a.error} for a in attempts if a is not chosen]
    if chosen.ok and _served_has_p256_ca(chosen.chain):
        for i, actx in enumerate(alt_ctxs):
            alt = await handshake(chosen.host, ctx=actx, timeout=timeout, public_dns=True)
            rec["alt"] = {"ok": alt.ok, "via": i, "error": alt.error, "chain": store.add_chain(alt.chain)}
            if alt.ok:
                break
    return rec


def make_contexts() -> tuple[ssl.SSLContext, list[ssl.SSLContext], list[str]]:
    ctx, notes = chrome_context(strict=True)
    alts = []
    for sig in ALT_SIGALGS:
        alt, _ = chrome_context(strict=True)
        alt.set_server_sigalgs(sig)
        alts.append(alt)
    return ctx, alts, notes


async def run_scan(domains: list[tuple[int, str]], outdir: Path, concurrency: int = 64,
                   timeout: float = 8.0, retry_concurrency: int = 32, progress: bool = True) -> Store:
    # getaddrinfo runs in the loop's default executor, which has ~12 threads; with
    # dozens of handshakes in flight DNS would queue and eat the handshake timeout.
    import concurrent.futures as cf
    asyncio.get_running_loop().set_default_executor(cf.ThreadPoolExecutor(max_workers=concurrency * 2))
    raise_fd_limit()
    store = Store(outdir)
    done = store.records()
    # Local failures ("other": EINVAL, fd trouble) say nothing about the site: redo them.
    todo = [(r, d) for r, d in domains if d not in done or done[d].get("error") == "other"]
    ctx, alt_ctxs, notes = make_contexts()
    import os
    if os.environ.get("CURVEFALL_STRICT") and notes:
        raise SystemExit(f"ClientHello is not Chrome-shaped on this Python/OpenSSL: {notes}")
    meta = {"started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0], "notes": notes,
            "domains": len(domains), "todo": len(todo), "concurrency": concurrency, "timeout": timeout}
    with open(outdir / "runs.jsonl", "a") as f:
        f.write(json.dumps(meta) + "\n")

    async def sweep(items, conc, label):
        sem = asyncio.Semaphore(conc)
        n, t0 = 0, time.monotonic()

        streak = 0

        async def one(rank, dom):
            nonlocal n, streak
            async with sem:
                rec = await probe_domain(rank, dom, ctx, alt_ctxs, store, timeout)
            # Circuit breaker: a long run of local errors means the scanner, not the
            # internet, is broken. Stop instead of writing garbage.
            streak = streak + 1 if rec.get("error") == "other" else 0
            if streak > 200:
                store.flush()
                raise SystemExit(f"aborting: 200 consecutive local errors, last: {rec.get('detail')}")
            store.write(rec)
            n += 1
            if n % 500 == 0:
                store.flush()
                if progress:
                    rate = n / max(time.monotonic() - t0, 1e-9)
                    print(f"[{label}] {n}/{len(items)} {rate:.1f}/s", file=sys.stderr, flush=True)
        await asyncio.gather(*(one(r, d) for r, d in items))
        store.flush()

    await sweep(todo, concurrency, "scan")
    # Second chance, gently, for transient failures (the first pass runs hot).
    recs = store.records()
    def retryable(rec: dict) -> bool:
        if rec.get("error") in RETRYABLE:
            return True
        # DNS: NXDOMAIN and "no A record" are answers; timeouts and SERVFAIL are not.
        return rec.get("error") == "dns" and not any(
            k in (rec.get("detail") or "") for k in ("NXDOMAIN", "no A record", "nodename nor servname"))
    retry = [(r, d) for r, d in domains if retryable(recs.get(d, {}))]
    if retry:
        await sweep(retry, retry_concurrency, "retry")
    return store


def raise_fd_limit(want: int = 8192) -> None:
    """macOS starts processes with 256 file descriptors; a hot scan needs more."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(want, hard) if hard != resource.RLIM_INFINITY else want
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (ImportError, ValueError, OSError):
        pass


def load_certs(outdir: Path) -> dict[str, bytes]:
    from .pki import unb64
    out = {}
    with open(outdir / "certs.jsonl") as f:
        for line in f:
            e = json.loads(line)
            out[e["fp"]] = unb64(e["der"])
    return out
