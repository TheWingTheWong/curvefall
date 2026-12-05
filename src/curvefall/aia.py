"""Fetch CA certificates named in Authority Information Access (caIssuers) URLs.

Chrome does this when the server leaves out an intermediate, so the Chrome model
of "every path Chrome could build" includes these certificates. Responses can be
a DER certificate, a PEM bundle or a PKCS#7 (.p7c) bag; we accept all three.
"""

from __future__ import annotations

import concurrent.futures as cf
import json
import urllib.request
import warnings
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from .pki import Cert, b64, load_pem_bundle, unb64

USER_AGENT = "curvefall/0.1 (+https://github.com/TheWingTheWong/curvefall)"


def parse_bundle(body: bytes) -> list[Cert]:
    if b"-----BEGIN CERTIFICATE-----" in body:
        return load_pem_bundle(body)
    try:
        return [Cert.from_der(body)]
    except ValueError:
        pass
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # many CAs publish BER-encoded .p7c bags
            bag = pkcs7.load_der_pkcs7_certificates(body)
        return [Cert.from_der(c.public_bytes(Encoding.DER)) for c in bag]
    except ValueError:
        return []


def fetch(url: str, timeout: float = 10.0) -> list[Cert]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - http(s) only, checked by caller
        body = r.read(1 << 20)
    return parse_bundle(body)


class AiaCache:
    """url -> certificates, persisted as JSON lines so a report never needs the network."""

    def __init__(self, path: Path | None):
        self.path = path
        self.entries: dict[str, list[str] | None] = {}
        if path and path.exists():
            for line in path.read_text().splitlines():
                if line.strip():
                    e = json.loads(line)
                    self.entries[e["url"]] = e.get("certs")

    def certs(self, url: str) -> list[Cert]:
        return [Cert.from_der(unb64(s)) for s in (self.entries.get(url) or [])]

    def _store(self, url: str, certs: list[Cert] | None) -> None:
        self.entries[url] = [b64(c.der) for c in certs] if certs is not None else None
        if self.path:
            with open(self.path, "a") as f:
                f.write(json.dumps({"url": url, "certs": self.entries[url]}) + "\n")

    def resolve(self, seeds: list[Cert], depth: int = 3, workers: int = 16,
                fetcher=fetch) -> list[Cert]:
        """All certificates reachable by following AIA from ``seeds``, fetching what is missing."""
        found: dict[str, Cert] = {}
        frontier = list(seeds)
        for _ in range(depth):
            urls = sorted({u for c in frontier for u in c.aia_issuers})
            missing = [u for u in urls if u not in self.entries]
            if missing:
                with cf.ThreadPoolExecutor(workers) as ex:
                    futs = {ex.submit(fetcher, u): u for u in missing}
                    for fut in cf.as_completed(futs):
                        try:
                            self._store(futs[fut], fut.result())
                        except Exception:  # noqa: BLE001 - network failures are recorded as None
                            self._store(futs[fut], None)
            nxt = []
            for u in urls:
                for c in self.certs(u):
                    if c.fp not in found:
                        found[c.fp] = c
                        nxt.append(c)
            if not nxt:
                break
            frontier = nxt
        return list(found.values())
