"""curvefall command line.

  curvefall check HOST[:PORT] ...     verdict for any endpoint (exit 2 if affected)
  curvefall scan --top N              census of the Tranco top N (raw data only)
  curvefall aia                       fetch AIA issuers for every scanned certificate
  curvefall report                    judge the raw data offline and write the site data
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

DATA = Path("data")


def cmd_scan(a) -> int:
    from .scan import read_tranco, run_scan
    domains = read_tranco(Path(a.tranco), a.top, a.start)
    asyncio.run(run_scan(domains, Path(a.out), a.concurrency, a.timeout))
    return 0


def cmd_aia(a) -> int:
    from .aia import AiaCache
    from .pki import Cert
    from .scan import load_certs
    out = Path(a.out)
    certs = [Cert.from_der(d) for d in load_certs(out).values()]
    cache = AiaCache(out / "aia.jsonl")
    got = cache.resolve(certs, workers=a.workers)
    ok = sum(1 for v in cache.entries.values() if v)
    print(f"{len(cache.entries)} AIA URLs ({ok} fetched), {len(got)} certificates")
    return 0


def cmd_report(a) -> int:
    from .report import build_report
    build_report(Path(a.out), Path(a.ccadb), Path(a.site), tranco_id=Path(a.tranco_id).read_text().strip()
                 if Path(a.tranco_id).exists() else "unknown",
                 history=Path(a.history) if a.history else None)
    return 0


def cmd_check(a) -> int:
    from .check import run_check
    return run_check(a.targets, as_json=a.json, ccadb=Path(a.ccadb) if a.ccadb else None,
                     timeout=a.timeout, use_aia=not a.no_aia)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="curvefall", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("check", help="judge live endpoints")
    s.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--ccadb", help="CCADB intermediates CSV for the lower bound (optional)")
    s.add_argument("--no-aia", action="store_true", help="do not fetch missing issuers")
    s.add_argument("--timeout", type=float, default=10.0)
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("scan", help="census of the Tranco list")
    s.add_argument("--top", type=int, default=100_000)
    s.add_argument("--start", type=int, default=1)
    s.add_argument("--tranco", default=str(DATA / "tranco.csv"))
    s.add_argument("--out", default=str(DATA / "scan"))
    s.add_argument("--concurrency", type=int, default=64)
    s.add_argument("--timeout", type=float, default=8.0)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("aia", help="fetch AIA issuers for scanned certificates")
    s.add_argument("--out", default=str(DATA / "scan"))
    s.add_argument("--workers", type=int, default=16)
    s.set_defaults(fn=cmd_aia)

    s = sub.add_parser("report", help="judge scan data offline, write site data")
    s.add_argument("--out", default=str(DATA / "scan"))
    s.add_argument("--ccadb", default=str(DATA / "ccadb-intermediates.csv"))
    s.add_argument("--site", default="site")
    s.add_argument("--tranco-id", default=str(DATA / "tranco.id"))
    s.add_argument("--history", help="append a dated point to this history.json (daily tracker)")
    s.set_defaults(fn=cmd_report)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
