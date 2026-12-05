"""Freeze real chains from the census into a test fixture.

Picks a spread of real sites (affected, safe, AIA-dependent, cross-signed, RSA
leaf under a P-256 CA, leaf-only servers...) and stores exactly what the engine
saw: served DER chain, AIA-fetched issuers, scan time. Prints a one-line summary
per site (key type of every certificate on every path) for a human to check the
expected verdict before it is committed in tests/fixtures/real_chains.json.

usage: python experiments/make_fixtures.py [SCAN_DIR] > /dev/null
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

from curvefall.aia import AiaCache
from curvefall.paths import Anchors, Pool, build_paths, judge
from curvefall.pki import Cert, b64, chrome_roots
from curvefall.report import offline_aia
from curvefall.scan import load_certs


def main(scan_dir: str = "data/scan") -> int:
    scan = Path(scan_dir)
    der = load_certs(scan)
    aia = AiaCache(scan / "aia.jsonl")
    anchors = Anchors(chrome_roots())
    recs = {}
    for line in open(scan / "scan.jsonl"):
        r = json.loads(line)
        recs[r["domain"]] = r
    picks: dict[str, list] = {k: [] for k in
                              ("affected", "safe", "aia_needed", "multi_path", "non_p256_leaf_p256_ca", "p256_root")}
    quota = {"affected": 8, "safe": 8, "aia_needed": 4, "multi_path": 4, "non_p256_leaf_p256_ca": 3, "p256_root": 3}
    for dom, r in sorted(recs.items(), key=lambda kv: kv[1]["rank"]):
        if not r["ok"]:
            continue
        chain = [Cert.from_der(der[fp]) for fp in r["chain"]]
        ts = datetime.fromisoformat(r["ts"])
        fetched = offline_aia(aia, chain)
        v = judge(chain, r["host"], anchors, ts, aia=fetched)
        if v.status != "ok":
            continue
        no_aia = build_paths(chain[0], Pool(chain[1:]), anchors, ts)
        tags = []
        if not no_aia:
            tags.append("aia_needed")
        if v.paths > 1:
            tags.append("multi_path")
        if v.x and not chain[0].is_p256 and v.issuer and v.issuer.is_p256:
            tags.append("non_p256_leaf_p256_ca")
        if v.x and v.root.is_p256:
            tags.append("p256_root")
        tags.append("affected" if v.x else "safe")
        for t in tags:
            if len(picks[t]) < quota[t] and all(dom != p[0] for ps in picks.values() for p in ps):
                picks[t].append((dom, r, chain, fetched, v))
                break
        if all(len(picks[k]) >= quota[k] for k in quota):
            break
    out = []
    for tag, items in picks.items():
        for dom, r, chain, fetched, v in items:
            paths = build_paths(chain[0], Pool(chain[1:]).extend(fetched), anchors, datetime.fromisoformat(r["ts"]))
            desc = " | ".join(" <- ".join(f"{c.cn}[{c.kind}]" for c in p) for p in paths)
            print(f"{tag:18} {dom:28} x={v.x!s:5} upper={v.upper!s:5} {desc}", file=sys.stderr)
            out.append({"domain": dom, "host": r["host"], "ts": r["ts"], "tag": tag,
                        "chain": [b64(c.der) for c in chain], "aia": [b64(c.der) for c in fetched],
                        "expect": {"x": v.x, "upper": v.upper, "paths": v.paths,
                                   "p256_ca": v.culprit.cn if v.culprit else None}})
    Path("tests/fixtures").mkdir(parents=True, exist_ok=True)
    Path("tests/fixtures/real_chains.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"fixtures": len(out)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:2]))
