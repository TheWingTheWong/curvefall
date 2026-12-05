"""Cross-check curvefall's verdicts with an independent path validator.

The independent validator is the Rust X.509 path builder in pyca/cryptography
(``PolicyBuilder(...).build_server_verifier``), given exactly the same inputs:
Chrome Root Store, the served intermediates and the AIA-fetched issuers.

(a) Full store: it must find a path wherever curvefall finds one.
(b) Store with every P-256-keyed certificate removed (roots and intermediates):
    "no path" must coincide with curvefall's ``x`` verdict, i.e. "every path
    contains a P-256 CA key" is the same statement as "no path survives once
    P-256 CA keys are gone".

usage: python experiments/validate.py [SCAN_DIR] [--sample 1000] [--seed 7] [--out validation.json]
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from curvefall.aia import AiaCache
from curvefall.pki import chrome_roots
from curvefall.report import offline_aia
from curvefall.scan import load_certs
from curvefall.pki import Cert


def verify(leaf: Cert, inters: list[Cert], roots: list[Cert], host: str, when: datetime):
    if not roots:
        return False, "empty store"
    store = Store([r.cert for r in roots])
    builder = PolicyBuilder().store(store).time(when).max_chain_depth(8)
    try:
        verifier = builder.build_server_verifier(x509.DNSName(host))
        verifier.verify(leaf.cert, [c.cert for c in inters])
        return True, None
    except VerificationError as e:
        return False, str(e)[:160]
    except ValueError as e:
        return False, f"ValueError: {e}"[:160]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scan_dir", nargs="?", default="data/scan")
    ap.add_argument("--sample", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="experiments/validation.json")
    a = ap.parse_args()
    scan = Path(a.scan_dir)
    der = load_certs(scan)
    aia = AiaCache(scan / "aia.jsonl")
    recs = {json.loads(l)["domain"]: json.loads(l) for l in open(scan / "scan.jsonl")}
    verdicts = [json.loads(l) for l in open(scan / "verdicts.jsonl")]
    ok = [v for v in verdicts if v["status"] == "ok"]
    random.Random(a.seed).shuffle(ok)
    sample = ok[: a.sample]

    roots = chrome_roots()
    roots_no256 = [r for r in roots if not r.is_p256]
    tally = Counter()
    disagreements = []
    for v in sample:
        r = recs[v["domain"]]
        when = datetime.fromisoformat(r["ts"])
        chain = [Cert.from_der(der[fp]) for fp in r["chain"]]
        leaf, served = chain[0], chain[1:]
        inters = served + offline_aia(aia, chain)
        found, why = verify(leaf, inters, roots, r["host"], when)
        if not found:
            tally["a_validator_rejects"] += 1
            disagreements.append({"domain": v["domain"], "mode": "a", "ours": "path", "theirs": why})
            continue
        tally["a_agree"] += 1
        found_b, why_b = verify(leaf, [c for c in inters if not c.is_p256], roots_no256, r["host"], when)
        if found_b == (not v["x"]):
            tally["b_agree"] += 1
            tally["b_agree_affected" if v["x"] else "b_agree_safe"] += 1
        else:
            tally["b_disagree"] += 1
            disagreements.append({"domain": v["domain"], "mode": "b", "ours_x": v["x"], "theirs_path": found_b,
                                  "why": why_b})
    n = len(sample)
    res = {
        "sample": n, "seed": a.seed,
        "a_agreement": tally["a_agree"] / n if n else None,
        "b_agreement": tally["b_agree"] / tally["a_agree"] if tally["a_agree"] else None,
        "tally": dict(tally), "disagreements": disagreements,
    }
    Path(a.out).write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != "disagreements"}, indent=1))
    for d in disagreements[:15]:
        print(d)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
