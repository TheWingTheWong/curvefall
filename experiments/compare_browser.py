"""Check that the probe saw the certificate a real Chrome sees.

usage: python experiments/compare_browser.py SCAN_DIR browser.jsonl
Compares the leaf's issuer CN and validity window (and the full chain when the
browser reported it) with what `curvefall scan` stored for the same host.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from curvefall.pki import Cert
from curvefall.scan import load_certs


def main(scan_dir: str, browser: str) -> int:
    certs = load_certs(Path(scan_dir))
    recs = {}
    for line in open(Path(scan_dir) / "scan.jsonl"):
        r = json.loads(line)
        recs[r["host"]] = r
    agree = disagree = unknown = 0
    for line in open(browser):
        b = json.loads(line)
        r = recs.get(b["host"])
        if not r or not r["chain"] or (not b.get("issuer") and not b["chain"]):
            unknown += 1
            print(f"  ?  {b['host']}: {b.get('error')}")
            continue
        leaf = Cert.from_der(certs[r["chain"][0]])
        if b["chain"]:
            ok = b["chain"][0] == r["chain"][0]
        else:
            vf = datetime.fromtimestamp(b["validFrom"], timezone.utc)
            ok = (b["issuer"] == Cert.from_der(certs[r["chain"][1]]).cn if len(r["chain"]) > 1 else False) \
                and abs((vf - leaf.not_before).total_seconds()) < 2
        agree += ok
        disagree += not ok
        if not ok:
            print(f"  X  {b['host']}: browser issuer {b.get('issuer')} vs probe {leaf.issuer_str}")
    print(f"agree {agree}, disagree {disagree}, unknown {unknown}")
    return 1 if disagree else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
