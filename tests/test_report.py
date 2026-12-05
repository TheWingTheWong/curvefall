"""The offline report on a tiny synthetic census."""

import json

import curvefall.report as report
from curvefall.pki import b64

from factory import CA, NOW, issue, leaf, self_signed


def _write_scan(tmp, sites):
    scan = tmp / "scan"
    scan.mkdir()
    certs = {}
    with open(scan / "scan.jsonl", "w") as f:
        for rank, (dom, chain, err) in enumerate(sites, 1):
            for c in chain:
                certs[c.fp] = c
            f.write(json.dumps({"rank": rank, "domain": dom, "host": dom, "ts": NOW.isoformat(),
                                "ok": err is None, "error": err, "detail": None, "ip": "104.16.0.1" if rank == 1 else "192.0.2.1",
                                "group": "X25519MLKEM768", "chain": [c.fp for c in chain], "tried": []}) + "\n")
    with open(scan / "certs.jsonl", "w") as f:
        for c in certs.values():
            f.write(json.dumps({"fp": c.fp, "der": b64(c.der)}) + "\n")
    return scan


def test_report_counts_and_files(tmp_path, monkeypatch):
    r384, we1, r1, wr1 = CA("Root R4", "p384"), CA("WE1", "p256"), CA("Root R1", "rsa"), CA("WR1", "rsa")
    roots = [self_signed(r384), self_signed(r1)]
    monkeypatch.setattr(report, "chrome_roots", lambda: roots)
    i_we1, i_wr1 = issue(we1, r384), issue(wr1, r1)
    sites = [
        ("cdn.test", [leaf("cdn.test", we1), i_we1], None),
        ("rsa.test", [leaf("rsa.test", wr1, kind="rsa"), i_wr1], None),
        ("wrong.test", [leaf("other.test", wr1), i_wr1], None),
        ("gone.test", [], "dns"),
    ]
    scan = _write_scan(tmp_path, sites)
    s = report.build_report(scan, tmp_path / "missing.csv", tmp_path / "site", history=tmp_path / "h.json")
    assert s["domains"] == 4 and s["valid"] == 2 and s["x"] == 1
    assert s["status"] == {"ok": 2, "name_mismatch": 1} and s["unreachable"] == {"dns": 1}
    assert s["cloudflare"] == {"valid": 1, "x": 1}
    cas = json.loads((tmp_path / "site/data/cas.json").read_text())
    assert [c["cn"] for c in cas] == ["WE1"] and cas[0]["sites"] == 1
    rows = (tmp_path / "site/data/affected.csv").read_text().splitlines()
    assert len(rows) == 2 and rows[1].split(",")[1] == "cdn.test"
    hist = json.loads((tmp_path / "h.json").read_text())
    assert hist[0]["x"] == 1 and hist[0]["valid"] == 2
    shards = list((tmp_path / "site/data/lookup").glob("*.json"))
    found = {}
    for p in shards:
        found.update(json.loads(p.read_text()))
    assert found["cdn.test"][1] == "affected" and found["rsa.test"][1] == "safe"
    assert found["gone.test"][1] == "unreachable" and found["wrong.test"][1] == "name_mismatch"
