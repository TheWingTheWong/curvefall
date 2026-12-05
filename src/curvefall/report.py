"""Judge a finished scan offline and write the numbers and the site data.

Inputs (all local): scan.jsonl, certs.jsonl, aia.jsonl, the CCADB intermediates
CSV and the vendored Chrome Root Store. Outputs: verdicts.jsonl next to the scan,
and under ``site/data``: summary.json, cas.json, affected.csv and lookup shards.
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .aia import AiaCache
from .paths import Anchors, Pool, build_paths, judge, p256_ca_keys
from .pki import Cert, chrome_roots, chrome_roots_version, load_ccadb
from .scan import load_certs

DEADLINE = "2027-03-15"
BUCKETS = [1_000, 10_000, 100_000, 1_000_000]


def offline_aia(cache: AiaCache, seeds: list[Cert]) -> list[Cert]:
    # Only follow URLs we already fetched; never write misses.
    found, frontier = {}, list(seeds)
    for _ in range(3):
        nxt = []
        for u in sorted({u for c in frontier for u in c.aia_issuers}):
            for c in cache.certs(u):
                if c.fp not in found:
                    found[c.fp] = c
                    nxt.append(c)
        if not nxt:
            break
        frontier = nxt
    return list(found.values())


def owner_alternatives(ccadb, anchors: Anchors, when: datetime) -> dict[str, list[str]]:
    """Key "owner:<CCADB owner>" and "org:<subject O>" -> TLS intermediates with a valid
    path that has no P-256 CA key. The org key is the precise one (the same brand,
    e.g. Google Trust Services WE1 -> WR1); the CCADB owner also covers every
    subordinate CA it operates and is only a fallback."""
    pool = Pool(r.cert for r in ccadb)
    out: dict[str, list[str]] = defaultdict(list)
    for r in ccadb:
        c = r.cert
        if c.is_p256 or not c.valid_at(when):
            continue
        if r.eku and "ServerAuth" not in r.eku and "AnyExtendedKeyUsage" not in r.eku:
            continue
        paths = build_paths(c, pool, anchors, when, max_paths=16)
        if any(not p256_ca_keys(p) for p in paths):
            out["owner:" + r.owner].append(c.cn)
            if c.org:
                out["org:" + c.org].append(c.cn)
    return out


def cloudflare_networks():
    """Cloudflare's published IPv4 ranges (vendored), to attribute affected sites to the CDN."""
    import ipaddress
    from importlib import resources
    text = resources.files("curvefall").joinpath("data/cloudflare-ips-v4.txt").read_text()
    return [ipaddress.ip_network(l.strip()) for l in text.splitlines() if l.strip() and not l.startswith("#")]


def on_networks(ip: str | None, nets) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(a in n for n in nets)


def bucket_of(rank: int) -> int:
    for b in BUCKETS:
        if rank <= b:
            return b
    return BUCKETS[-1]


def build_report(scan_dir: Path, ccadb_csv: Path, site_dir: Path, tranco_id: str = "unknown",
                 history: Path | None = None) -> dict:
    certs_der = load_certs(scan_dir)
    cert_cache: dict[str, Cert] = {}

    def cert(fp: str) -> Cert:
        c = cert_cache.get(fp)
        if c is None:
            c = cert_cache[fp] = Cert.from_der(certs_der[fp])
        return c

    anchors = Anchors(chrome_roots())
    ccadb = load_ccadb(ccadb_csv) if ccadb_csv.exists() else []
    ccadb_pool = Pool(r.cert for r in ccadb)
    owner_by_spki = {r.cert.spki: r.owner for r in ccadb}
    aia = AiaCache(scan_dir / "aia.jsonl")

    records: dict[str, dict] = {}
    with open(scan_dir / "scan.jsonl") as f:
        for line in f:
            r = json.loads(line)
            records[r["domain"]] = r

    culprit_is_issuer = 0
    cf_nets = cloudflare_networks()
    cloudflare = Counter()
    status = Counter()
    failures = Counter()
    groups = Counter()
    per_bucket = {b: Counter() for b in BUCKETS}
    cas: dict[str, dict] = {}
    issuers = Counter()
    affected_rows = []
    lookup: dict[str, dict] = defaultdict(dict)
    verdict_f = open(scan_dir / "verdicts.jsonl", "w")
    first_ts = last_ts = None

    for dom, r in sorted(records.items(), key=lambda kv: kv[1]["rank"]):
        rank = r["rank"]
        b = bucket_of(rank)
        ts = datetime.fromisoformat(r["ts"])
        first_ts = min(first_ts or ts, ts)
        last_ts = max(last_ts or ts, ts)
        per_bucket[b]["domains"] += 1
        if not r["ok"]:
            failures[r["error"] or "other"] += 1
            per_bucket[b]["unreachable"] += 1
            lookup[_shard(dom)][dom] = [rank, "unreachable", r["error"]]
            continue
        chain = [cert(fp) for fp in r["chain"]]
        fetched = offline_aia(aia, chain)
        v = judge(chain, r["host"], anchors, ts, aia=fetched, extra=ccadb_pool)
        status[v.status] += 1
        per_bucket[b][v.status] += 1
        rec = {"domain": dom, "rank": rank, "host": r["host"], **v.to_json(), "group": r.get("group")}
        if v.status != "ok":
            lookup[_shard(dom)][dom] = [rank, v.status]
            verdict_f.write(json.dumps(rec) + "\n")
            continue
        if r.get("group"):
            groups[r["group"]] += 1
        if on_networks(r.get("ip"), cf_nets):
            cloudflare["valid"] += 1
            cloudflare["x"] += v.x
        issuers[(v.issuer.cn if v.issuer else v.root.cn, v.issuer.kind if v.issuer else v.root.kind)] += 1
        alt_safe = None
        if v.x and r.get("alt", {}).get("ok") and r["alt"]["chain"]:
            alt_chain = [cert(fp) for fp in r["alt"]["chain"]]
            av = judge(alt_chain, r["host"], anchors, ts, aia=offline_aia(aia, alt_chain))
            alt_safe = av.status == "ok" and not av.x
            rec["alt_issuer"] = av.issuer.cn if av.issuer else None
        rec["alt_safe"] = alt_safe
        verdict_f.write(json.dumps(rec) + "\n")
        for k in ("x", "upper", "lower"):
            if getattr(v, k):
                per_bucket[b][k] += 1
        if v.x:
            c = v.culprit
            culprit_is_issuer += bool(v.issuer is not None and c.spki == v.issuer.spki)
            e = cas.setdefault(c.spki, {
                "cn": c.cn, "org": c.org, "spki": c.spki, "kind": c.kind,
                "owner": owner_by_spki.get(c.spki) or c.org,
                "is_root": anchors.is_anchor(c), "sites": 0, "lower": 0, "dual": 0,
                "top": [], "best_rank": rank})
            e["sites"] += 1
            e["lower"] += v.lower
            e["dual"] += bool(alt_safe)
            if len(e["top"]) < 8:
                e["top"].append(dom)
            affected_rows.append([rank, dom, r["host"], v.issuer.cn if v.issuer else "", c.cn, c.org,
                                  "yes" if v.lower else "no", "yes" if alt_safe else "no"])
            code = "affected"
        else:
            code = "upper" if v.upper else "safe"
        lookup[_shard(dom)][dom] = [rank, code, v.issuer.cn if v.issuer else None,
                                    v.culprit.cn if v.culprit else None, r["host"],
                                    bool(alt_safe), [c.kind for c in v.preferred]]
    verdict_f.close()

    when = last_ts or datetime.now(timezone.utc)
    alts = owner_alternatives(ccadb, anchors, when) if ccadb else {}
    for e in cas.values():
        # Most-used first: the intermediates this census actually saw issuing certificates.
        used = Counter({cn: n for (cn, _kind), n in issuers.items()})
        # Prefer intermediates seen issuing in this census: an organization name alone also
        # matches white-label sub-CAs (SSL.com's "3CX TLS Issuing RSA CA 2" has O=SSL Corporation).
        def rank_alts(names):
            names = sorted(set(names), key=lambda n: (-used[n], n))
            seen = [n for n in names if used[n]]
            return seen or names
        same_org = rank_alts(alts.get("org:" + e["org"], []))
        same_owner = rank_alts(alts.get("owner:" + e["owner"], []))
        e["alternatives"] = (same_org or same_owner)[:6]
        e["alternative_scope"] = "same organization" if same_org else ("same CCADB owner" if same_owner else "none")

    ok = status["ok"]
    x = sum(pb["x"] for pb in per_bucket.values())
    summary = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scan_window": [first_ts.isoformat() if first_ts else None, last_ts.isoformat() if last_ts else None],
        "deadline": DEADLINE,
        "tranco_id": tranco_id,
        "root_store": chrome_roots_version(),
        "roots": len(anchors.roots),
        "ccadb_intermediates": len(ccadb),
        "domains": len(records),
        "unreachable": dict(failures.most_common()),
        "status": dict(status.most_common()),
        "valid": ok,
        "x": x,
        "upper": sum(pb["upper"] for pb in per_bucket.values()),
        "lower": sum(pb["lower"] for pb in per_bucket.values()),
        "dual": sum(e["dual"] for e in cas.values()),
        "buckets": {str(k): dict(v) for k, v in per_bucket.items() if v["domains"]},
        "groups": dict(groups.most_common()),
        "cloudflare": dict(cloudflare),
        "culprit_is_issuer": culprit_is_issuer,
        "top_issuers": [{"cn": cn, "kind": kind, "sites": n} for (cn, kind), n in issuers.most_common(25)],
    }
    # Every domain lands in exactly one bucket; the denominators must add up.
    assert summary["domains"] == sum(failures.values()) + sum(status.values()), "denominators do not add up"
    assert summary["lower"] <= summary["x"] <= summary["upper"] <= summary["valid"]
    site_data = site_dir / "data"
    (site_data / "lookup").mkdir(parents=True, exist_ok=True)
    (site_data / "summary.json").write_text(json.dumps(summary, indent=1))
    ca_list = sorted(cas.values(), key=lambda e: -e["sites"])
    (site_data / "cas.json").write_text(json.dumps(ca_list, indent=1))
    with open(site_data / "affected.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rank", "domain", "host", "issuing_ca", "p256_ca", "p256_ca_org",
                    "no_alternative_in_ccadb", "server_has_non_p256_chain"])
        w.writerows(affected_rows)
    import gzip
    with open(scan_dir / "verdicts.jsonl", "rb") as src, gzip.open(site_data / "verdicts.jsonl.gz", "wb") as dst:
        dst.write(src.read())
    for shard, entries in lookup.items():
        (site_data / "lookup" / f"{shard}.json").write_text(json.dumps(entries, separators=(",", ":")))
    if history is not None:
        history.parent.mkdir(parents=True, exist_ok=True)
        append_history(history, summary, ca_list)
    return summary


def _shard(domain: str) -> str:
    return hashlib.sha1(domain.encode()).hexdigest()[:2]


def append_history(path: Path, summary: dict, ca_list: list[dict]) -> None:
    hist = json.loads(path.read_text()) if path.exists() else []
    day = summary["scan_window"][1][:10] if summary["scan_window"][1] else summary["generated"][:10]
    hist = [h for h in hist if h["date"] != day]
    hist.append({"date": day, "valid": summary["valid"], "x": summary["x"], "upper": summary["upper"],
                 "lower": summary["lower"], "domains": summary["domains"],
                 "top": [{"cn": c["cn"], "sites": c["sites"]} for c in ca_list[:8]]})
    hist.sort(key=lambda h: h["date"])
    path.write_text(json.dumps(hist, indent=1))
