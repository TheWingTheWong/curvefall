"""Print the README's results tables from site/data (so the README never drifts from the data)."""

import json
from pathlib import Path

d = Path("site/data")
s = json.loads((d / "summary.json").read_text())
cas = json.loads((d / "cas.json").read_text())
f = lambda n: f"{n:,}"  # noqa: E731
p = lambda a, b: f"{100 * a / b:.1f}%"  # noqa: E731
unreach = sum(s["unreachable"].values())
untrusted = sum(v for k, v in s["status"].items() if k != "ok")
print("| Outcome | Sites | Share |\n|---|---:|---:|")
print(f"| Tranco top domains scanned | {f(s['domains'])} | |")
print(f"| No TLS on 443 from here ({', '.join(f'{k} {f(v)}' for k, v in s['unreachable'].items())}) | {f(unreach)} | {p(unreach, s['domains'])} |")
print(f"| Already untrusted today ({', '.join(f'{k.replace(chr(95), chr(32))} {f(v)}' for k, v in s['status'].items() if k != 'ok')}) | {f(untrusted)} | {p(untrusted, s['domains'])} |")
print(f"| **Valid chain to the Chrome Root Store today** (the denominator) | **{f(s['valid'])}** | |")
print(f"| **Every path runs through a P-256 CA key (affected)** | **{f(s['x'])}** | **{p(s['x'], s['valid'])}** |")
print(f"| ... of which served from Cloudflare IPs | {f(s['cloudflare']['x'])} | {p(s['cloudflare']['x'], s['x'])} of affected |")
print(f"| ... of which the server also holds a non-P-256 chain | {f(s['dual'])} | {p(s['dual'], s['x'])} of affected |")
print(f"| Lower bound (no alternative even among CCADB intermediates) | {f(s['lower'])} | {p(s['lower'], s['valid'])} |")
print(f"| Upper bound (at least one path through P-256) | {f(s['upper'])} | {p(s['upper'], s['valid'])} |")
print()
labels = {"1000": "Top 1,000", "10000": "1,001 to 10,000", "100000": "10,001 to 100,000"}
print("| Tranco rank | Valid | Affected | Share |\n|---|---:|---:|---:|")
for k, b in s["buckets"].items():
    print(f"| {labels.get(k, k)} | {f(b['ok'])} | {f(b.get('x', 0))} | {p(b.get('x', 0), b['ok'])} |")
print()
print("| P-256 CA key (nearest the leaf) | Organization | Affected sites | Share of affected | Server has a non-P-256 chain |\n|---|---|---:|---:|---:|")
for c in cas[:8]:
    print(f"| {c['cn']}{' (root)' if c['is_root'] else ''} | {c['org']} | {f(c['sites'])} | {p(c['sites'], s['x'])} | {f(c['dual'])} |")
rest = cas[8:]
if rest:
    print(f"| {len(rest)} more CA keys | | {f(sum(c['sites'] for c in rest))} | {p(sum(c['sites'] for c in rest), s['x'])} | {f(sum(c['dual'] for c in rest))} |")
print()
g = s["groups"]
tot = sum(g.values())
pq = sum(v for k, v in g.items() if "MLKEM" in k)
print(f"Key exchange: {p(pq, tot)} of valid handshakes negotiated the hybrid X25519MLKEM768 when it was offered first; the other {p(tot - pq, tot)} used classical ECDH only.")
