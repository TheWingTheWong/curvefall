"""`curvefall check`: the verdict for live endpoints, with the path that decides it.

Exit status: 0 every endpoint is safe, 2 at least one is affected, 1 a check failed.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .aia import AiaCache
from .paths import Anchors, Pool, judge
from .pki import Cert, chrome_roots, load_ccadb
from .probe import handshake
from .report import DEADLINE
from .scan import make_contexts


def parse_target(t: str) -> tuple[str, int]:
    t = t.strip()
    for prefix in ("https://", "http://"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    t = t.split("/", 1)[0]
    if t.startswith("["):  # [v6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else 443
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, 443


def _chain_line(path: list[Cert]) -> str:
    return " <- ".join(f"{c.cn} [{c.kind}]" for c in path)


async def check_one(host: str, port: int, anchors: Anchors, extra: Pool | None,
                    timeout: float, use_aia: bool) -> dict:
    ctx, alts, _ = make_contexts()
    hs = await handshake(host, port, ctx=ctx, timeout=timeout)
    out: dict = {"target": f"{host}:{port}", "ok": hs.ok}
    if not hs.ok:
        out.update(verdict="error", error=hs.error, detail=hs.detail)
        return out
    chain = [Cert.from_der(d) for d in hs.chain]
    fetched = await asyncio.to_thread(AiaCache(None).resolve, chain) if use_aia else []
    now = datetime.now(timezone.utc)
    v = judge(chain, host, anchors, now, aia=fetched, extra=extra)
    out.update(status=v.status, served=[{"cn": c.cn, "kind": c.kind, "spki": c.spki} for c in chain],
               group=hs.group, version=hs.version)
    if v.status != "ok":
        out["verdict"] = "untrusted-today"
        return out
    out.update(verdict="affected" if v.x else ("at-risk" if v.upper else "safe"),
               paths=v.paths, all_paths_p256=v.x, some_path_p256=v.upper,
               no_alternative_in_ccadb=v.lower if extra is not None else None,
               preferred_path=[{"cn": c.cn, "kind": c.kind} for c in v.preferred],
               p256_ca=({"cn": v.culprit.cn, "org": v.culprit.org, "spki": v.culprit.spki}
                        if v.culprit else None),
               safe_path=[c.cn for c in v.safe_path])
    if v.x:
        for actx in alts:
            alt = await handshake(host, port, ctx=actx, timeout=timeout)
            if alt.ok:
                ac = [Cert.from_der(d) for d in alt.chain]
                av = judge(ac, host, anchors, now, aia=AiaCache(None).resolve(ac) if use_aia else [])
                if av.status == "ok" and not av.x:
                    out["server_alternative"] = _chain_line(av.preferred)
                break
    out["_paths"] = v  # for the text renderer; stripped from JSON
    return out


def render(r: dict) -> str:
    lines = []
    head = f"{r['target']:<32} "
    verdict = r["verdict"]
    if verdict == "error":
        return head + f"ERROR   {r['error']}: {r['detail']}"
    if verdict == "untrusted-today":
        return head + f"UNTRUSTED TODAY ({r['status']}); the {DEADLINE} rule is moot"
    v = r["_paths"]
    label = {"affected": "AFFECTED", "at-risk": "AT RISK", "safe": "SAFE"}[verdict]
    lines.append(head + label)
    lines.append(f"  path Chrome builds: {_chain_line(v.preferred)}")
    if verdict == "affected":
        c = v.culprit
        lines.append(f"  P-256 CA key:       {c.cn} ({c.org}), SPKI sha256 {c.spki[:16]}...")
        which = "the only path Chrome can build contains" if v.paths == 1 else \
            f"all {v.paths} paths Chrome can build contain"
        lines.append(f"  {which} a P-256 CA key;"
                     f" from {DEADLINE} Chrome shows a full-page warning.")
        if r.get("no_alternative_in_ccadb") is False:
            lines.append("  a cross-signed alternative exists in CCADB but the server does not send it;"
                         " serving it would fix this.")
        if r.get("server_alternative"):
            lines.append(f"  this server also holds a chain without P-256 CAs: {r['server_alternative']}")
            lines.append("  fix: stop serving the ECDSA certificate (Chrome prefers it), or reissue it from a"
                         " non-P-256 intermediate.")
        else:
            lines.append("  fix: get a certificate issued by a CA whose key is not P-256"
                         " (RSA or P-384 intermediate and root).")
    elif verdict == "at-risk":
        lines.append(f"  {v.paths} path(s); at least one avoids P-256 ({' <- '.join(c.cn for c in v.safe_path)}),"
                     " but the preferred one does not. Send the safe intermediate to be sure.")
    return "\n".join(lines)


def run_check(targets: list[str], as_json: bool = False, ccadb: Path | None = None,
              timeout: float = 10.0, use_aia: bool = True) -> int:
    anchors = Anchors(chrome_roots())
    extra = Pool(r.cert for r in load_ccadb(ccadb)) if ccadb else None

    async def main():
        return await asyncio.gather(*(check_one(h, p, anchors, extra, timeout, use_aia)
                                      for h, p in map(parse_target, targets)))

    results = asyncio.run(main())
    for r in results:
        if as_json:
            r = {k: v for k, v in r.items() if not k.startswith("_")}
            print(json.dumps(r))
        else:
            print(render(r))
    if any(r["verdict"] == "affected" for r in results):
        return 2
    if any(r["verdict"] in ("error", "untrusted-today") for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run_check(sys.argv[1:]))
