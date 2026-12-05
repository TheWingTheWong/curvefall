"""Path building and the P-256 verdict.

Chrome does not validate "the chain the server sent". It builds paths: from the
leaf, through any certificate it has whose subject matches the issuer and whose
key verifies the signature, until it reaches a key in the Chrome Root Store. It
backtracks when a path fails and it can fetch missing issuers over AIA. So the
question "will this site break on 2027-03-15" is a question about the *set* of
paths, which is what this module computes.

Three verdicts, nested by construction (lower implies x implies upper):

- ``x``: every valid path built from the served certificates plus AIA-fetched
  issuers contains a CA certificate with a P-256 key. This is the Chrome model.
- ``upper``: at least one such path contains a P-256 CA key (the site breaks if
  Chrome happens to pick that path and does not retry).
- ``lower``: every valid path contains a P-256 CA key even when the builder may
  also use every intermediate disclosed to CCADB (no alternative exists anywhere
  in the WebPKI).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from .pki import Cert

MAX_DEPTH = 8
MAX_PATHS = 256


class Pool:
    """Certificates indexed by subject, de-duplicated by fingerprint, insertion-ordered."""

    def __init__(self, certs: Iterable[Cert] = ()):
        self.by_subject: dict[bytes, list[Cert]] = defaultdict(list)
        self._fps: set[str] = set()
        for c in certs:
            self.add(c)

    def add(self, c: Cert) -> None:
        if c.fp not in self._fps:
            self._fps.add(c.fp)
            self.by_subject[c.subject].append(c)

    def extend(self, certs: Iterable[Cert]) -> "Pool":
        for c in certs:
            self.add(c)
        return self

    def copy(self) -> "Pool":
        p = Pool()
        for lst in self.by_subject.values():
            p.extend(lst)
        return p

    def __len__(self) -> int:
        return len(self._fps)

    def __iter__(self):
        for lst in self.by_subject.values():
            yield from lst


class Anchors:
    """Trust anchors. A certificate is an anchor if its (subject, key) is in the root store,
    which is how Chrome treats a cross-signed copy of a root it already trusts."""

    def __init__(self, roots: Iterable[Cert]):
        self.roots = list(roots)
        self.by_subject: dict[bytes, list[Cert]] = defaultdict(list)
        self.ids: set[tuple[bytes, str]] = set()
        for r in self.roots:
            self.by_subject[r.subject].append(r)
            self.ids.add((r.subject, r.spki))

    def is_anchor(self, c: Cert) -> bool:
        return (c.subject, c.spki) in self.ids

    def anchor_for(self, c: Cert) -> Cert:
        for r in self.by_subject[c.subject]:
            if r.spki == c.spki:
                return r
        raise KeyError(c.subject_str)


_sig_cache: dict[tuple[str, str], bool] = {}


def signed_by(child: Cert, issuer: Cert) -> bool:
    key = (child.fp, issuer.fp)
    hit = _sig_cache.get(key)
    if hit is None:
        try:
            child.cert.verify_directly_issued_by(issuer.cert)
            hit = True
        except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
            hit = False
        _sig_cache[key] = hit
    return hit


def build_paths(leaf: Cert, pool: Pool, anchors: Anchors, when: datetime,
                max_paths: int = MAX_PATHS) -> list[list[Cert]]:
    """All valid paths leaf -> anchor. Each path ends with the root-store certificate.

    Rules: issuer name match, AKI/SKI agreement when both are present, signature
    verifies, every CA certificate valid at ``when``, non-anchor CAs must be CA
    certificates, no key repeated on a path, at most MAX_DEPTH certificates.
    """
    paths: list[list[Cert]] = []
    seen_paths: set[tuple[str, ...]] = set()

    def candidates(node: Cert) -> list[Cert]:
        seen: set[str] = set()
        out: list[Cert] = []
        for c in [*pool.by_subject.get(node.issuer, ()), *anchors.by_subject.get(node.issuer, ())]:
            if c.fp in seen:
                continue
            seen.add(c.fp)
            out.append(c)
        return out

    def dfs(node: Cert, path: list[Cert], keys: set[str]) -> None:
        if len(paths) >= max_paths:
            return
        if len(path) > 1 and anchors.is_anchor(node):
            # Reached a trusted key: the path ends at the root-store certificate.
            # A cross-signed copy of a root and the root itself give the same key path.
            ident = tuple(c.spki for c in path)
            if ident not in seen_paths:
                seen_paths.add(ident)
                paths.append(path[:-1] + [anchors.anchor_for(node)])
            return
        if len(path) >= MAX_DEPTH:
            return
        for cand in candidates(node):
            if cand.spki in keys:
                continue
            if node.aki and cand.ski and node.aki != cand.ski:
                continue
            is_anchor = anchors.is_anchor(cand)
            if not is_anchor:
                if not cand.is_ca or not cand.valid_at(when):
                    continue
            if not signed_by(node, cand):
                continue
            keys.add(cand.spki)
            path.append(cand)
            dfs(cand, path, keys)
            path.pop()
            keys.discard(cand.spki)

    dfs(leaf, [leaf], {leaf.spki})
    return paths


def p256_ca_keys(path: list[Cert]) -> list[Cert]:
    """CA certificates on the path (everything above the leaf) whose key is P-256."""
    return [c for c in path[1:] if c.is_p256]


@dataclass
class Verdict:
    status: str                      # ok | no_path | leaf_expired | name_mismatch | no_chain
    x: bool = False
    upper: bool = False
    lower: bool = False
    paths: int = 0
    paths_full: int = 0
    culprit: Cert | None = None      # P-256 CA cert nearest the leaf on the preferred path
    issuer: Cert | None = None       # direct issuer of the leaf on the preferred path
    root: Cert | None = None
    safe_path: list[Cert] = field(default_factory=list)   # a non-P-256 path, if any
    preferred: list[Cert] = field(default_factory=list)

    def to_json(self) -> dict:
        def brief(c: Cert | None):
            if c is None:
                return None
            return {"cn": c.cn, "org": c.org, "spki": c.spki[:16], "kind": c.kind}
        return {
            "status": self.status, "x": self.x, "upper": self.upper, "lower": self.lower,
            "paths": self.paths, "paths_full": self.paths_full,
            "culprit": brief(self.culprit), "issuer": brief(self.issuer), "root": brief(self.root),
            "chain_kinds": [c.kind for c in self.preferred],
            "safe_path": [c.cn for c in self.safe_path],
        }


def judge(chain: list[Cert], host: str, anchors: Anchors, when: datetime,
          aia: Iterable[Cert] = (), extra: Pool | None = None) -> Verdict:
    """Apply the 2027-03-15 rule to one served chain.

    ``chain`` is the served chain, leaf first. ``aia`` are issuers fetched from
    AIA URLs. ``extra`` is the CCADB pool used only for the lower bound.
    """
    if not chain:
        return Verdict("no_chain")
    leaf = chain[0]
    if not leaf.valid_at(when):
        return Verdict("leaf_expired")
    if host and not leaf.matches_host(host):
        return Verdict("name_mismatch")
    pool = Pool(chain[1:]).extend(aia)
    paths = build_paths(leaf, pool, anchors, when)
    if not paths:
        return Verdict("no_path")
    flags = [bool(p256_ca_keys(p)) for p in paths]
    v = Verdict("ok", x=all(flags), upper=any(flags), paths=len(paths))
    v.preferred = paths[0]
    v.issuer = paths[0][1] if len(paths[0]) > 1 else None
    v.root = paths[0][-1]
    hits = p256_ca_keys(paths[0])
    v.culprit = hits[0] if hits else None
    safe = [p for p, f in zip(paths, flags) if not f]
    if safe:
        v.safe_path = safe[0]
    if v.x and v.culprit is None:
        # Preferred path is clean only if x is false; keep the invariant explicit.
        raise AssertionError("x verdict without a P-256 key on the preferred path")
    if not v.x:
        v.lower = False
        v.paths_full = v.paths
    else:
        full = pool.copy().extend(extra) if extra is not None else pool
        full_paths = build_paths(leaf, full, anchors, when)
        v.paths_full = len(full_paths)
        v.lower = all(bool(p256_ca_keys(p)) for p in full_paths)
    return v
