"""Randomized checks of the path builder against an independent brute-force oracle.

Each world is an abstract graph of CA keys and certificate edges (child key
certified by issuer key, some expired). We mint real certificates for it, run
:func:`judge`, and compare with a naive enumeration over the abstract graph.
"""

import random
from datetime import timedelta

import pytest

from curvefall.paths import Anchors, Pool, judge

from factory import CA, NOW, issue, leaf, self_signed

KINDS = ["p256", "p384", "p256", "p384", "rsa"]


def make_world(seed: int):
    rng = random.Random(seed)
    n = rng.randint(4, 8)
    cas = [CA(f"CA{i}", rng.choice(KINDS[:-1] if i % 4 else KINDS)) for i in range(n)]
    n_roots = rng.randint(1, 2)
    roots = list(range(n_roots))
    edges = {}  # (child, issuer) -> (cert, expired)
    for child in range(n_roots, n):
        for issuer in rng.sample(range(n), rng.randint(1, min(3, n - 1))):
            if issuer == child:
                continue
            expired = rng.random() < 0.15
            start = NOW - timedelta(days=400) if expired else NOW - timedelta(days=30)
            days = 100 if expired else 3650
            edges[(child, issuer)] = (issue(cas[child], cas[issuer], start=start, days=days), expired)
    # occasionally cross-sign a root by another root (anchor copies)
    if n_roots == 2 and rng.random() < 0.5:
        edges[(1, 0)] = (issue(cas[1], cas[0]), False)
    leaf_issuer = rng.randrange(n_roots, n) if n > n_roots else 0
    lf = leaf("w.test", cas[leaf_issuer])
    keys = list(edges)
    rng.shuffle(keys)
    a, b = sorted(rng.sample(range(len(keys) + 1), 2)) if len(keys) >= 1 else (0, 0)
    served, aia, extra = keys[:a], keys[a:b], keys[b:]
    return rng, cas, roots, edges, leaf_issuer, lf, served, aia, extra


def oracle(cas, roots, edges, available, leaf_issuer):
    """Naive DFS over key indices. Returns a list of key-paths (excluding the leaf)."""
    usable = {(c, i) for (c, i) in available if not edges[(c, i)][1]}
    out = set()

    def dfs(node, path):
        if node in roots:
            out.add(tuple(path))
            return
        if len(path) >= 7:
            return
        for (c, i) in usable:
            if c == node and i not in path:
                dfs(i, path + [i])

    dfs(leaf_issuer, [leaf_issuer])
    return [list(p) for p in out]


@pytest.mark.parametrize("seed", range(40))
def test_matches_bruteforce_oracle(seed):
    rng, cas, roots, edges, li, lf, served, aia, extra = make_world(seed)
    anchors = Anchors([self_signed(cas[r]) for r in roots])
    certs = {k: edges[k][0] for k in edges}
    v = judge([lf] + [certs[k] for k in served], "w.test", anchors, NOW,
              aia=[certs[k] for k in aia], extra=Pool(certs[k] for k in extra))
    chrome_paths = oracle(cas, roots, edges, served + aia, li)
    full_paths = oracle(cas, roots, edges, served + aia + extra, li)
    has256 = lambda p: any(cas[k].kind == "p256" for k in p)  # noqa: E731
    if not chrome_paths:
        assert v.status == "no_path"
        return
    assert v.status == "ok"
    assert v.paths == len(chrome_paths)
    assert v.x == all(has256(p) for p in chrome_paths)
    assert v.upper == any(has256(p) for p in chrome_paths)
    if v.x:
        assert v.lower == all(has256(p) for p in full_paths)
    # Nesting holds by construction.
    assert (not v.lower or v.x) and (not v.x or v.upper)


@pytest.mark.parametrize("seed", range(40, 60))
def test_order_invariance_and_monotonicity(seed):
    rng, cas, roots, edges, li, lf, served, aia, extra = make_world(seed)
    anchors = Anchors([self_signed(cas[r]) for r in roots])
    certs = {k: edges[k][0] for k in edges}
    chain = [certs[k] for k in served]
    base = judge([lf] + chain, "w.test", anchors, NOW)
    shuffled = chain[:]
    rng.shuffle(shuffled)
    other = judge([lf] + shuffled, "w.test", anchors, NOW)
    assert (base.status, base.x, base.upper, base.paths) == (other.status, other.x, other.upper, other.paths)
    # Adding certificates can only add paths: x can only go True -> False, upper only False -> True.
    more = judge([lf] + chain + [certs[k] for k in aia + extra], "w.test", anchors, NOW)
    if base.status == "ok":
        assert more.status == "ok"
        assert more.paths >= base.paths
        assert not (more.x and not base.x)
        assert not (base.upper and not more.upper)
