"""Real chains frozen from the census, with hand-checked verdicts.

Each fixture holds the served chain, the AIA-fetched issuers and the scan time,
so the engine sees exactly what it saw during the census. The expected verdicts
were checked by reading every path's key types (see experiments/make_fixtures.py).
"""

import json
from datetime import datetime
from pathlib import Path

import pytest

from curvefall.paths import Anchors, judge
from curvefall.pki import Cert, chrome_roots, unb64

FIX = Path(__file__).parent / "fixtures" / "real_chains.json"
CASES = json.loads(FIX.read_text()) if FIX.exists() else []
ANCHORS = Anchors(chrome_roots())


@pytest.mark.parametrize("case", CASES, ids=[c["domain"] for c in CASES])
def test_real_chain_verdict(case):
    chain = [Cert.from_der(unb64(s)) for s in case["chain"]]
    aia = [Cert.from_der(unb64(s)) for s in case["aia"]]
    v = judge(chain, case["host"], ANCHORS, datetime.fromisoformat(case["ts"]), aia=aia)
    assert v.status == "ok"
    assert v.x == case["expect"]["x"]
    assert v.upper == case["expect"]["upper"]
    assert v.paths == case["expect"]["paths"]
    assert (v.culprit.cn if v.culprit else None) == case["expect"]["p256_ca"]


def test_fixture_set_covers_the_interesting_shapes():
    tags = {c["tag"] for c in CASES}
    assert {"affected", "safe"} <= tags
    assert len(CASES) >= 25
