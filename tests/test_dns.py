import struct

import pytest

from curvefall.dns import DnsError, build_query, parse_response


def _answer(qid, rcode=0, addrs=(), cname=False):
    q = build_query("www.example.com", qid)[12:]
    an = b""
    count = 0
    if cname:
        # www.example.com CNAME -> pointer to offset 12, then A records for the target
        target = b"\x03cdn\xc0\x10"
        an += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
        count += 1
    for a in addrs:
        an += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(int(x) for x in a.split("."))
        count += 1
    header = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, count, 0, 0)
    return header + q + an


def test_query_layout():
    q = build_query("example.com", 0x1234)
    assert q[:2] == b"\x12\x34" and q[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"


def test_parse_a_records_after_cname():
    rcode, addrs = parse_response(_answer(7, addrs=["93.184.216.34", "1.2.3.4"], cname=True), 7)
    assert rcode == 0 and addrs == ["93.184.216.34", "1.2.3.4"]


def test_nxdomain_rcode():
    assert parse_response(_answer(9, rcode=3), 9) == (3, [])


def test_id_mismatch_rejected():
    with pytest.raises(DnsError):
        parse_response(_answer(1, addrs=["1.1.1.1"]), 2)
