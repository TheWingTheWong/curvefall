from datetime import timedelta

from curvefall.paths import Anchors, Pool, build_paths, judge

from factory import CA, NOW, issue, leaf, self_signed


def test_p384_root_over_p256_intermediate_is_affected():
    # The GTS Root R4 -> WE1 shape: a strong root does not save a P-256 issuing CA.
    root = CA("Root R4", "p384")
    inter = CA("WE1", "p256")
    r, i = self_signed(root), issue(inter, root)
    lf = leaf("example.com", inter, kind="rsa")
    v = judge([lf, i], "example.com", Anchors([r]), NOW)
    assert v.status == "ok" and v.x and v.upper and v.lower
    assert v.culprit.cn == "WE1" and v.issuer.cn == "WE1"


def test_p256_leaf_under_p384_chain_is_not_affected():
    root, inter = CA("R", "p384"), CA("I", "p384")
    r, i = self_signed(root), issue(inter, root)
    lf = leaf("example.com", inter, kind="p256")
    v = judge([lf, i], "example.com", Anchors([r]), NOW)
    assert v.status == "ok" and not v.x and not v.upper and not v.lower


def test_rsa_intermediate_under_p256_root_is_affected():
    root, inter = CA("ECC Root", "p256"), CA("RSA CA", "rsa")
    r, i = self_signed(root), issue(inter, root)
    lf = leaf("a.test", inter, kind="rsa")
    v = judge([lf, i], "a.test", Anchors([r]), NOW)
    assert v.x and v.culprit.cn == "ECC Root"


def _cross_signed_world():
    # Intermediate key I (P-384) has two certificates: one under a P-256 root, one under an RSA root.
    r256, rrsa, inter = CA("Root 256", "p256"), CA("Root RSA", "rsa"), CA("Inter", "p384")
    roots = Anchors([self_signed(r256), self_signed(rrsa)])
    i_under_256 = issue(inter, r256)
    i_under_rsa = issue(inter, rrsa)
    lf = leaf("site.test", inter)
    return roots, lf, i_under_256, i_under_rsa


def test_alternative_only_in_ccadb_gives_lower_false_x_true():
    roots, lf, i256, irsa = _cross_signed_world()
    v = judge([lf, i256], "site.test", roots, NOW, extra=Pool([irsa]))
    assert v.x and v.upper and not v.lower
    assert v.paths == 1 and v.paths_full == 2


def test_served_alternative_clears_x_but_not_upper():
    roots, lf, i256, irsa = _cross_signed_world()
    v = judge([lf, i256, irsa], "site.test", roots, NOW)
    assert not v.x and v.upper and not v.lower
    assert v.safe_path and v.safe_path[-1].cn == "Root RSA"


def test_aia_alternative_counts_for_chrome_model():
    roots, lf, i256, irsa = _cross_signed_world()
    v = judge([lf, i256], "site.test", roots, NOW, aia=[irsa])
    assert not v.x and v.upper


def test_expired_alternative_is_ignored():
    r256, rrsa, inter = CA("Root 256", "p256"), CA("Root RSA", "rsa"), CA("Inter", "p384")
    roots = Anchors([self_signed(r256), self_signed(rrsa)])
    i256 = issue(inter, r256)
    irsa_old = issue(inter, rrsa, start=NOW - timedelta(days=400), days=100)
    lf = leaf("site.test", inter)
    v = judge([lf, i256, irsa_old], "site.test", roots, NOW)
    assert v.x and v.paths == 1


def test_missing_intermediate_is_fetched_over_aia():
    root, inter = CA("R", "p384"), CA("I", "p256")
    r, i = self_signed(root), issue(inter, root)
    lf = leaf("x.test", inter, aia="http://ca.test/i.der")
    assert judge([lf], "x.test", Anchors([r]), NOW).status == "no_path"
    v = judge([lf], "x.test", Anchors([r]), NOW, aia=[i])
    assert v.status == "ok" and v.x


def test_cross_signed_copy_of_a_trusted_root_ends_the_path():
    # Server sends R4 cross-signed by an old root; Chrome stops at R4 because R4's key is trusted.
    old, r4, inter = CA("Old Root", "rsa"), CA("Root R4", "p384"), CA("I", "p384")
    anchors = Anchors([self_signed(old), self_signed(r4)])
    r4_by_old = issue(r4, old)
    i = issue(inter, r4)
    lf = leaf("y.test", inter)
    paths = build_paths(lf, Pool([i, r4_by_old]), anchors, NOW)
    assert [p[-1].cn for p in paths] == ["Root R4"]
    assert len(paths[0]) == 3


def test_mutual_cross_sign_loop_terminates_without_path():
    a, b = CA("A", "p256"), CA("B", "p384")
    ab, ba = issue(a, b), issue(b, a)
    lf = leaf("loop.test", a)
    root = CA("Unrelated", "rsa")
    v = judge([lf, ab, ba], "loop.test", Anchors([self_signed(root)]), NOW)
    assert v.status == "no_path"


def test_aki_mismatch_is_not_a_candidate():
    root, inter, impostor = CA("R", "p384"), CA("I", "p384"), CA("R", "p256")
    r = self_signed(root)
    i = issue(inter, root)
    fake = self_signed(impostor)  # same subject as the real root, different key
    lf = leaf("z.test", inter)
    paths = build_paths(lf, Pool([i, fake]), Anchors([r]), NOW)
    assert len(paths) == 1 and paths[0][-1].spki == r.spki


def test_name_and_expiry_statuses():
    root, inter = CA("R", "p384"), CA("I", "p384")
    r, i = self_signed(root), issue(inter, root)
    lf = leaf("good.test", inter)
    assert judge([lf, i], "www.good.test", Anchors([r]), NOW).status == "ok"
    assert judge([lf, i], "evil.test", Anchors([r]), NOW).status == "name_mismatch"
    old = leaf("good.test", inter, start=NOW - timedelta(days=200), days=90)
    assert judge([old, i], "good.test", Anchors([r]), NOW).status == "leaf_expired"


def test_non_ca_intermediate_is_rejected():
    root, inter = CA("R", "p384"), CA("I", "p384")
    r = self_signed(root)
    i_not_ca = issue(inter, root, ca=False)
    lf = leaf("n.test", inter)
    assert judge([lf, i_not_ca], "n.test", Anchors([r]), NOW).status == "no_path"


def test_bad_signature_is_rejected():
    root, inter = CA("R", "p384"), CA("I", "p384")
    r = self_signed(root)
    # Same names, but signed by a different key that claims to be R.
    forger = CA("R", "p384")
    i_forged = issue(inter, forger, aki_override=__import__("cryptography").x509.SubjectKeyIdentifier
                     .from_public_key(root.public).digest)
    lf = leaf("s.test", inter)
    assert judge([lf, i_forged], "s.test", Anchors([r]), NOW).status == "no_path"


def test_ip_literal_matches_ip_san_only():
    from datetime import timedelta
    import ipaddress
    import random
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from curvefall.pki import Cert
    from factory import _hash_for
    root = CA("R", "p384")
    sub = CA("ip", "p256")
    c = (x509.CertificateBuilder().subject_name(sub.subject).issuer_name(root.subject)
         .public_key(sub.public).serial_number(random.getrandbits(63) + 1)
         .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("dns.test"),
                                                     x509.IPAddress(ipaddress.ip_address("10.0.0.7"))]), critical=False)
         .sign(root.key, _hash_for(root.key)))
    cert = Cert.from_der(c.public_bytes(Encoding.DER))
    assert cert.matches_host("10.0.0.7") and cert.matches_host("dns.test")
    assert not cert.matches_host("10.0.0.8") and not cert.matches_host("7.0.0.10")
