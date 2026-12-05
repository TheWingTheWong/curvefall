"""End-to-end: real TLS handshakes against local `openssl s_server` instances."""

import asyncio
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from curvefall.check import check_one, parse_target
from curvefall.paths import Anchors

from factory import CA, issue, leaf, self_signed

OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="openssl binary not found")


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _write(tmp: Path, name: str, certs, key) -> tuple[Path, Path, Path]:
    cp, chp, kp = tmp / f"{name}.pem", tmp / f"{name}.chain.pem", tmp / f"{name}.key"
    pem = [c.cert.public_bytes(serialization.Encoding.PEM) for c in certs]
    cp.write_bytes(pem[0])
    chp.write_bytes(b"".join(pem[1:]))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return cp, kp, chp


def _leaf_with_key(host, issuer, kind):
    # factory.leaf hides the key; mint the subject CA object here so we keep it.
    sub = CA(host, kind)
    from factory import NOW, _hash_for
    import random
    from datetime import timedelta
    from cryptography import x509
    from curvefall.pki import Cert
    b = (x509.CertificateBuilder().subject_name(sub.subject).issuer_name(issuer.subject)
         .public_key(sub.public).serial_number(random.getrandbits(63) + 1)
         .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier(
             key_identifier=x509.SubjectKeyIdentifier.from_public_key(issuer.public).digest,
             authority_cert_issuer=None, authority_cert_serial_number=None), critical=False))
    der = b.sign(issuer.key, _hash_for(issuer.key)).public_bytes(serialization.Encoding.DER)
    return Cert.from_der(der), sub.key


@pytest.fixture
def server(tmp_path):
    procs = []

    def start(primary, secondary=None):
        port = _free_port()
        args = [OPENSSL, "s_server", "-quiet", "-accept", f"127.0.0.1:{port}", "-www",
                "-cert", str(primary[0]), "-key", str(primary[1]), "-cert_chain", str(primary[2])]
        if secondary:
            args += ["-dcert", str(secondary[0]), "-dkey", str(secondary[1]),
                     "-dcert_chain", str(secondary[2])]
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.05)
        return port

    yield start
    for p in procs:
        p.terminate()
        p.wait()


def _check(port, anchors):
    return asyncio.run(check_one("localhost", port, anchors, None, timeout=5, use_aia=False))


def test_p256_intermediate_is_affected(tmp_path, server):
    root, inter = CA("Test Root P384", "p384"), CA("Test Issuing P256", "p256")
    lf, lkey = _leaf_with_key("localhost", inter, "p256")
    port = server(_write(tmp_path, "ec", [lf, issue(inter, root)], lkey))
    r = _check(port, Anchors([self_signed(root)]))
    assert r["verdict"] == "affected"
    assert r["p256_ca"]["cn"] == "Test Issuing P256"
    assert [c["kind"] for c in r["preferred_path"]] == ["p256", "p256", "p384"]


def test_p384_chain_is_safe(tmp_path, server):
    root, inter = CA("Root", "p384"), CA("Issuing P384", "p384")
    lf, lkey = _leaf_with_key("localhost", inter, "p256")
    port = server(_write(tmp_path, "ec", [lf, issue(inter, root)], lkey))
    assert _check(port, Anchors([self_signed(root)]))["verdict"] == "safe"


def test_dual_certificate_server_reports_its_rsa_chain(tmp_path, server):
    # Like Cloudflare: ECDSA leaf under a P-256 CA (served to Chrome), plus an RSA chain.
    ecroot, ecint = CA("EC Root", "p384"), CA("EC Issuing", "p256")
    rsaroot, rsaint = CA("RSA Root", "rsa"), CA("RSA Issuing", "rsa")
    eleaf, ekey = _leaf_with_key("localhost", ecint, "p256")
    rleaf, rkey = _leaf_with_key("localhost", rsaint, "rsa")
    port = server(_write(tmp_path, "rsa", [rleaf, issue(rsaint, rsaroot)], rkey),
                  _write(tmp_path, "ec", [eleaf, issue(ecint, ecroot)], ekey))
    r = _check(port, Anchors([self_signed(ecroot), self_signed(rsaroot)]))
    assert r["verdict"] == "affected"          # Chrome offers ECDSA P-256 first and gets the EC chain
    assert "RSA Issuing" in r["server_alternative"]


def test_unknown_root_is_untrusted_today(tmp_path, server):
    root, inter = CA("Private Root", "p256"), CA("Private Issuing", "p256")
    lf, lkey = _leaf_with_key("localhost", inter, "p256")
    port = server(_write(tmp_path, "ec", [lf, issue(inter, root)], lkey))
    assert _check(port, Anchors([self_signed(CA("Other", "p384"))]))["verdict"] == "untrusted-today"


def test_connection_refused_is_an_error():
    r = _check(_free_port(), Anchors([]))
    assert r["verdict"] == "error" and r["error"] == "refused"


def test_parse_target():
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("https://example.com/path") == ("example.com", 443)
    assert parse_target("mail.example.com:8443") == ("mail.example.com", 8443)
    assert parse_target("[::1]:4443") == ("::1", 4443)
