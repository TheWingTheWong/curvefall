"""Build tiny synthetic PKIs for tests: roots, intermediates, cross-signs, leaves."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from curvefall.pki import Cert

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
_RSA_CACHE: list = []


def new_key(kind: str):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "rsa":
        if len(_RSA_CACHE) < 4:
            _RSA_CACHE.append(rsa.generate_private_key(public_exponent=65537, key_size=2048))
            return _RSA_CACHE[-1]
        # Distinct keys matter for SPKI identity; reuse would collapse CAs. Generate fresh.
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(kind)


def _hash_for(key):
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp384r1":
        return hashes.SHA384()
    return hashes.SHA256()


class CA:
    def __init__(self, name: str, kind: str, key=None):
        self.name = name
        self.kind = kind
        self.key = key or new_key(kind)
        self.subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name),
                                  x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test")])

    @property
    def public(self):
        return self.key.public_key()


def issue(subject: CA, issuer: CA, *, ca: bool = True, start: datetime | None = None,
          days: int = 3650, aia: str | None = None, ski: bool = True,
          aki_override: bytes | None = None, serial: int | None = None) -> Cert:
    start = start or (NOW - timedelta(days=30))
    b = (x509.CertificateBuilder()
         .subject_name(subject.subject).issuer_name(issuer.subject)
         .public_key(subject.public)
         .serial_number(serial or random.getrandbits(64) + 1)
         .not_valid_before(start).not_valid_after(start + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ski:
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(subject.public), critical=False)
        aki = x509.AuthorityKeyIdentifier(
            key_identifier=aki_override or x509.SubjectKeyIdentifier.from_public_key(issuer.public).digest,
            authority_cert_issuer=None, authority_cert_serial_number=None)
        b = b.add_extension(aki, critical=False)
    if aia:
        b = b.add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(x509.AuthorityInformationAccessOID.CA_ISSUERS,
                                   x509.UniformResourceIdentifier(aia))]), critical=False)
    return Cert.from_der(b.sign(issuer.key, _hash_for(issuer.key)).public_bytes(Encoding.DER))


def self_signed(ca: CA, **kw) -> Cert:
    return issue(ca, ca, **kw)


def leaf(host: str, issuer: CA, kind: str = "p256", days: int = 90,
         start: datetime | None = None, aia: str | None = None) -> Cert:
    sub = CA(host, kind)
    start = start or (NOW - timedelta(days=10))
    b = (x509.CertificateBuilder().subject_name(sub.subject).issuer_name(issuer.subject)
         .public_key(sub.public).serial_number(random.getrandbits(64) + 1)
         .not_valid_before(start).not_valid_after(start + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(host), x509.DNSName("www." + host)]),
                        critical=False)
         .add_extension(x509.AuthorityKeyIdentifier(
             key_identifier=x509.SubjectKeyIdentifier.from_public_key(issuer.public).digest,
             authority_cert_issuer=None, authority_cert_serial_number=None), critical=False))
    if aia:
        b = b.add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(x509.AuthorityInformationAccessOID.CA_ISSUERS,
                                   x509.UniformResourceIdentifier(aia))]), critical=False)
    return Cert.from_der(b.sign(issuer.key, _hash_for(issuer.key)).public_bytes(Encoding.DER))
