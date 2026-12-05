"""Certificates as the rule sees them: who issued them and what kind of key they hold.

Everything is keyed by the SubjectPublicKeyInfo. Chrome's rule is about *CA keys*:
one P-256 key can sit in several certificates (an intermediate and its
cross-signed twin, a root and its cross-sign), and all of them are affected.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from importlib import resources
from pathlib import Path

import warnings

from cryptography import x509

warnings.filterwarnings("ignore", message="Parsed a serial number")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

P256 = "p256"

_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def key_kind(key) -> str:
    """Short, stable label for a public key: p256, p384, p521, rsa2048, ed25519..."""
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"secp256r1": "p256", "secp384r1": "p384", "secp521r1": "p521"}.get(
            key.curve.name, key.curve.name)
    if isinstance(key, rsa.RSAPublicKey):
        return f"rsa{key.key_size}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa"
    return type(key).__name__.lower()


@dataclass(eq=False)
class Cert:
    der: bytes
    cert: x509.Certificate = field(repr=False)

    @classmethod
    def from_der(cls, der: bytes) -> "Cert":
        return cls(der=der, cert=x509.load_der_x509_certificate(der))

    @classmethod
    def from_pem(cls, pem: bytes) -> "Cert":
        c = x509.load_pem_x509_certificate(pem)
        return cls(der=c.public_bytes(serialization.Encoding.DER), cert=c)

    @cached_property
    def fp(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @cached_property
    def spki_der(self) -> bytes:
        return self.cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    @cached_property
    def spki(self) -> str:
        """SHA-256 of the SubjectPublicKeyInfo, hex. The identity of a CA *key*."""
        return hashlib.sha256(self.spki_der).hexdigest()

    @cached_property
    def kind(self) -> str:
        return key_kind(self.cert.public_key())

    @property
    def is_p256(self) -> bool:
        return self.kind == P256

    @cached_property
    def subject(self) -> bytes:
        return self.cert.subject.public_bytes()

    @cached_property
    def issuer(self) -> bytes:
        return self.cert.issuer.public_bytes()

    @cached_property
    def subject_str(self) -> str:
        return self.cert.subject.rfc4514_string()

    @cached_property
    def issuer_str(self) -> str:
        return self.cert.issuer.rfc4514_string()

    @cached_property
    def cn(self) -> str:
        attrs = self.cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if attrs:
            return str(attrs[0].value)
        return self.subject_str

    @cached_property
    def org(self) -> str:
        attrs = self.cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        return str(attrs[0].value) if attrs else ""

    def _ext(self, oid):
        try:
            return self.cert.extensions.get_extension_for_oid(oid).value
        except (x509.ExtensionNotFound, ValueError):
            return None

    @cached_property
    def ski(self) -> bytes | None:
        v = self._ext(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        return v.digest if v is not None else None

    @cached_property
    def aki(self) -> bytes | None:
        v = self._ext(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        return v.key_identifier if v is not None else None

    @cached_property
    def is_ca(self) -> bool:
        v = self._ext(ExtensionOID.BASIC_CONSTRAINTS)
        return bool(v is not None and v.ca)

    @cached_property
    def aia_issuers(self) -> list[str]:
        v = self._ext(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        if v is None:
            return []
        out = []
        for d in v:
            if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS and isinstance(
                    d.access_location, x509.UniformResourceIdentifier):
                url = d.access_location.value
                if url.startswith("http://") or url.startswith("https://"):
                    out.append(url)
        return out

    @cached_property
    def not_before(self) -> datetime:
        return self.cert.not_valid_before_utc

    @cached_property
    def not_after(self) -> datetime:
        return self.cert.not_valid_after_utc

    def valid_at(self, when: datetime) -> bool:
        return self.not_before <= when <= self.not_after

    @cached_property
    def dns_names(self) -> list[str]:
        v = self._ext(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        if v is None:
            return []
        return [n.lower() for n in v.get_values_for_type(x509.DNSName)]

    @cached_property
    def ip_addresses(self) -> list[str]:
        v = self._ext(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        if v is None:
            return []
        return [str(a) for a in v.get_values_for_type(x509.IPAddress)]

    def matches_host(self, host: str) -> bool:
        """DNS names for names; IP SANs (exact) for IP literals, as browsers do."""
        import ipaddress
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return any(host_matches(pat, host) for pat in self.dns_names)
        return any(ipaddress.ip_address(a) == ip for a in self.ip_addresses)


def host_matches(pattern: str, host: str) -> bool:
    """RFC 6125 matching as browsers do it: exact, or one left-most '*' label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        if host.endswith(suffix):
            head = host[: -len(suffix)]
            return bool(head) and "." not in head
    return False


def load_pem_bundle(data: bytes) -> list[Cert]:
    return [Cert.from_pem(m.group(0)) for m in _PEM_RE.finditer(data)]


def chrome_roots() -> list[Cert]:
    """The Chrome Root Store, vendored from chromium at the commit in root_store.version."""
    data = resources.files("curvefall").joinpath("data/root_store.certs").read_bytes()
    return load_pem_bundle(data)


def chrome_roots_version() -> str:
    try:
        return resources.files("curvefall").joinpath("data/root_store.version").read_text().strip()
    except FileNotFoundError:
        return "unknown"


@dataclass
class CcadbRecord:
    owner: str
    name: str
    eku: str
    cert: Cert


def load_ccadb(path: Path) -> list[CcadbRecord]:
    """CCADB 'PublicAllIntermediateCertsWithPEMCSV': every disclosed intermediate."""
    csv.field_size_limit(1 << 30)
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            pem = row.get("PEM Info", "").strip().strip("'").encode()
            if b"BEGIN CERTIFICATE" not in pem:
                continue
            try:
                cert = Cert.from_pem(pem)
            except ValueError:
                continue
            out.append(CcadbRecord(owner=row.get("CA Owner", ""), name=row.get("Certificate Name", ""),
                                   eku=row.get("Extended Key Usage", ""), cert=cert))
    return out


def b64(der: bytes) -> str:
    return base64.b64encode(der).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


NOW = lambda: datetime.now(timezone.utc)  # noqa: E731 - injectable clock
