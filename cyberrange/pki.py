"""Real X.509 public key infrastructure for machine identity (section 3.1.4).

Hierarchy created at start-up with the `cryptography` library:
    AutoMation Root CA (offline, ECDSA P-384)
      +-- OT Device Issuing CA (Z3-SEC, ECDSA P-256): edge gateways, AGVs, OT servers
      +-- Hybrid-Workload Issuing CA (ECDSA P-256): the IDMZ cloud publisher bridge only
A rogue device presents a self-signed certificate and fails chain validation.
Edge gateways sign every telemetry batch with their private key (the TPM in the
real design); the cloud pipeline verifies the signature against the device
registry exported from the OT certificate inventory (section 3.7.1).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ORG = "AutoMation Inc."


def _name(cn: str, ou: str = "OT PKI") -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
                      x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@dataclass
class Identity:
    cn: str
    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate

    @property
    def serial_hex(self) -> str:
        return format(self.cert.serial_number, "x")[:12]

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def public_pem(self) -> str:
        return self.cert.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class PKI:
    def __init__(self):
        self.root = self._make_ca("AutoMation Root CA", None, ec.SECP384R1(), days=3650, path_len=1)
        self.ot_ca = self._make_ca("AutoMation OT Device Issuing CA", self.root, ec.SECP256R1(), days=1825, path_len=0)
        self.hybrid_ca = self._make_ca("AutoMation Hybrid-Workload Issuing CA", self.root, ec.SECP256R1(),
                                       days=1825, path_len=0)
        self.revoked: set[int] = set()
        self.identities: dict[str, Identity] = {}

    def _make_ca(self, cn: str, issuer: Optional[Identity], curve, days: int, path_len: int) -> Identity:
        key = ec.generate_private_key(curve)
        subject = _name(cn, "PKI")
        issuer_name = issuer.cert.subject if issuer else subject
        signing_key = issuer.key if issuer else key
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(_now() - dt.timedelta(days=1)).not_valid_after(_now() + dt.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                             content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False,
                                             encipher_only=False, decipher_only=False), critical=True)
                .sign(signing_key, hashes.SHA384() if isinstance(curve, ec.SECP384R1) else hashes.SHA256()))
        return Identity(cn, key, cert)

    def issue(self, cn: str, ca: Identity, days: int, ou: str = "OT Devices",
              not_before_days_ago: int = 1) -> Identity:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(_name(cn, ou)).issuer_name(ca.cert.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(_now() - dt.timedelta(days=not_before_days_ago))
                .not_valid_after(_now() + dt.timedelta(days=days - not_before_days_ago))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(ca.key, hashes.SHA256()))
        ident = Identity(cn, key, cert)
        self.identities[cn] = ident
        return ident

    def self_signed(self, cn: str) -> Identity:
        key = ec.generate_private_key(ec.SECP256R1())
        name = _name(cn, "OT Devices")
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(_now() - dt.timedelta(days=1))
                .not_valid_after(_now() + dt.timedelta(days=365)).sign(key, hashes.SHA256()))
        return Identity(cn, key, cert)

    def revoke(self, ident: Identity) -> None:
        self.revoked.add(ident.cert.serial_number)

    def verify_chain(self, cert: x509.Certificate, issuing: Identity) -> tuple[bool, str]:
        """Validate a leaf against an issuing CA and the root: signature, issuer, validity, revocation."""
        if cert.issuer != issuing.cert.subject:
            return False, f"issuer '{cert.issuer.rfc4514_string()}' is not {issuing.cn}"
        try:
            issuing.cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                             ec.ECDSA(cert.signature_hash_algorithm))
            self.root.cert.public_key().verify(issuing.cert.signature, issuing.cert.tbs_certificate_bytes,
                                               ec.ECDSA(issuing.cert.signature_hash_algorithm))
        except InvalidSignature:
            return False, "certificate signature does not verify"
        now = _now()
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            return False, "certificate outside its validity period"
        if cert.serial_number in self.revoked:
            return False, "certificate revoked (OCSP/CRL inside OT)"
        return True, "chain valid to AutoMation Root CA"

    @staticmethod
    def cn_of(cert: x509.Certificate) -> str:
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else ""

    @staticmethod
    def verify_signature(cert: x509.Certificate, data: bytes, signature: bytes) -> bool:
        try:
            cert.public_key().verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    @staticmethod
    def days_left(cert: x509.Certificate) -> float:
        return (cert.not_valid_after_utc - _now()).total_seconds() / 86400


def batch_digest(batch: dict) -> bytes:
    """Canonical bytes of a telemetry batch without its signature field."""
    body = {k: v for k, v in batch.items() if k != "sig"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).digest()
