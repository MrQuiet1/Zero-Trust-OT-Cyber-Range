"""Identity plane: directories, phishing-resistant FIDO2 authenticators, devices
and work orders (sections 2.3 and 3.1).

The FIDO2 flow is a faithful WebAuthn assertion: the authenticator signs
authenticatorData (SHA-256 of the RP ID, flags, signature counter) concatenated
with SHA-256 of clientDataJSON, which contains the challenge and the *origin*
the browser actually visited. A relay (adversary-in-the-middle) page has a
different origin, so its assertion fails verification at the PAM portal even
when the victim touches their real key. That is why section 3.1.2 accepts no
SMS, voice, push or code fallback.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

PAM_RP_ID = "pam.automation.local"
PAM_ORIGIN = "https://pam.automation.local"
IDP_RP_ID = "login.automation.example"
IDP_ORIGIN = "https://login.automation.example"
APPROVED_AUTHENTICATOR_MODELS = {"FIPS-140 security key (approved model)"}


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class SecurityKey:
    """A hardware FIDO2 authenticator holding one credential per relying party."""

    def __init__(self, owner: str, model: str = "FIPS-140 security key (approved model)"):
        self.owner = owner
        self.model = model
        self.credentials: dict[str, dict] = {}

    def register(self, rp_id: str) -> dict:
        key = ec.generate_private_key(ec.SECP256R1())
        cred = {"id": b64(os.urandom(16)), "key": key, "counter": 0}
        self.credentials[rp_id] = cred
        return {"credential_id": cred["id"], "public_key": key.public_key(), "rp_id": rp_id, "model": self.model}

    def get_assertion(self, rp_id: str, client_data_json: bytes, user_verified: bool = True) -> Optional[dict]:
        cred = self.credentials.get(rp_id)
        if cred is None:
            return None  # no credential for this RP: a look-alike domain gets nothing
        cred["counter"] += 1
        flags = 0x01 | (0x04 if user_verified else 0)  # UP | UV
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", cred["counter"])
        sig = cred["key"].sign(auth_data + hashlib.sha256(client_data_json).digest(), ec.ECDSA(hashes.SHA256()))
        return {"credential_id": cred["id"], "authenticator_data": auth_data,
                "client_data_json": client_data_json, "signature": sig}


@dataclass
class User:
    username: str
    display: str
    role: str
    employer: str
    certifications: list = field(default_factory=list)
    vendor_platform: Optional[str] = None     # vendor engineers: their own product line only
    sponsor: Optional[str] = None
    active: bool = True
    remote_eligible: bool = False
    ot_account: bool = True                    # OT forest account (AD-2); IT admins have none
    key: Optional[SecurityKey] = None
    locked_reason: str = ""


@dataclass
class Device:
    id: str
    owner: str
    kind: str                 # managed-laptop | jump-host | vendor-browser | unmanaged
    zone: str
    managed: bool
    device_cert: bool
    edr_healthy: bool
    allowlisting: bool
    disk_encrypted: bool = True
    quarantined: bool = False


@dataclass
class WorkOrder:
    id: str
    requester: str
    asset_ip: str
    actions: list
    window_start: float
    window_end: float
    status: str               # draft | approved | closed | rejected
    approvers: list = field(default_factory=list)
    safety_related: bool = False
    release_hash: Optional[str] = None   # approved signed release for program download
    description: str = ""

    def in_window(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        return self.window_start <= now <= self.window_end


class Directory:
    """Enterprise IdP (asserts identity) plus the separate OT forest (AD-2)."""

    ROLE_ACTIONS = {
        "Line Operator": {"operate-hmi"},
        "Shift Supervisor": {"operate-hmi", "declare-plant-state", "approve-emergency"},
        "Maintenance Technician": {"diagnostics-read"},
        "Controls Engineer": {"remote-session", "program-upload", "program-download", "write-setpoint",
                              "firmware-update", "cpu-stop", "cpu-start", "diagnostics-read"},
        "OT Administrator": {"remote-session", "admin-ot-servers"},
        "Safety Engineer": {"read-safety-logic"},
        "Design Engineer": {"plm-access", "vdi-session"},
        "Data Scientist": {"cloud-analytics"},
        "IT Administrator": {"admin-it"},
        "SOC Analyst": {"read-security-telemetry", "execute-playbook"},
        "OEM Vendor Engineer": {"remote-session", "program-upload", "diagnostics-read", "program-download"},
    }

    def __init__(self):
        self.users: dict[str, User] = {}
        self.rp_credentials: dict[tuple, dict] = {}   # (username, rp_id) -> registration
        self.challenges: dict[str, tuple] = {}         # challenge -> (username, rp_id, origin, issued)
        self.devices: dict[str, Device] = {}
        self.work_orders: dict[str, WorkOrder] = {}
        self._seed()

    def _add(self, u: User, rps=(PAM_RP_ID, IDP_RP_ID)):
        u.key = SecurityKey(u.username)
        for rp in rps:
            self.rp_credentials[(u.username, rp)] = u.key.register(rp)
        self.users[u.username] = u

    def _seed(self):
        self._add(User("controls.engineer01", "Controls Engineer 01", "Controls Engineer", "AutoMation Inc.",
                       ["LegacyAutomation LX platform", "ModernControls MC platform"], remote_eligible=True))
        self._add(User("line.operator07", "Line Operator 07", "Line Operator", "AutoMation Inc.", []))
        self._add(User("shift.supervisor01", "Shift Supervisor 01", "Shift Supervisor", "AutoMation Inc.", []))
        self._add(User("oem.vendor.lxa01", "Vendor engineer, LegacyAutomation Service", "OEM Vendor Engineer",
                       "LegacyAutomation Service GmbH", ["LegacyAutomation LX platform"],
                       vendor_platform="LegacyAutomation", sponsor="controls.engineer01", remote_eligible=True))
        self._add(User("safety.engineer01", "Functional Safety Engineer 01", "Safety Engineer", "AutoMation Inc.",
                       ["IEC 61511 / 62061 functional safety"]))
        self._add(User("design.engineer05", "Design Engineer 05", "Design Engineer", "AutoMation Inc.", [],
                       ot_account=False))
        self._add(User("data.scientist02", "Data Scientist 02", "Data Scientist", "AutoMation Inc.", [],
                       ot_account=False))
        self._add(User("it.admin03", "IT Administrator 03", "IT Administrator", "AutoMation Inc.", [],
                       ot_account=False))
        self._add(User("soc.analyst01", "SOC Analyst 01", "SOC Analyst", "AutoMation Inc.", []))
        for d in [
            Device("LAPTOP-CE01", "controls.engineer01", "managed-laptop", "Z4-CORP", True, True, True, True),
            Device("EWS-21", "ot-engineering", "jump-host", "Z3-ENG", True, True, True, True),
            Device("EWS-22", "ot-engineering", "jump-host", "Z3-ENG", True, True, True, True),
            Device("VENDOR-BROWSER-LXA", "oem.vendor.lxa01", "vendor-browser", "Z5-EXT", False, False, False, False,
                   disk_encrypted=False),
            Device("WS-DESIGN-30", "design.engineer05", "managed-laptop", "Z4-CORP", True, True, True, True),
            Device("UNMANAGED-ATTACKER", "unknown", "unmanaged", "Z5-EXT", False, False, False, False,
                   disk_encrypted=False),
        ]:
            self.devices[d.id] = d

    # ---------- FIDO2 / WebAuthn relying-party side ----------
    def issue_challenge(self, username: str, rp_id: str, origin: str) -> str:
        ch = b64(os.urandom(32))
        self.challenges[ch] = (username, rp_id, origin, time.time())
        return ch

    @staticmethod
    def client_data(challenge: str, origin: str) -> bytes:
        return json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin,
                           "crossOrigin": False}, separators=(",", ":")).encode()

    def verify_assertion(self, username: str, challenge: str, assertion: Optional[dict]) -> tuple[bool, str]:
        expected = self.challenges.pop(challenge, None)
        if expected is None:
            return False, "unknown or replayed challenge"
        _user, rp_id, origin, issued = expected
        if time.time() - issued > 120:
            return False, "challenge expired"
        if assertion is None:
            return False, "authenticator produced no assertion (no credential for this relying party)"
        reg = self.rp_credentials.get((username, rp_id))
        if reg is None:
            return False, "no FIDO2 credential registered for this user and relying party"
        if reg["model"] not in APPROVED_AUTHENTICATOR_MODELS:
            return False, "authenticator model not approved (attestation)"
        cd = json.loads(assertion["client_data_json"])
        if cd.get("type") != "webauthn.get" or cd.get("challenge") != challenge:
            return False, "clientData challenge mismatch"
        if cd.get("origin") != origin:
            return False, (f"origin mismatch: assertion was produced for {cd.get('origin')} not {origin} "
                           f"(adversary-in-the-middle relay defeated)")
        ad = assertion["authenticator_data"]
        if ad[:32] != hashlib.sha256(rp_id.encode()).digest():
            return False, "RP ID hash mismatch"
        if not ad[32] & 0x04:
            return False, "user verification (PIN) missing for privileged role"
        try:
            reg["public_key"].verify(assertion["signature"],
                                     ad + hashlib.sha256(assertion["client_data_json"]).digest(),
                                     ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False, "assertion signature invalid"
        return True, f"FIDO2 assertion verified for {rp_id} (origin-bound, user verified)"

    def password_login(self, username: str, password: str) -> tuple[bool, str]:
        # Passwords alone are never accepted for remote or privileged access (section 2.3.5).
        return False, "password-only authentication is not accepted; FIDO2 security key required"

    # ---------- work orders ----------
    def create_work_order(self, wo_id: str, requester: str, asset_ip: str, actions: list, seconds: int,
                          approvers: list, safety_related: bool = False, release_hash: Optional[str] = None,
                          description: str = "") -> WorkOrder:
        now = time.time()
        wo = WorkOrder(wo_id, requester, asset_ip, actions, now - 1, now + seconds,
                       "approved" if approvers else "draft", approvers, safety_related, release_hash, description)
        self.work_orders[wo_id] = wo
        return wo
