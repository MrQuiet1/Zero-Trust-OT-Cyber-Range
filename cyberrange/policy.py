"""Zero Trust policy decision and administration (NIST SP 800-207 applied to OT).

* OT PDP (Policy Engine in Z3-SEC) is authoritative for everything at or below
  Level 3.5 (AD-1). The Enterprise IdP only *asserts* identity.
* The trust algorithm uses the inputs of section 2.2.3, including work-order
  context, maintenance window and plant operating state, and evaluates the ABAC
  policy printed in section 2.2.3 (program download to a cell PLC).
* The Policy Administrator executes the eight-step JIT workflow of 2.3.4:
  request, approve, authenticate, authorize, provision (B-7 + temporary cell
  rule + vaulted credential), monitor (recorded session), revoke, reconcile.
"""
from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from typing import Optional

from . import config
from .firewalls import DynamicRule, FunctionSpec, Rule
from . import modbus as mb
from .identity import PAM_ORIGIN, PAM_RP_ID
from .topology import HOSTS, name_of, zone_of

_grant_ids = itertools.count(1)
_session_ids = itertools.count(1)

ACTION_FUNCTIONS = {
    "program-download": {mb.ENGINEERING: {mb.ENG_PROGRAM_DOWNLOAD, mb.ENG_READ_INFO}},
    "program-upload": {mb.ENGINEERING: {mb.ENG_READ_PROGRAM, mb.ENG_READ_INFO}},
    "write-setpoint": {mb.WRITE_SINGLE_REGISTER: None, mb.WRITE_MULTIPLE_REGISTERS: None},
    "firmware-update": {mb.ENGINEERING: {mb.ENG_FIRMWARE_UPDATE, mb.ENG_READ_INFO}},
    "cpu-stop": {mb.ENGINEERING: {mb.ENG_STOP_CPU, mb.ENG_START_CPU}},
}
WRITE_ACTIONS = {"program-download", "write-setpoint", "firmware-update", "cpu-stop"}
PLATFORM_OF_VENDOR = {"LegacyAutomation": "LegacyAutomation LX platform", "ModernControls": "ModernControls MC platform"}


@dataclass
class Session:
    id: str
    user: str
    target: str
    work_order: str
    grant: Optional[str]
    started: float
    expires: float
    recorded: bool = True
    shadowed: bool = False
    status: str = "active"
    commands: list = field(default_factory=list)


@dataclass
class Grant:
    id: str
    user: str
    asset: str
    action: str
    work_order: str
    jump_host: str
    expires: float
    session: str
    status: str = "active"
    key_switched: bool = False


class PolicyEngine:
    def __init__(self, engine):
        self.e = engine
        self.sessions: dict[str, Session] = {}
        self.grants: dict[str, Grant] = {}
        self.decisions: list[dict] = []
        self.plant_state = {"Z1-BIW-01": "production", "Z1-BIW-02": "production", "Z1-PAINT-01": "production",
                            "Z1-ASSY-07": "production"}
        self.threat_level = "normal"
        self.z4_logons_suspended = False
        self.blocked_assets: set[str] = set()
        self.brokered_sessions = 0
        self.unbrokered_attempts = 0

    # ------------------------------------------------------------------ authentication at the PAM portal
    def pam_authenticate(self, username: str, origin: str = PAM_ORIGIN, rp_id_used: str = PAM_RP_ID,
                         password_only: bool = False, source_zone: str = "Z4-CORP",
                         scenario: Optional[str] = None, t_event: Optional[float] = None) -> tuple[bool, str]:
        d = self.e.directory
        u = d.users.get(username)
        if u is None:
            return False, "unknown identity"
        if u.locked_reason:
            return False, f"identity locked at PAM: {u.locked_reason}"
        if self.z4_logons_suspended and source_zone == "Z4-CORP":
            return False, "PAM log-ons from Z4 suspended by PB-2"
        if password_only:
            ok, why = d.password_login(username, "********")
            self.e.ids.alert("ID-02", src="10.10.5.10", dst="172.16.35.10", detail=f"{username}: {why}",
                             scenario=scenario, t_event=t_event)
            return ok, why
        challenge = d.issue_challenge(username, PAM_RP_ID, PAM_ORIGIN)
        client_data = d.client_data(challenge, origin)
        assertion = u.key.get_assertion(rp_id_used, client_data) if u.key else None
        ok, why = d.verify_assertion(username, challenge, assertion)
        if not ok and "origin mismatch" in why:
            self.e.ids.alert("ID-01", src="203.0.113.66", dst="172.16.35.10", detail=f"{username}: {why}",
                             scenario=scenario, t_event=t_event, extra={"user": username})
        return ok, why

    # ------------------------------------------------------------------ OT PDP trust algorithm
    def evaluate(self, username: str, action: str, asset: str, device_id: str, work_order: Optional[str],
                 auth_ok: bool, auth_detail: str, via: str = "pam") -> dict:
        d = self.e.directory
        u = d.users.get(username)
        dev = d.devices.get(device_id)
        wo = d.work_orders.get(work_order) if work_order else None
        asset_zone = zone_of(asset)
        plc = self.e.plant.plcs.get(asset)
        checks: list[tuple[str, bool, str]] = []

        def chk(name, ok, detail=""):
            checks.append((name, bool(ok), detail))

        chk("Session brokered by the PAM gateway (C-3 is the only IDMZ-to-OT session)", via == "pam", via)
        chk("Phishing-resistant FIDO2 authentication (2.3.5)", auth_ok, auth_detail)
        chk("Identity asserted by Enterprise IdP; decision by OT PDP (AD-1)", u is not None and u.active and not u.locked_reason,
            "active" if u and not u.locked_reason else (u.locked_reason if u else "unknown"))
        chk("Separate OT forest account exists (AD-2)", u is not None and u.ot_account,
            "OT account present" if u and u.ot_account else "no OT entitlement in the OT forest")
        role_ok = u is not None and action in d.ROLE_ACTIONS.get(u.role, set())
        chk("Role is eligible for the action (RBAC 2.3.2)", role_ok, f"{u.role if u else '-'} -> {action}")
        if asset_zone and asset_zone.startswith("ZS"):
            chk("No remote access path to a safety zone (AD-5)", False, "engineering on safety assets is local only")
        if plc is not None and action in WRITE_ACTIONS | {"program-upload"}:
            platform = PLATFORM_OF_VENDOR.get(plc.vendor, plc.vendor)
            chk("Subject certified for the target platform (ABAC subject attribute)",
                u is not None and platform in u.certifications, platform)
        if u is not None and u.role == "OEM Vendor Engineer" and plc is not None:
            chk("Vendor reaches only its own product line", u.vendor_platform == plc.vendor,
                f"vendor={u.vendor_platform}, asset vendor={plc.vendor}")
        chk("Device is a managed engineering workstation in Z3-ENG with healthy posture",
            dev is not None and dev.kind == "jump-host" and dev.managed and dev.edr_healthy and dev.allowlisting
            and not dev.quarantined, device_id)
        chk("Approved work order references this asset and action (2.3.4 steps 1-2)",
            wo is not None and wo.status == "approved" and wo.asset_ip == asset and action in wo.actions,
            f"{work_order}: {wo.actions if wo else 'not found'} on {name_of(wo.asset_ip) if wo else '-'}")
        chk("Request is inside the work-order window", wo is not None and wo.in_window(),
            "inside window" if wo is not None and wo.in_window() else "outside window")
        if action in WRITE_ACTIONS:
            st = self.plant_state.get(asset_zone or "", "production")
            chk("Plant operating state of the cell is 'planned maintenance'", st == "planned-maintenance", st)
        if asset in self.blocked_assets:
            chk("Engineering access to this cell not blocked by PB-5", False, "blocked by PB-5")
        if wo is not None and wo.safety_related:
            chk("Safety-related change approved by the Safety Engineer", "safety.engineer01" in wo.approvers,
                ", ".join(wo.approvers))
        if self.threat_level == "elevated" and u is not None and u.role == "OEM Vendor Engineer":
            chk("Elevated threat level: live shadowing assigned", True, "SOC shadowing assigned automatically")

        failed = [c for c in checks if not c[1]]
        score = max(0, 100 - 25 * len(failed) - (10 if self.threat_level == "elevated" else 0))
        decision = {
            "ts": time.time(), "pdp": "OT PDP (Z3-SEC)", "subject": username, "action": action, "asset": asset,
            "asset_name": name_of(asset), "work_order": work_order, "device": device_id,
            "decision": "PERMIT" if not failed else "DENY", "trust_score": score,
            "checks": [{"name": n, "ok": ok, "detail": det} for n, ok, det in checks],
            "failed": [n for n, _, _ in failed],
        }
        self.decisions.append(decision)
        sev = "info" if decision["decision"] == "PERMIT" else "medium"
        self.e.bus.emit("zt", f"OT PDP {decision['decision']}: {username} {action} {name_of(asset)}", sev, **decision)
        self.e.audit.append("zt", f"OT PDP {decision['decision']} {action}", "OT PDP",
                            outcome=decision["decision"], controls=["XW-06", "XW-07", "XW-08"],
                            cm_rules=["CM-16"], details={"subject": username, "asset": asset,
                                                         "failed": decision["failed"], "work_order": work_order})
        return decision

    # ------------------------------------------------------------------ Policy Administrator (JIT)
    def provision(self, username: str, action: str, asset: str, work_order: str, jump_host: str = "10.30.20.21",
                  seconds: Optional[int] = None) -> Grant:
        seconds = seconds or config.JIT_WINDOW_SECONDS
        gid = f"G-{next(_grant_ids):04d}"
        sid = f"S-{next(_session_ids):04d}"
        exp = time.time() + seconds
        u = self.e.directory.users[username]
        shadow = self.threat_level == "elevated" and u.role == "OEM Vendor Engineer"
        self.sessions[sid] = Session(sid, username, jump_host, work_order, gid, time.time(), exp, True, shadow)
        self.brokered_sessions += 1
        # B-7: the only rule that lets a session start in the IDMZ and end in OT
        self.e.fw_b.add_dynamic(Rule(f"B-7/{gid}", {"172.16.35.11"}, {jump_host}, {("tcp", 3389), ("tcp", 22)},
                                     "allow", "C-3", "Intrusion prevention; dynamic",
                                     f"PAM session proxy -> {name_of(jump_host)} for {work_order}",
                                     dynamic=True, expires=exp, grant_id=gid))
        fw = self.e.cell_fw(asset)
        if fw is not None and action in ACTION_FUNCTIONS:
            fw.add_dynamic(DynamicRule(f"JIT-{gid}", jump_host, asset, FunctionSpec(ACTION_FUNCTIONS[action]), exp,
                                       gid, work_order, username))
        g = Grant(gid, username, asset, action, work_order, jump_host, exp, sid)
        self.grants[gid] = g
        self.e.audit.append("pam", f"JIT grant {gid} provisioned", "OT Policy Administrator", outcome="provisioned",
                            controls=["XW-06", "XW-03"], cm_rules=["CM-16", "CM-11"],
                            details={"user": username, "asset": asset, "action": action, "work_order": work_order,
                                     "expires_in_s": seconds, "session": sid,
                                     "credential": "vaulted credential injected into session (never disclosed)"})
        self.e.bus.emit("zt", f"JIT provisioned {gid}: {username} -> {name_of(asset)} ({action}) for {seconds}s", "info",
                        grant=gid, session=sid, user=username, asset=asset, action=action, expires=exp,
                        steps=["B-7 dynamic rule on firewall B", f"temporary cell-firewall rule JIT-{gid}",
                               "vaulted credential injected", "session recording started"])
        self.e.flow_event("172.16.35.11", jump_host, "tcp", 3389, "rdp", "allow", f"B-7/{gid}",
                          "IDMZ firewall B", "brokered, recorded JIT session", "C-3")
        return g

    def revoke_grant(self, gid: Optional[str], reason: str) -> None:
        if not gid or gid not in self.grants:
            return
        g = self.grants[gid]
        if g.status != "active":
            return
        g.status = "revoked"
        self.e.fw_b.remove_dynamic(gid)
        fw = self.e.cell_fw(g.asset)
        if fw:
            fw.remove_dynamic(gid)
        s = self.sessions.get(g.session)
        if s and s.status == "active":
            s.status = "closed"
        plc = self.e.plant.plcs.get(g.asset)
        if plc is not None and g.key_switched:
            plc.key_switch = "RUN"
        self.e.audit.append("pam", f"JIT grant {gid} revoked", "OT Policy Administrator", outcome=reason,
                            controls=["XW-06"], cm_rules=["CM-11", "CM-16"],
                            details={"credential": "rotated after check-in", "rules_removed": True})
        self.e.bus.emit("zt", f"JIT revoked {gid} ({reason}); rules removed; credential rotated", "info",
                        grant=gid, reason=reason)
        self.reconcile(g)

    def reconcile(self, g: Grant) -> None:
        """2.3.4 step 8: compare running logic with the version-controlled master."""
        plc = self.e.plant.plcs.get(g.asset)
        if plc is None:
            return
        repo = self.e.logic_repo
        master = repo.master.get(plc.ip)
        wo = self.e.directory.work_orders.get(g.work_order)
        if plc.logic_hash == master:
            result = "match: running logic equals the approved master"
        elif wo is not None and wo.release_hash == plc.logic_hash:
            repo.master[plc.ip] = plc.logic_hash
            result = f"match: new logic equals signed release of {g.work_order}; master updated"
        else:
            result = "MISMATCH: running logic differs from master and from the work order"
            self.e.ids.alert("NIDS-01", src=g.jump_host, dst=plc.ip, detail="logic reconciliation mismatch after session")
        self.e.audit.append("integrity", f"Logic reconciliation {plc.name}", "logic comparison tool", outcome=result,
                            controls=["XW-12"], cm_rules=["CM-10"], details={"hash": plc.logic_hash[:16]})
        self.e.bus.emit("zt", f"Reconcile {plc.name}: {result}", "info" if result.startswith("match") else "high",
                        asset=plc.ip, result=result)

    def expire(self) -> None:
        now = time.time()
        for g in list(self.grants.values()):
            if g.status == "active" and g.expires < now:
                self.revoke_grant(g.id, "work-order window ended")
        for s in self.sessions.values():
            if s.status == "active" and s.expires < now:
                s.status = "closed"

    # ------------------------------------------------------------------ containment helpers
    def terminate_session(self, sid: Optional[str], reason: str) -> None:
        s = self.sessions.get(sid or "")
        if s and s.status == "active":
            s.status = "terminated"
            if s.grant:
                self.revoke_grant(s.grant, reason)

    def lock_user(self, username: Optional[str], reason: str) -> None:
        u = self.e.directory.users.get(username or "")
        if u:
            u.locked_reason = reason

    def suspend_z4_logons(self, on: bool) -> None:
        self.z4_logons_suspended = on

    def block_engineering_to(self, asset: Optional[str]) -> None:
        if asset:
            self.blocked_assets.add(asset)
            for g in list(self.grants.values()):
                if g.asset == asset and g.status == "active":
                    self.revoke_grant(g.id, "PB-5 block engineering access")

    def quarantine_device(self, device_id: Optional[str]) -> None:
        dev = self.e.directory.devices.get(device_id or "")
        if dev:
            dev.quarantined = True

    def snapshot(self) -> dict:
        now = time.time()
        return {
            "sessions": [dict(vars(s), remaining=max(0, round(s.expires - now))) for s in self.sessions.values()][-12:],
            "grants": [dict(vars(g), remaining=max(0, round(g.expires - now)), asset_name=name_of(g.asset))
                       for g in self.grants.values()][-12:],
            "decisions": self.decisions[-12:],
            "plant_state": self.plant_state,
            "threat_level": self.threat_level,
            "z4_logons_suspended": self.z4_logons_suspended,
            "locked_users": {k: v.locked_reason for k, v in self.e.directory.users.items() if v.locked_reason},
            "blocked_assets": sorted(self.blocked_assets),
        }


class LogicRepository:
    """Version-controlled logic masters in Z3-ENG (section 3.2.4)."""

    def __init__(self, plant):
        self.master = {ip: p.logic_hash for ip, p in plant.plcs.items()}
        self.releases: dict[str, bytes] = {}

    def add_release(self, name: str, content: bytes) -> str:
        import hashlib
        self.releases[name] = content
        return hashlib.sha256(content).hexdigest()


def host_label(ip: str) -> str:
    return HOSTS.get(ip, {}).get("name", ip)
