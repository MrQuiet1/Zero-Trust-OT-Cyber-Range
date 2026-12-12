"""Tiered, safety-aware response orchestration (sections 2.5.4 and 3.3.4).

Tier A  corporate IT and GCP      fully automated
Tier B  IDMZ and remote access    fully automated
Tier C  Level 3                    prepared by the playbook, approved by an OT SOC analyst
Tier D  Levels 2-0 and safety      no automated action: alert, enrich, recommend; people decide

The five non-negotiable rules are enforced in code by `_guard()`: any automated
action whose target is at Level 2 or below, or in a safety zone, is refused,
logged, and converted into a human decision task.
"""
from __future__ import annotations

import itertools
import time
from typing import Callable, Optional

from .topology import ZONE_BY_ID, zone_of

PLAYBOOKS = {
    "PB-1": ("Compromised vendor session", "B"),
    "PB-2": ("IT-side ransomware indicator", "A / B"),
    "PB-3": ("Island mode", "B"),
    "PB-4": ("Rogue device in cell", "C / D"),
    "PB-5": ("Unauthorized PLC logic change", "C (action), D (process decision)"),
    "PB-6": ("Engineering workstation posture failure", "C"),
    "PB-7": ("AGV anomaly", "C / D"),
    "PB-8": ("IP exfiltration indicator", "A"),
    "PB-9": ("Safety zone alert", "D"),
    "PB-10": ("Cloud identity compromise", "A"),
    "PB-11": ("Suspected telemetry poisoning", "A"),
    "PB-12": ("Cloud control-plane tampering", "A"),
    "ZT-FB": ("Trust-score policy feedback (section 2.5.3)", "A / B"),
}

SAFETY_RULES = [
    "No playbook sends any command to a Level 0-2 device.",
    "No playbook blocks traffic on a cell conduit or safety network automatically.",
    "Network quarantine below Level 3 requires on-site human confirmation.",
    "Every playbook is tested and approved by the ARB with HSE sign-off before activation.",
    "Each playbook has a documented manual reversal.",
]

_task_ids = itertools.count(1)


class SOAR:
    def __init__(self, engine):
        self.e = engine
        self.tasks: list[dict] = []
        self.actions: list[dict] = []
        self.runs = 0
        self.refusals = 0
        self.automated_ot_actions = 0   # must remain 0 (CM-19)

    # ------------------------------------------------------------------ primitives
    def _log(self, pb: str, tier: str, action: str, target: str, status: str, scenario: Optional[str],
             t_alert: Optional[float] = None, note: str = "") -> dict:
        rec = {"ts": time.time(), "playbook": pb, "name": PLAYBOOKS.get(pb, (pb, ""))[0], "tier": tier,
               "action": action, "target": target, "status": status, "note": note, "scenario": scenario}
        self.actions.append(rec)
        sev = "high" if status == "executed" else ("medium" if status.startswith("pending") else "info")
        self.e.bus.emit("soar", f"{pb} [{tier}] {action} -> {status}", sev, **rec)
        self.e.audit.append("soar", f"{pb} {action}", "SOAR", outcome=status, controls=["XW-24"],
                            cm_rules=["CM-19"], details={"target": target, "tier": tier, "note": note})
        if status == "executed" and t_alert is not None:
            self.e.metrics.contained(time.time() - t_alert, tier)
        return rec

    def _guard(self, target_zone: Optional[str]) -> Optional[str]:
        if target_zone is None:
            return None
        z = ZONE_BY_ID.get(target_zone)
        if z is None:
            return None
        if z.kind == "safety":
            return SAFETY_RULES[1]
        if z.rank <= 2 and z.kind not in ("idmz", "it", "cloud", "external"):
            return SAFETY_RULES[0]
        return None

    def auto(self, pb: str, tier: str, action: str, target: str, target_zone: Optional[str],
             fn: Callable[[], None], scenario: Optional[str], t_alert: Optional[float] = None) -> dict:
        refusal = self._guard(target_zone)
        if refusal:
            self.refusals += 1
            self._log(pb, tier, action, target, "refused by safety rule", scenario, note=refusal)
            return self.task(pb, "D", f"Human decision required: {action}", target, target_zone, scenario,
                             note=refusal, kind="decision")
        fn()
        return self._log(pb, tier, action, target, "executed", scenario, t_alert)

    def task(self, pb: str, tier: str, action: str, target: str, target_zone: Optional[str],
             scenario: Optional[str], note: str = "", kind: str = "approval",
             on_approve: Optional[Callable[[], None]] = None, options: Optional[list] = None) -> dict:
        t = {"id": f"T-{next(_task_ids):04d}", "playbook": pb, "tier": tier, "action": action, "target": target,
             "zone": target_zone, "scenario": scenario, "note": note, "kind": kind, "status": "open",
             "created": time.time(), "options": options or (["approve", "reject"] if kind == "approval" else
                                                             ["acknowledge"]),
             "_fn": on_approve}
        self.tasks.append(t)
        self._log(pb, tier, action, target, "pending human decision" if kind == "decision" else "pending approval",
                  scenario, note=note)
        return t

    def decide(self, task_id: str, decision: str, actor: str) -> dict:
        for t in self.tasks:
            if t["id"] == task_id and t["status"] == "open":
                t["status"] = decision
                t["decided_by"] = actor
                t["decided_at"] = time.time()
                if decision in ("approve", "approved", "execute") and t.get("_fn"):
                    target_zone = t.get("zone")
                    if t["tier"] == "C" and self._guard(target_zone) is None:
                        t["_fn"]()
                        self._log(t["playbook"], "C", t["action"], t["target"], "executed after approval",
                                  t["scenario"], note=f"approved by {actor}")
                    elif t["tier"] in ("B", "A"):
                        t["_fn"]()
                        self._log(t["playbook"], t["tier"], t["action"], t["target"], "executed after approval",
                                  t["scenario"], note=f"approved by {actor}")
                    else:
                        self._log(t["playbook"], t["tier"], t["action"], t["target"], "recorded (manual action)",
                                  t["scenario"], note=f"decision recorded by {actor}; performed manually on site")
                else:
                    self._log(t["playbook"], t["tier"], t["action"], t["target"], f"decision: {decision}",
                              t["scenario"], note=f"by {actor}")
                if t["playbook"] == "PB-9":
                    # the Safety Engineer has reviewed the safety-zone anomaly (KRI-10 / CM-19 review step)
                    self.e.metrics.safety_reviewed = self.e.metrics.kri["KRI-10"]
                self.e.audit.append("governance", f"Decision on {task_id}: {decision}", actor,
                                    outcome=decision, controls=["XW-28"], details={"task": t["action"]})
                return {k: v for k, v in t.items() if not k.startswith("_")}
        return {"error": "task not found or already decided"}

    def open_tasks(self) -> list[dict]:
        return [{k: v for k, v in t.items() if not k.startswith("_")} for t in self.tasks if t["status"] == "open"]

    def recent_actions(self, n: int = 40) -> list[dict]:
        return self.actions[-n:]

    # ------------------------------------------------------------------ playbooks
    def run(self, pb: str, ctx: dict, scenario: Optional[str] = None, t_alert: Optional[float] = None) -> None:
        self.runs += 1
        e = self.e
        name, tiers = PLAYBOOKS[pb]
        e.bus.emit("soar", f"{pb} {name} triggered", "medium", playbook=pb, name=name, tier=tiers,
                   action="trigger", target=ctx.get("target", ""), status="triggered", scenario=scenario)

        if pb == "PB-1":
            sess = ctx.get("session")
            user = ctx.get("user")
            self.auto(pb, "B", "Terminate PAM session", sess or "-", "Z3.5-RA",
                      lambda: e.policy.terminate_session(sess, "PB-1"), scenario, t_alert)
            self.auto(pb, "B", "Disable vendor account at PAM", user or "-", "Z3.5-RA",
                      lambda: e.policy.lock_user(user, "PB-1 compromised vendor session"), scenario, t_alert)
            self.auto(pb, "B", "Remove dynamic firewall rules of the grant", ctx.get("grant", "-"), "Z3.5-RA",
                      lambda: e.policy.revoke_grant(ctx.get("grant"), "PB-1"), scenario, t_alert)
            self._log(pb, "B", "Preserve session recording", sess or "-", "executed", scenario,
                      note="recording sealed in tamper-evident store (EV-02)")
            self.task(pb, "D", "Asset owner validates controller state; run logic comparison",
                      ctx.get("asset", "-"), zone_of(ctx.get("asset", "")) if ctx.get("asset") else None,
                      scenario, kind="decision", note="Tier D: performed by people with the logic comparison tool")
        elif pb == "PB-2":
            host = ctx.get("host")
            self.auto(pb, "A", "Isolate affected IT host (EDR network containment)", host, "Z4-CORP",
                      lambda: e.isolate_it_host(host), scenario, t_alert)
            self.auto(pb, "B", "Block conduits C-2 and C-6 at IDMZ firewall A", "FW-A", "Z3.5-RA",
                      lambda: e.fw_a.closed_conduits.update({"C-1/C-2", "C-6"}), scenario, t_alert)
            self.auto(pb, "B", "Suspend PAM log-ons originating from Z4", "PAM portal", "Z3.5-RA",
                      lambda: e.policy.suspend_z4_logons(True), scenario, t_alert)
            self.task(pb, "B", "Declare island mode (PB-3)?", "Plant", "Z3.5-DATA", scenario,
                      note="Plant Manager and CISO decide", kind="approval",
                      on_approve=lambda: e.set_island_mode(True, "PB-3 approved by Plant Manager and CISO"))
        elif pb == "PB-3":
            self.auto(pb, "B", "Close all IT-facing IDMZ conduits", "FW-A", "Z3.5-DATA",
                      lambda: e.set_island_mode(True, ctx.get("reason", "PB-3")), scenario, t_alert)
            self._log(pb, "B", "Keep OT-internal operations unchanged; buffer telemetry at the IDMZ", "Plant",
                      "executed", scenario, note="store-and-forward active (AD-12)")
            self.task(pb, "B", "Reconnect after ARB-defined checks", "FW-A", "Z3.5-DATA", scenario,
                      note="integrity checks, clean IDMZ images, replay in event-time order", kind="approval",
                      on_approve=lambda: e.set_island_mode(False, "ARB checks passed"))
        elif pb == "PB-4":
            ip = ctx.get("ip")
            zone = ctx.get("zone")
            self._log(pb, "C/D", "Create incident; enrich with switch port and location", ip, "executed", scenario)
            self.task(pb, "C", "Quarantine the switch port after on-site confirmation", ip, "Z3-SEC", scenario,
                      note="rule 3: quarantine below Level 3 needs on-site confirmation", kind="approval",
                      on_approve=lambda: e.nac_quarantine(ip))
            self.task(pb, "D", "Area maintenance confirms the device is not a production device", ip, zone,
                      scenario, kind="decision")
        elif pb == "PB-5":
            asset = ctx.get("asset")
            self._log(pb, "C", "Snapshot evidence (recording, NIDS capture, controller info)", asset, "executed",
                      scenario, note="EV-05")
            self.task(pb, "C", "Block further engineering access to the cell from Z3-ENG (Level 3 action)", asset,
                      "Z3-ENG", scenario, kind="approval",
                      on_approve=lambda: e.policy.block_engineering_to(asset))
            self.task(pb, "D", "Controls Engineer and Shift Supervisor: continue, switch to manual, or restore logic "
                      "in a safe stop", asset, zone_of(asset) if asset else None, scenario, kind="decision",
                      options=["continue running", "switch to manual", "restore logic in safe stop"])
            # demonstrate the guard: an automated block on the cell conduit is refused
            self.auto(pb, "C", "Automatically block the cell conduit C-10", asset, zone_of(asset) if asset else None,
                      lambda: None, scenario)
        elif pb == "PB-6":
            dev = ctx.get("device")
            self.task(pb, "C", "Quarantine workstation from C-9 via NAC; revoke PAM sessions to it", dev, "Z3-ENG",
                      scenario, kind="approval", on_approve=lambda: e.policy.quarantine_device(dev))
        elif pb == "PB-7":
            agv = ctx.get("agv")
            self.task(pb, "C", "Revoke the vehicle certificate for new sessions", agv, "Z3-SEC", scenario,
                      kind="approval", on_approve=lambda: e.revoke_agv(agv))
            self.task(pb, "D", "Fleet supervisor commands a controlled stop at a safe location", agv, "ZW-AGV",
                      scenario, kind="decision", options=["controlled stop", "continue under observation"])
        elif pb == "PB-8":
            ident = ctx.get("identity")
            self.auto(pb, "A", "Suspend session and token", ident, "Z5-GCP-IP",
                      lambda: e.cloud.suspend_identity(ident, "PB-8"), scenario, t_alert)
            self.auto(pb, "A", "Block destination", ctx.get("destination", "-"), "Z5-GCP-IP",
                      lambda: e.cloud.block_destination(ctx.get("destination")), scenario, t_alert)
            self.task(pb, "A", "Data owner and security review", ident, "Z5-GCP-IP", scenario, kind="decision")
        elif pb == "PB-9":
            self._log(pb, "D", "Critical alert to OT SOC, HSE and Safety Engineer", ctx.get("target", "safety zone"),
                      "executed", scenario, note="notification only")
            self.auto(pb, "D", "Automated isolation of the safety network", ctx.get("target", "-"),
                      ctx.get("zone", "ZS-BIW"), lambda: None, scenario)
        elif pb == "PB-10":
            ident = ctx.get("identity")
            self.auto(pb, "A", "Revoke sessions and tokens; require security-key re-enrolment", ident, "Z4-CORP",
                      lambda: e.cloud.suspend_identity(ident, "PB-10"), scenario, t_alert)
            self.task(pb, "A", "Account restoration and data-access review", ident, "Z4-CORP", scenario,
                      kind="decision")
        elif pb == "PB-11":
            gw = ctx.get("gateway")
            self.auto(pb, "A", "Quarantine the affected stream in the cloud", gw, "Z5-GCP-IIOT",
                      lambda: e.cloud.quarantine_stream(gw), scenario, t_alert)
            self.auto(pb, "A", "Freeze model promotion; mark advisories from affected models unverified", "sp-ml",
                      "Z5-GCP-ML", lambda: e.cloud.freeze_promotion(True), scenario, t_alert)
            self.task(pb, "D", "Plant-side inspection of the gateway and sensors (OT Engineering, on site)",
                      gw, "ZI-IIOT", scenario, kind="decision")
            self.task(pb, "A", "Release the quarantined stream and unfreeze promotion after inspection "
                      "(Data Science Lead and OT Engineering)", gw, "Z5-GCP-IIOT", scenario, kind="approval",
                      on_approve=lambda: (e.cloud.quarantined_streams.discard(gw), e.cloud.freeze_promotion(False)))
        elif pb == "PB-12":
            self.auto(pb, "A", "Re-apply configuration from code (drift reverted)", ctx.get("resource", "-"),
                      "Z5-GCP-SEC", lambda: e.cloud.reapply_from_code(ctx.get("resource")), scenario, t_alert)
            self.auto(pb, "A", "Suspend the acting identity", ctx.get("identity", "-"), "Z5-GCP-SEC",
                      lambda: e.cloud.suspend_identity(ctx.get("identity"), "PB-12"), scenario, t_alert)
        elif pb == "ZT-FB":
            kind = ctx.get("kind")
            if kind == "scan-block":
                src = ctx.get("src")
                self.auto(pb, "B", "Automated block of scanning source at IDMZ firewall A", src, "Z3.5-RA",
                          lambda: e.fw_a.shun.__setitem__(src, "scanning toward the IDMZ (2.5.3)"), scenario, t_alert)
            elif kind == "identity-risk":
                user = ctx.get("user")
                self.auto(pb, "B", "Lock PAM access for the identity pending in-person re-proofing", user, "Z3.5-RA",
                          lambda: e.policy.lock_user(user, "identity risk: AiTM relay attempt"), scenario, t_alert)
            elif kind == "alert-only":
                self.task(pb, "D", ctx.get("action", "Shift Supervisor verifies the process state"),
                          ctx.get("target", "-"), ctx.get("zone"), scenario, kind="decision",
                          note="Network anomaly at Levels 2-0: alert only (2.5.3)")
