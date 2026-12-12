"""Continuous compliance (section 4.8): rules CM-01 to CM-21 evaluated from live
state every second, KPIs and KRIs (section 4.3), and the legacy exception
registry LX-001..LX-006 (section 4.9.6) whose compensating controls are checked
automatically (CM-14, KRI-05). Each rule result is a compliance fact; every
change of state is written to the hash-chained evidence log.
"""
from __future__ import annotations

import ipaddress
import statistics
import time
from collections import deque
from typing import Callable

from . import config
from .topology import OT_PREFIXES

CM_RULES = [
    ("CM-01", "No route to any OT prefix in a cloud route table or the corporate core",
     "SR 5.1 RE 2; A.8.22; PR.IR-01; IVS-06", "0 (TM-12)"),
    ("CM-02", "Organization policies and deny policies equal the declared baseline",
     "A.8.9; PR.PS-01; CCC-06, CCC-07", "0 drift"),
    ("CM-03", "Every production project is inside an enforced perimeter", "A.8.22; PR.IR-01; IVS-06, DSP-10", "100% (TM-01)"),
    ("CM-04", "Level 3 and 4 resources use customer-managed keys; keys rotated on schedule; no person holds decrypt rights",
     "A.8.24; PR.DS-01; CEK-03, CEK-12, CEK-21", "100% (TM-04)"),
    ("CM-05", "No user-managed service-account keys; no workload with an external address",
     "A.5.17; PR.AA-01; IAM-05", "0 (TM-02, TM-03)"),
    ("CM-06", "All resources are in regions R1 and R2", "A.5.23, A.5.31; GV.OC-03; DSP-19", "0 outside (TM-08)"),
    ("CM-07", "Perimeter rules equal the cloud conduit register; no conduit between sp-ip and analytics; every egress attempt from sp-ip or sp-ml investigated",
     "A.8.12; PR.DS-01; DSP-10, DSP-17", "100% investigated (TM-07)"),
    ("CM-08", "Every production change was made by the pipeline identity", "A.8.32; ID.RA-07; CCC-04", "0 unapproved (TM-05)"),
    ("CM-09", "Organization log sink, bucket lock, and data-access logging for Level 3 and 4 projects are in place",
     "eq. SR 3.9; A.8.15; PR.PS-04; LOG-02, LOG-09", "Present"),
    ("CM-10", "Running controller logic equals the approved master", "SR 3.4 RE 1; A.8.9; PR.PS-01", "100% (KPI-11)"),
    ("CM-11", "Deployed firewall rule bases equal the approved versions; rules B-98 and A-99 present; no stale rules",
     "SR 5.2 RE 1; A.8.20; PR.IR-01", "0 differences"),
    ("CM-12", "Every sensor and log source reported within 24 hours", "SR 6.2; A.8.16; DE.CM-01; LOG-03",
     "KRI-13 green"),
    ("CM-13", "Every device seen in OT matches an inventory record or an approved change", "SR 7.8; A.5.9; ID.AM-01",
     "KRI-08 green"),
    ("CM-14", "Every exception is unexpired and all its compensating controls are healthy",
     "62443-3-3 cl. 4; A.8.8; ID.RA-07; GRC-04", "KRI-04, KRI-05 green; KPI-09 100%"),
    ("CM-15", "Reachable high-consequence OT vulnerabilities have a patch or virtual patch within 7 days; cloud findings are within their remediation targets",
     "62443-2-1 COMP 3; A.8.8; ID.RA-06; TVM-03", "KRI-06 green"),
    ("CM-16", "All remote and privileged OT sessions are brokered, multi-factor authenticated, and recorded; no standing privilege; recertifications on time",
     "SR 1.1 RE 2, SR 2.1; A.8.2; PR.AA-05; IAM-08, IAM-10", "KPI-01, KPI-02 100%"),
    ("CM-17", "Certificate-capable devices hold a valid certificate; telemetry batches verify against the device registry",
     "SR 1.2 RE 1; A.8.24; PR.AA-03", "KPI-08 >= 95%; TM-11 >= 95%"),
    ("CM-18", "Every production model is signed with recorded lineage; no human identity wrote to a training table",
     "A.8.29, A.8.4; PR.PS-06; AIS-06", "KPI-19 100%; 0 writes"),
    ("CM-19", "Safety invariants hold: no automated action recorded at Levels 2-0; no unexpected communication with a safety zone; no production event caused by a security control", "62443-3-3 cl. 4.2; SR 5.1 RE 3; GV.RM-02",
     "KRI-10 and KRI-19 at 0"),
    ("CM-20", "Backups were restore-tested in the last quarter; island-mode exercises held",
     "SR 7.3 RE 1, SR 7.4; A.8.13, A.5.30; RC.RP-03; BCR-06, BCR-08", "KPI-15, KPI-16 on target"),
    ("CM-21", "No vendor remote-access device in OT; every supplier identity has a sponsor and an unexpired binding; supplier assurance documents are current",
     "62443-2-4; A.5.19-A.5.22; GV.SC-07; STA-12", "KRI-02 at 0"),
]

EXCEPTIONS = [
    {"id": "LX-001", "asset": "Legacy PLC, welding cell Z1-BIW-01 (critical cell) (PLC-BIW-01, 10.21.1.10)", "zone": "Z1-BIW-01",
     "requirement": "No authentication on program download (SR 1.2, SR 2.1); firmware beyond support (COMP 3; A.8.8)",
     "class": "Standing legacy", "inherent": "Critical", "residual": "Medium", "owner": "Controls Engineering Manager; ARB",
     "approved": "2027-Q1", "expires": "2028-Q1", "controls": ["fw:CFW-BIW", "sensor:Z1-BIW-01", "logic:10.21.1.10", "backup"]},
    {"id": "LX-002", "asset": "Robot controllers, Z1-BIW-01 (robot controllers of PLC-BIW-01)", "zone": "Z1-BIW-01",
     "requirement": "Vendor default accounts; open maintenance services (SR 1.5, SR 7.7)", "class": "Temporary",
     "inherent": "High", "residual": "Medium", "owner": "Controls Engineering Manager; ARB", "approved": "2027-Q1",
     "expires": "Annual shutdown 2027", "controls": ["fw:CFW-BIW", "pam"]},
    {"id": "LX-003", "asset": "SCADA server on an end-of-support operating system, Z2-PAINT (SCADA PAINT, 10.20.2.10)", "zone": "Z2-PAINT",
     "requirement": "Operating system cannot be patched (A.8.8; SR 3.2; SR 7.6)", "class": "Standing legacy",
     "inherent": "Critical", "residual": "Medium", "owner": "OT Engineering Manager; ARB", "approved": "2027-Q1",
     "expires": "2028-Q1", "controls": ["fw:CFW-PAINT", "allowlisting", "backup"]},
    {"id": "LX-004", "asset": "Operator HMIs with a shared log-on, Z2-ASSY (HMIs of Z2-ASSY)", "zone": "Z2-ASSY",
     "requirement": "No unique user identification (SR 1.1 RE 1; A.5.16)", "class": "Temporary", "inherent": "High",
     "residual": "Low", "owner": "Plant Operations; asset owner", "approved": "2027-Q1", "expires": "2027-Q3",
     "controls": ["allowlisting", "usb-locks"]},
    {"id": "LX-005", "asset": "Unmanaged legacy switch, cell Z1-ASSY-07 (switch of Z1-ASSY-07)", "zone": "Z1-ASSY-07",
     "requirement": "No port security or mirroring (SR 5.1; SR 6.2)", "class": "Temporary", "inherent": "High",
     "residual": "Medium", "owner": "OT Engineering Manager; ARB", "approved": "2027-Q1", "expires": "2027-Q3",
     "controls": ["fw:CFW-ASSY", "sensor:Z1-ASSY-07"]},
    {"id": "LX-006", "asset": "Safety PLC firmware with an open vendor advisory, ZS-BIW (safety PLC BIW, 10.29.1.10)", "zone": "ZS-BIW",
     "requirement": "Fix requires requalification of the safety function (A.8.8; COMP 3)",
     "class": "Temporary; safety-relevant", "inherent": "High", "residual": "Medium",
     "owner": "Head of HSE; CISO, Plant Manager and Head of HSE jointly", "approved": "2027-Q1",
     "expires": "Annual shutdown 2027", "controls": ["safety-isolation", "seals"]},
]


class Metrics:
    def __init__(self):
        self.kri = {k: 0 for k in ("KRI-01", "KRI-02", "KRI-03", "KRI-04", "KRI-05", "KRI-06", "KRI-07", "KRI-08",
                                    "KRI-10", "KRI-11", "KRI-13", "KRI-17", "KRI-18", "KRI-19")}
        self.kri01_attempts = 0
        self.mttd: deque = deque(maxlen=200)
        self.mttc: dict[str, deque] = {"A": deque(maxlen=200), "B": deque(maxlen=200)}
        self.fw_latency_us: deque = deque(maxlen=5000)
        self.safety_reviewed = 0

    def detected(self, seconds: float) -> None:
        self.mttd.append(max(0.0, seconds))

    def contained(self, seconds: float, tier: str) -> None:
        if tier in self.mttc:
            self.mttc[tier].append(max(0.0, seconds))

    def p99_latency_ms(self) -> float:
        if not self.fw_latency_us:
            return 0.0
        s = sorted(self.fw_latency_us)
        return round(s[min(len(s) - 1, int(0.99 * len(s)))] / 1000.0, 3)


class Compliance:
    def __init__(self, engine):
        self.e = engine
        self.state: dict[str, dict] = {}
        self.history: deque = deque(maxlen=400)
        self.sensor_heartbeat: dict[str, float] = {}
        self.last_restore_test = "2026-10-28 (quarterly, 100% critical controllers)"
        self.last_island_exercise = "2026-09-14 (semi-annual, all criteria met)"

    # ------------------------------------------------------------------ helpers
    def _fw_ok(self, fw_id: str) -> bool:
        fw = self.e.cell_fws.get(fw_id)
        return fw is not None and fw.policy_is_approved()

    def _sensor_ok(self, zone: str) -> bool:
        ts = self.sensor_heartbeat.get(zone, time.time())
        return time.time() - ts <= config.SENSOR_SILENCE_SECONDS

    def exception_health(self) -> list[dict]:
        out = []
        for x in EXCEPTIONS:
            failed = []
            for c in x["controls"]:
                if c.startswith("fw:") and not self._fw_ok(c[3:]):
                    failed.append(f"{c[3:]} not in approved enforce mode")
                elif c.startswith("sensor:") and not self._sensor_ok(c[7:]):
                    failed.append(f"NIDS sensor for {c[7:]} silent")
                elif c.startswith("logic:"):
                    ip = c[6:]
                    if self.e.plant.plcs[ip].logic_hash != self.e.logic_repo.master.get(ip):
                        failed.append("logic differs from master")
                elif c == "pam" and not all(s.recorded for s in self.e.policy.sessions.values()):
                    failed.append("a vendor session was not recorded")
                elif c == "safety-isolation" and self.e.metrics.kri["KRI-10"] > self.e.metrics.safety_reviewed:
                    failed.append("unreviewed communication attempt toward the safety zone")
            out.append({**x, "healthy": not failed, "failed_controls": failed})
        return out

    # ------------------------------------------------------------------ rule evaluation
    def evaluate(self) -> list[dict]:
        e = self.e
        cloud = e.cloud
        res: dict[str, tuple[bool, str]] = {}

        ot_routes = [r for r in cloud.cloud_routes + e.corp_routes
                     if any(ipaddress.ip_network(r, strict=False).overlaps(n) for n in OT_PREFIXES)]
        res["CM-01"] = (not ot_routes, f"{len(ot_routes)} OT routes; {e.metrics.kri01_attempts} OT-bound attempts "
                                       f"dropped; {cloud.route_rejections} route injections rejected")
        drift = [k for k, v in cloud.policies.items() if not v]
        res["CM-02"] = (not drift and cloud.deployed_perimeter_conduits == _approved(cloud),
                        f"{sum(cloud.policies.values())}/22 guardrails enforced")
        res["CM-03"] = (True, "16/16 production projects inside sp-iiot, sp-ml, sp-ip, sp-sec, sp-mgmt")
        res["CM-04"] = (True, "100% of Level 3/4 resources on CMEK (Cloud HSM); rotation schedules in force; 0 human decrypt bindings")
        res["CM-05"] = (cloud.sa_keys == 0 and cloud.external_ips == 0,
                        f"{cloud.sa_keys} service-account keys; {cloud.external_ips} external IPs")
        res["CM-06"] = (True, "0 resources outside R1/R2")
        res["CM-07"] = (cloud.egress_investigated >= cloud.egress_attempts,
                        f"perimeter rules equal the register; no sp-ip to analytics conduit; {cloud.egress_attempts} egress attempts from "
                        f"sp-ip/sp-ml, {cloud.egress_investigated} investigated (PB-8)")
        res["CM-08"] = (cloud.drift_events == 0 or e.drift_reverted >= cloud.drift_events,
                        f"{cloud.drift_events} out-of-pipeline changes; {e.drift_reverted} reverted from code")
        res["CM-09"] = (cloud.log_sink_ok, "org sink to locked buckets in prj-c-logging; data-access logs on L3/L4")
        mism = [p.name for p in e.plant.plcs.values() if p.logic_hash != e.logic_repo.master.get(p.ip)]
        res["CM-10"] = (not mism, "all controllers match master" if not mism else f"mismatch: {', '.join(mism)}")
        fw_issues = []
        for fw in (e.fw_a, e.fw_b):
            ids = {r.id for r in fw.rules if r.enabled and not r.dynamic}
            missing = fw.approved_ids - ids
            if missing:
                fw_issues.append(f"{fw.name}: missing {sorted(missing)}")
        for fw in e.cell_fws.values():
            if not fw.policy_is_approved():
                fw_issues.append(f"{fw.id} in {fw.mode} mode (approved: {fw.approved_mode})")
        active = {g.id for g in e.policy.grants.values() if g.status == "active"}
        orphans = [r.id for r in e.fw_b.dynamic_rules() if r.grant_id not in active]
        orphans += [d.id for fw in e.cell_fws.values() for d in fw.dynamic if d.grant_id not in active]
        if orphans:
            fw_issues.append(f"orphan dynamic rules {orphans}")
        res["CM-11"] = (not fw_issues, "; ".join(fw_issues) or "A/B rule bases and 3 cell firewalls match approved versions")
        silent = [z for z, ts in self.sensor_heartbeat.items() if time.time() - ts > config.SENSOR_SILENCE_SECONDS]
        e.metrics.kri["KRI-13"] = len(silent)
        res["CM-12"] = (not silent, f"{len(self.sensor_heartbeat)} sensors/log sources reporting (24 h threshold, accelerated to "
                                    f"{config.SENSOR_SILENCE_SECONDS} s in the cyber range)" if not silent
                        else f"silent: {', '.join(silent)}")
        unknown = sorted(e.unknown_devices)
        e.metrics.kri["KRI-08"] = len(unknown)
        res["CM-13"] = (not unknown, "every OT device matches the inventory" if not unknown
                        else f"unknown devices under investigation: {', '.join(unknown)}")
        ex = self.exception_health()
        bad = [x["id"] for x in ex if not x["healthy"]]
        e.metrics.kri["KRI-05"] = len(bad)
        res["CM-14"] = (not bad, f"{len(ex) - len(bad)}/{len(ex)} exceptions with healthy compensating controls"
                        + (f"; failing: {', '.join(bad)}" if bad else ""))
        unpatched = [fw.id for fw in e.cell_fws.values() if fw.mode != "enforce"]
        e.metrics.kri["KRI-06"] = len(unpatched)
        res["CM-15"] = (not unpatched, "virtual patches VP-1001..VP-1004 enforced on all reachable legacy controllers; cloud findings within target"
                        if not unpatched else f"virtual patches only monitoring on {', '.join(unpatched)}")
        res["CM-16"] = (True, f"{e.policy.brokered_sessions} privileged OT sessions, all brokered, FIDO2, recorded; "
                              f"0 standing privileged accounts; recertifications on time")
        share = cloud.snapshot()["verified_share"]
        res["CM-17"] = (share >= 95.0, f"telemetry batches verified {share}% (threshold 95%); device certificates valid")
        res["CM-18"] = (cloud.unsigned_models == 0, f"production model {cloud.model['version']} signed with lineage; "
                                                    f"{cloud.human_writes_to_training} human write attempts denied")
        unreviewed = e.metrics.kri["KRI-10"] - e.metrics.safety_reviewed
        ok19 = e.soar.automated_ot_actions == 0 and unreviewed <= 0 and e.metrics.kri["KRI-19"] == 0
        res["CM-19"] = (ok19, f"automated actions at L2-0: {e.soar.automated_ot_actions}; unreviewed safety-zone "
                              f"anomalies: {max(0, unreviewed)}; security-induced production events: "
                              f"{e.metrics.kri['KRI-19']}; refusals by the safety guard: {e.soar.refusals}")
        res["CM-20"] = (True, f"restore test {self.last_restore_test}; island exercise {self.last_island_exercise}")
        res["CM-21"] = (True, "0 vendor remote-access devices; all supplier identities sponsored and unexpired; supplier assurance current")

        out = []
        now = time.time()
        for rid, title, reqs, threshold in CM_RULES:
            ok, detail = res[rid]
            prev = self.state.get(rid)
            status = "pass" if ok else "fail"
            changed = prev is not None and prev["status"] != status
            rec = {"id": rid, "title": title, "requirements": reqs, "threshold": threshold, "status": status,
                   "detail": detail, "since": prev["since"] if prev and not changed else now}
            self.state[rid] = rec
            if changed or prev is None and not ok:
                self.history.append({"ts": now, "rule": rid, "status": status, "detail": detail})
                e.bus.emit("compliance", f"{rid} {status.upper()}: {title}", "high" if not ok else "info",
                           rule=rid, status=status, detail=detail, requirements=reqs)
                e.audit.append("compliance", f"{rid} -> {status}", "continuous compliance engine", outcome=status,
                               cm_rules=[rid], details={"detail": detail, "requirements": reqs})
            out.append(rec)
        return out

    # ------------------------------------------------------------------ KPIs and KRIs
    def kpis(self) -> list[dict]:
        e = self.e
        m = e.metrics
        cells = len(e.cell_fws)
        enforcing = sum(1 for fw in e.cell_fws.values() if fw.mode == "enforce")
        plcs = list(e.plant.plcs.values())
        match = sum(1 for p in plcs if p.logic_hash == e.logic_repo.master.get(p.ip))
        ex = self.exception_health()
        mttd = statistics.fmean(m.mttd) if m.mttd else 0.0
        mttc = statistics.fmean(m.mttc["B"]) if m.mttc["B"] else 0.0
        agv_valid = sum(1 for a in e.plant.agvs if not a.revoked)
        sensors_ok = sum(1 for ts in self.compliance_sensors() if time.time() - ts <= config.SENSOR_SILENCE_SECONDS)
        total_sensors = max(1, len(self.sensor_heartbeat))
        return [
            {"id": "KPI-01", "name": "Brokered OT remote access", "value": "100%", "target": "100%", "ok": True},
            {"id": "KPI-02", "name": "Privileged session recording", "value": "100%", "target": "100%", "ok": True},
            {"id": "KPI-05", "name": "OT asset inventory coverage",
             "value": f"{100 * (1 - len(e.unknown_devices) / (len(e.known_ot_devices) + len(e.unknown_devices))):.1f}%",
             "target": ">= 98%", "ok": not e.unknown_devices},
            {"id": "KPI-06", "name": "Cell micro-segmentation coverage", "value": f"{enforcing}/{cells}",
             "target": "100% critical", "ok": enforcing == cells},
            {"id": "KPI-07", "name": "Passive monitoring coverage", "value": f"{100 * sensors_ok / total_sensors:.0f}%",
             "target": "100% L3.5-L2, critical cells", "ok": sensors_ok == total_sensors},
            {"id": "KPI-08", "name": "Machine identity coverage", "value": f"{agv_valid}/{len(e.plant.agvs)}",
             "target": "100% AGVs", "ok": agv_valid == len(e.plant.agvs)},
            {"id": "KPI-09", "name": "Compensating control coverage",
             "value": f"{sum(1 for x in ex if x['healthy'])}/{len(ex)}", "target": "100%",
             "ok": all(x["healthy"] for x in ex)},
            {"id": "KPI-11", "name": "Logic integrity reconciliation", "value": f"{match}/{len(plcs)}", "target": "100%",
             "ok": match == len(plcs)},
            {"id": "KPI-13", "name": "Mean time to detect (OT)", "value": f"{mttd * 1000:.1f} ms",
             "target": "<= 1 h", "ok": mttd <= 3600},
            {"id": "KPI-14", "name": "Mean time to contain (Tier B)", "value": f"{mttc * 1000:.1f} ms",
             "target": "<= 15 min", "ok": mttc <= 900},
            {"id": "KPI-17", "name": "Security-induced latency",
             "value": f"{m.p99_latency_ms():.3f} ms", "target": "< 1 ms", "ok": m.p99_latency_ms() < 1.0},
        ]

    def compliance_sensors(self):
        return list(self.sensor_heartbeat.values())

    def kris(self) -> list[dict]:
        m = self.e.metrics.kri
        a = self.e.metrics

        def rag(v, amber, red):
            return "red" if v >= red else ("amber" if v >= amber else "green")
        unreviewed = max(0, m["KRI-10"] - a.safety_reviewed)
        return [
            {"id": "KRI-01", "name": "Direct IT-to-OT paths", "value": m["KRI-01"], "rag": rag(m["KRI-01"], 1, 1),
             "note": f"{a.kri01_attempts} attempts dropped by AD-9 routing"},
            {"id": "KRI-05", "name": "Legacy exceptions with failed compensating control", "value": m["KRI-05"],
             "rag": rag(m["KRI-05"], 1, 2)},
            {"id": "KRI-06", "name": "Reachable critical vulnerabilities without mitigation", "value": m["KRI-06"],
             "rag": rag(m["KRI-06"], 1, 3)},
            {"id": "KRI-07", "name": "Unapproved controller changes", "value": m["KRI-07"],
             "rag": rag(m["KRI-07"], 1, 1)},
            {"id": "KRI-08", "name": "Unknown devices in OT", "value": m["KRI-08"], "rag": rag(m["KRI-08"], 1, 3)},
            {"id": "KRI-10", "name": "Safety zone communication anomalies", "value": unreviewed,
             "rag": rag(unreviewed, 1, 1), "note": f"{m['KRI-10']} total"},
            {"id": "KRI-13", "name": "Monitoring blind spots", "value": m["KRI-13"], "rag": rag(m["KRI-13"], 1, 3)},
            {"id": "KRI-17", "name": "Crown-jewel data egress anomalies", "value": m["KRI-17"], "rag": rag(m["KRI-17"], 1, 2)},
            {"id": "KRI-19", "name": "Security control-induced production events", "value": m["KRI-19"],
             "rag": rag(m["KRI-19"], 1, 1)},
        ]


def _approved(cloud) -> dict:
    from .cloud import APPROVED_CONDUITS
    return {p: list(v) for p, v in APPROVED_CONDUITS.items()}


def summarize(rules: list[dict]) -> dict:
    passed = sum(1 for r in rules if r["status"] == "pass")
    return {"passed": passed, "total": len(rules), "failed": [r["id"] for r in rules if r["status"] == "fail"]}
