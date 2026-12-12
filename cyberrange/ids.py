"""Passive OT network intrusion detection (section 3.3.1) fed from TAP/SPAN
mirrors on conduit C-14, plus identity-plane and wireless detections.

Detection methods: communication-baseline deviation, protocol-function policy
violations, virtual-patch signature hits, process-variable anomaly, and
work-order annotation (deviations that coincide with an approved work order are
annotated instead of alerted, section 2.5.2).
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional

from . import modbus as mb
from .topology import ZONE_BY_ID, name_of, zone_of

# rule id -> (title, severity, ATT&CK technique, related scenario in section 3.3.1)
RULES = {
    "NIDS-01": ("Program download or logic change outside an approved window", "critical",
                "T0843 Program Download", "S-2, S-3"),
    "NIDS-02": ("Controller mode change or stop command", "critical", "T0858 Change Operating Mode / T0881 Service Stop", "S-3"),
    "NIDS-03": ("Write to a controller from a non-authorized source", "high",
                "T1692.001 Unauthorized Message: Command Message; T0836 Modify Parameter", "S-3"),
    "NIDS-04": ("New device or new communication pair in a cell", "high", "T0848 Rogue Master / T0864 Transient Cyber Asset", "S-1, S-6"),
    "NIDS-05": ("Firmware update activity", "critical", "T0857 System Firmware", "S-2"),
    "NIDS-06": ("Scanning or enumeration inside OT or toward the IDMZ", "high", "T1046 Network Service Discovery / T0846 Remote System Discovery", "S-1"),
    "NIDS-07": ("IT protocols in control zones (SMB, RDP) from unexpected sources", "high",
                "T1021.001 / T1021.002 Remote Services", "S-1"),
    "NIDS-08": ("Communication to or from the safety zone other than status reporting", "critical",
                "Precursor to T0880 Loss of Safety", "S-4"),
    "NIDS-09": ("AGV receiving commands from a source other than the fleet manager", "high",
                "T0860 Wireless Compromise; T1692.001", "S-6"),
    "NIDS-10": ("Bulk read of logic or recipes from engineering stations", "high", "T0845 Program Upload / T0882 Theft of Operational Information", "S-5"),
    "NIDS-11": ("Unsecured OPC UA sessions (SecurityMode None) or untrusted certificates; writes through the read-only proxy", "medium",
                "T0869 Standard Application Layer Protocol", "S-6"),
    "NIDS-12": ("Known exploit signature blocked by virtual patch", "high",
                "T0866 Exploitation of Remote Services / T0814 Denial of Service", "S-3"),
    "NIDS-13": ("Process variable outside process baseline", "high", "T0836 Modify Parameter / T0831 Manipulation of Control", "S-3"),
    "NIDS-14": ("Controller not answering supervisory polls (loss of view)", "high", "T0829 Loss of View / T0814", "S-3"),
    "NIDS-15": ("IDMZ boundary function attempted to initiate a session into OT (B-98)", "critical",
                "T0866 Exploitation of Remote Services (pivot, threat A1-E2)", "S-1"),
    "KRI-01": ("Flow from Level 4/5 toward an OT address (no route, dropped)", "medium",
               "AP-1 step 5: T1021 / T1210", "S-1"),
    "KRI-01-RED": ("Direct IT-to-OT path established", "critical", "AP-1", "S-1"),
    "NAC-01": ("Unknown device on a cell switch port (NAC quarantine VLAN)", "high", "T0864 Transient Cyber Asset", "S-1, S-6"),
    "ID-01": ("FIDO2 assertion with foreign origin: adversary-in-the-middle relay", "high",
              "T1557 Adversary-in-the-Middle; T1566.002 Spearphishing Link", "S-1"),
    "ID-02": ("Password-only or non-FIDO2 access attempt to the PAM gateway", "medium", "T1078 Valid Accounts", "S-1"),
    "ID-03": ("PAM session command outside work-order scope", "critical", "T0822 External Remote Services; T0843", "S-2"),
    "ID-04": ("Role not eligible for remote OT access", "medium", "T0859 Valid Accounts", "S-1"),
    "EDR-01": ("Ransomware behaviour on a corporate endpoint", "critical", "T1486 Data Encrypted for Impact", "S-1"),
    "WIDS-01": ("Rogue or impersonating access point", "high", "T1669 Wi-Fi Networks / T0860", "S-6"),
    "WIDS-02": ("De-authentication burst against AGV network", "high", "T1695.003 Block Communications: Wi-Fi", "S-6"),
    "XFER-01": ("Malicious or unapproved file blocked at the transfer gateway", "high", "T0873 Project File Infection", "S-1"),
    "BRK-01": ("MQTT client rejected: certificate not issued by the OT Device Issuing CA", "high",
               "T1692.002 Unauthorized Message: Reporting Message", "S-6"),
    "BRK-02": ("Telemetry quarantined by IDMZ validation (range, time, sequence, topic)", "medium",
               "T1692.002; T1565.001 Stored Data Manipulation", "S-6"),
    "BRK-03": ("Publish to a command topic denied (Sparkplug NCMD/DCMD)", "high", "T1692.001", "S-6"),
}


class NIDS:
    def __init__(self, engine):
        self.e = engine
        self.baseline_pairs: set[tuple[str, str]] = set()
        self.scan: dict[str, deque] = defaultdict(deque)
        self.last_alert: dict[tuple, float] = {}
        self.suppressed = 0
        self.process_limits = {
            ("PLC-BIW-01", "weld_current"): (8.5, 10.5),
            ("PLC-BIW-01", "electrode_temp"): (120, 240),
            ("PLC-BIW-02", "conveyor_speed"): (380, 520),
            ("PLC-PAINT-01", "booth_temp"): (20.0, 26.0),
            ("PLC-PAINT-01", "solvent_lel"): (0.0, 15.0),
            ("PLC-ASSY-07", "torque"): (40.0, 50.0),
        }
        self.process_state: dict[tuple, bool] = {}
        self.seed_baseline()

    def seed_baseline(self):
        for fw in self.e.cell_fws.values():
            for p in fw.policy:
                for s in p.src:
                    for d in p.dst:
                        self.baseline_pairs.add((s, d))

    # ------------------------------------------------------------------ alerting
    def alert(self, rule: str, *, src: Optional[str] = None, dst: Optional[str] = None, detail: str = "",
              scenario: Optional[str] = None, t_event: Optional[float] = None, severity: Optional[str] = None,
              conduit: Optional[str] = None, extra: Optional[dict] = None, dedupe: float = 3.0):
        title, sev, attck, scen = RULES.get(rule, (rule, "medium", "", ""))
        sev = severity or sev
        key = (rule, src, dst)
        now = time.time()
        if dedupe and now - self.last_alert.get(key, 0) < dedupe:
            self.suppressed += 1
            return None
        self.last_alert[key] = now
        zone = zone_of(dst) if dst else (zone_of(src) if src else None)
        details = {"rule": rule, "attck": attck, "scenario_ref": scen, "src": src, "dst": dst,
                   "src_name": name_of(src) if src else None, "dst_name": name_of(dst) if dst else None,
                   "zone": zone, "conduit": conduit, "detail": detail, "scenario": scenario,
                   "level": ZONE_BY_ID[zone].level if zone else None}
        if extra:
            details.update(extra)
        ev = self.e.bus.emit("alert", f"{rule}: {title}", sev, **details)
        if t_event is not None:
            self.e.metrics.detected(now - t_event)
        self.e.audit.append("alert", f"{rule} {title}", "OT NIDS" if rule.startswith(("NIDS", "KRI", "NAC")) else "detection",
                            outcome=sev, controls=["XW-05", "XW-24"], cm_rules=["CM-12"],
                            details={"src": src, "dst": dst, "detail": detail, "attck": attck})
        self.e.on_alert(rule, details, ev)
        return ev

    # ------------------------------------------------------------------ flows
    def observe_flow(self, f) -> None:
        if f.dst_zone and ZONE_BY_ID[f.dst_zone].kind == "safety" and f.src_zone != f.dst_zone:
            self.e.metrics.kri["KRI-10"] += 1
            self.alert("NIDS-08", src=f.src, dst=f.dst, detail=f"{f.app} {f.proto}/{f.port}: {f.reason}",
                       scenario=f.scenario, t_event=f.ts, conduit=f.conduit)
        if f.rule == "AD-9-NO-ROUTE":
            self.e.metrics.kri01_attempts += 1
            self.alert("KRI-01", src=f.src, dst=f.dst, detail=f"{f.app} {f.proto}/{f.port} dropped: {f.reason}",
                       scenario=f.scenario, t_event=f.ts, dedupe=1.0)
        if f.action == "allow" and f.src_zone and ZONE_BY_ID[f.src_zone].rank >= 4 and f.dst_zone and \
                ZONE_BY_ID[f.dst_zone].rank <= 3 and ZONE_BY_ID[f.dst_zone].kind != "idmz":
            self.e.metrics.kri["KRI-01"] += 1
            self.alert("KRI-01-RED", src=f.src, dst=f.dst, detail="flow from IT/cloud reached OT", scenario=f.scenario)
        if f.rule == "B-98":
            self.alert("NIDS-15", src=f.src, dst=f.dst, detail=f.reason, scenario=f.scenario, t_event=f.ts)
        if f.rule.startswith("AGV-FW-99"):
            self.alert("NIDS-09", src=f.src, dst=f.dst, detail=f.reason, scenario=f.scenario, t_event=f.ts)
        if f.app in ("rdp", "smb", "ssh") and f.dst_zone and ZONE_BY_ID[f.dst_zone].rank <= 3.5 and f.action == "deny":
            self.alert("NIDS-07", src=f.src, dst=f.dst, detail=f"{f.app} toward {f.dst_zone}: {f.reason}",
                       scenario=f.scenario, t_event=f.ts)
        # scanning: one source touching many destinations/ports quickly
        if f.action == "deny":
            q = self.scan[f.src]
            q.append((f.ts, f.dst, f.port))
            while q and f.ts - q[0][0] > 10:
                q.popleft()
            targets = {(d, p) for _, d, p in q}
            if len(targets) >= 4:
                self.alert("NIDS-06", src=f.src, dst=None,
                           detail=f"{len(targets)} destination/port pairs probed in 10 s",
                           scenario=f.scenario, t_event=q[0][0], dedupe=8.0)

    # ------------------------------------------------------------------ Modbus
    def observe_modbus(self, src: str, dst: str, req: mb.Request, verdict, scenario: Optional[str], t_event: float):
        fc, sub = req.function, req.sub_function
        desc = req.describe()
        if verdict.signature is not None:
            self.alert("NIDS-12", src=src, dst=dst, severity=verdict.signature.severity,
                       detail=f"{verdict.signature.id} {verdict.signature.description} -> {verdict.action}",
                       scenario=scenario, t_event=t_event, extra={"signature": verdict.signature.id})
        if verdict.dynamic is not None:
            self.e.bus.emit("alert", f"Annotated: {desc} matches {verdict.dynamic.work_order}", "info",
                            rule="WO-ANNOTATION", src=src, dst=dst, src_name=name_of(src), dst_name=name_of(dst),
                            zone=zone_of(dst), detail=f"approved JIT rule {verdict.dynamic.id}; no alert raised",
                            scenario=scenario, attck="", level="1-0")
            return
        if fc == mb.ENGINEERING and sub == mb.ENG_PROGRAM_DOWNLOAD:
            self.e.metrics.kri["KRI-07"] += 1
            self.alert("NIDS-01", src=src, dst=dst, detail=f"{desc} without a matching work order ({verdict.action})",
                       scenario=scenario, t_event=t_event)
        elif fc == mb.ENGINEERING and sub in (mb.ENG_STOP_CPU, mb.ENG_START_CPU):
            self.e.metrics.kri["KRI-07"] += 1
            self.alert("NIDS-02", src=src, dst=dst, detail=f"{desc} ({verdict.action})", scenario=scenario, t_event=t_event)
        elif fc == mb.ENGINEERING and sub == mb.ENG_FIRMWARE_UPDATE:
            self.e.metrics.kri["KRI-07"] += 1
            self.alert("NIDS-05", src=src, dst=dst, detail=f"{desc} ({verdict.action})", scenario=scenario, t_event=t_event)
        elif fc == mb.ENGINEERING and sub == mb.ENG_READ_PROGRAM and zone_of(src) != "Z3-ENG":
            self.alert("NIDS-10", src=src, dst=dst, detail=desc, scenario=scenario, t_event=t_event)
        elif fc in mb.WRITE_FUNCTIONS and verdict.action in ("deny", "would-deny"):
            self.alert("NIDS-03", src=src, dst=dst, detail=f"{desc} value={req.write_value} ({verdict.action})",
                       scenario=scenario, t_event=t_event)
        elif fc == mb.ENCAPSULATED_INTERFACE and zone_of(src) != "Z3-ENG":
            self.alert("NIDS-06", src=src, dst=dst, detail=f"device fingerprinting: {desc}", scenario=scenario,
                       t_event=t_event)
        if (src, dst) not in self.baseline_pairs:
            self.alert("NIDS-04", src=src, dst=dst, detail=f"first communication {name_of(src)} -> {name_of(dst)}",
                       scenario=scenario, t_event=t_event, dedupe=10.0)

    # ------------------------------------------------------------------ process
    def check_process(self, plant) -> None:
        for plc in plant.plcs.values():
            snap = plc.snapshot()
            for (pname, sig), (lo, hi) in self.process_limits.items():
                if pname != plc.name or sig not in snap["inputs"]:
                    continue
                v = snap["inputs"][sig]
                out = not (lo <= v <= hi) and plc.cpu_running and not plc.faulted
                key = (pname, sig)
                if out and not self.process_state.get(key):
                    self.alert("NIDS-13", src=None, dst=plc.ip,
                               detail=f"{pname}.{sig} = {v} outside baseline [{lo}, {hi}]",
                               scenario=self.e.current_scenario, dedupe=10.0)
                self.process_state[key] = out
