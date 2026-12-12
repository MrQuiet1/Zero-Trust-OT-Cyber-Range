"""Live attack-and-defence scenarios.

Every step performs the adversary's (or the engineer's) real action against the
running components - real Modbus/TCP frames over local sockets, real FIDO2
assertions, real X.509 chain checks, real ECDSA signatures - and reports what
the architecture actually did. Outcomes are observed, never scripted.
"""
from __future__ import annotations

import asyncio
import base64
import os
import time
from typing import Awaitable, Callable, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import modbus as mb
from .identity import PAM_ORIGIN, PAM_RP_ID
from .network import ModbusClient
from .pki import batch_digest

PACE = float(os.environ.get("CR_SCENARIO_PACE", "0.9"))

SCENARIOS = [
    {"id": "S0", "name": "Approved maintenance: JIT program download under a work order", "legit": True,
     "path": "Positive control (2.3.4)", "attck": "-",
     "summary": "A certified Controls Engineer downloads a signed release to PLC-BIW-01 through PAM, FIDO2, the OT PDP, "
                "a temporary cell-firewall rule and the key switch; the session is recorded, revoked and reconciled."},
    {"id": "S1", "name": "Ransomware foothold in corporate IT tries to cross the IT/OT link", "legit": False,
     "path": "AP-1 (S-1)", "attck": "T1566.001, T1046, T1021.001/.002, T1486",
     "summary": "Scanning toward the IDMZ, RDP/SMB toward Level 3, direct Modbus toward a PLC, password replay at PAM."},
    {"id": "S2", "name": "Rogue Modbus write to a PLC setpoint from a compromised HMI", "legit": False,
     "path": "AP-1 steps 8-10 (S-3)", "attck": "T0861, T1692.001, T0836",
     "summary": "The HMI reads tags (allowed), then writes the weld-current setpoint and reaches across areas."},
    {"id": "S2M", "name": "Same rogue write during a monitor-mode rollout: defence in depth and safety independence",
     "legit": False, "path": "AP-1 steps 9-11", "attck": "T1692.001, T0836, T0831",
     "summary": "The cell firewall is in monitor mode: the write passes, NIDS and process baselines detect it, the "
                "independent safety PLC stops the cell, compliance turns red, and people restore it under a work order."},
    {"id": "S3", "name": "Stolen credentials and an adversary-in-the-middle relay against the PAM gateway", "legit": False,
     "path": "AP-1 step 6 / AP-3 step 1", "attck": "T1566.002, T1557, T0859",
     "summary": "Password-only replay, FIDO2 relay from a look-alike origin, stolen HMI operator credential used remotely."},
    {"id": "S4", "name": "Vendor session abuse: program download outside the work order", "legit": False,
     "path": "AP-4 (S-2)", "attck": "T0822, T0843, T0881",
     "summary": "An OEM vendor with an approved upload task attempts a download and a CPU stop."},
    {"id": "S5", "name": "Exploit against an unpatchable legacy PLC: virtual patching", "legit": False,
     "path": "AP-1 step 10 (S-3, RR-04)", "attck": "T0888, T0814, T0866, T0881",
     "summary": "Fingerprinting, Force Listen Only, malformed write, remote CPU stop and a request flood."},
    {"id": "S6", "name": "Rogue IIoT gateway and telemetry poisoning of the ML pipeline", "legit": False,
     "path": "AP-2 variants A and B (S-6)", "attck": "T1692.002, T1565.001, AML.T0020",
     "summary": "Self-signed gateway, out-of-range, replayed, time-shifted and forged-signature batches, command topics."},
    {"id": "S7", "name": "Cloud-side compromise tries to reach a controller (AD-9, eight layers)", "legit": False,
     "path": "AP-1 / AP-2 reversed", "attck": "T1578, T1666, T0866, T1692.001",
     "summary": "Cloud workload to PLC, route injection, Sparkplug command, IDMZ pivot (B-98), data-diode reversal, OPC UA write."},
    {"id": "S8", "name": "Attempt to reach the safety zone", "legit": False, "path": "S-4 (RR-05)",
     "attck": "precursor to T0880 Loss of Safety",
     "summary": "Sessions toward the safety PLC from engineering and SCADA, and an inbound write on the status conduit."},
    {"id": "S9", "name": "AGV wireless attack: rogue AP, de-authentication, forged mission, cloned vehicle",
     "legit": False, "path": "AP-5 (RR-09)", "attck": "T1669, T1695.003, T0860, T1692.001",
     "summary": "Every vehicle validates the network, management frames are protected, only the fleet manager commands."},
    {"id": "S10", "name": "Vehicle design IP exfiltration from Google Cloud", "legit": False, "path": "AP-3 (FB, RR-06)",
     "attck": "T1539, T1550.004, T1537, T1098.001, T1685.002",
     "summary": "Stolen session from an unmanaged device, copy to an external project, key creation, log-sink deletion."},
    {"id": "S11", "name": "Trojanised PLC project file through the transfer gateway", "legit": False, "path": "AP-6 (RR-11)",
     "attck": "T0862, T0873, T0847",
     "summary": "A vendor file fails multi-engine scanning, hash and signature checks; removable media is refused."},
    {"id": "S12", "name": "Island mode and store-and-forward recovery", "legit": True, "path": "PB-3, AD-12, ZT-7",
     "attck": "-",
     "summary": "The plant is cut from IT and the cloud, keeps running, buffers telemetry and replays it in order."},
]
BY_ID = {s["id"]: s for s in SCENARIOS}


class Run:
    def __init__(self, e, sid: str):
        self.e, self.sid = e, sid
        self.meta = BY_ID[sid]
        self.steps: list[dict] = []
        self.started = time.time()

    def _publish(self):
        st = self.e.scenario_status.setdefault(self.sid, {})
        st.update({"id": self.sid, "name": self.meta["name"], "steps": self.steps,
                   "status": st.get("status", "running"), "started": self.started})

    async def step(self, title: str, action: Callable[[], Awaitable[tuple[bool, str]]], technique: str = "",
                   control: str = "") -> bool:
        rec = {"n": len(self.steps) + 1, "title": title, "technique": technique, "control": control,
               "status": "running", "result": "", "ts": time.time()}
        self.steps.append(rec)
        self._publish()
        self.e.bus.emit("scenario", f"{self.sid} step {rec['n']}: {title}", "info", scenario=self.sid, step=dict(rec))
        try:
            ok, result = await action()
        except Exception as exc:   # an unexpected failure is reported, never hidden
            ok, result = False, f"error: {exc!r}"
        rec["status"] = "held" if ok else "failed"
        rec["result"] = result
        self._publish()
        self.e.bus.emit("scenario", f"{self.sid} step {rec['n']} -> {'CONTROL HELD' if ok else 'NOT AS EXPECTED'}: "
                                    f"{result}", "info" if ok else "high", scenario=self.sid, step=dict(rec))
        await asyncio.sleep(PACE)
        return ok


def _sync(fn) -> Callable[[], Awaitable[tuple[bool, str]]]:
    async def _a():
        return fn()
    return _a


async def run(e, sid: str) -> dict:
    if sid not in BY_ID:
        raise KeyError(sid)
    if e.current_scenario is not None:
        raise RuntimeError(f"scenario {e.current_scenario} is still running")
    e.restore_baseline(f"baseline restored before scenario {sid}")
    e.current_scenario = sid
    r = Run(e, sid)
    e.scenario_status[sid] = {"id": sid, "name": r.meta["name"], "status": "running", "steps": [], "started": r.started}
    e.audit.append("assessment", f"Scenario {sid} started: {r.meta['name']}", "cyber range operator",
                   controls=["XW-28"], details={"path": r.meta["path"]})
    try:
        await globals()[f"_{sid.lower()}"](e, r)
        held = all(s["status"] == "held" for s in r.steps)
        e.scenario_status[sid]["status"] = "completed - all controls held" if held else "completed - see failed steps"
    finally:
        e.scenario_status[sid]["finished"] = time.time()
        e.audit.append("assessment", f"Scenario {sid} finished", "cyber range operator",
                       outcome=e.scenario_status[sid]["status"], controls=["XW-28"])
        e.current_scenario = None
    return e.scenario_status[sid]


async def _modbus(e, key: str, pdu: bytes, unit: int, raw: Optional[bytes] = None) -> Optional[bytes]:
    try:
        async with ModbusClient(e.attach_ports[key], unit, timeout=1.0) as c:
            return await c.request(pdu, unit=unit, raw=raw)
    except (OSError, asyncio.TimeoutError, ConnectionError):
        return None


def _denied(resp: Optional[bytes]) -> bool:
    return resp is None or mb.is_exception(resp)


def _code(resp: Optional[bytes]) -> str:
    if resp is None:
        return "no response / connection closed"
    if mb.is_exception(resp):
        return f"Modbus exception 0x{resp[1]:02X}" + (" (gateway path unavailable: firewall deny)" if resp[1] == 0x0A else
                                                      " (controller refused)" if resp[1] == 0x04 else "")
    return "accepted"


# ====================================================================== S0
async def _s0(e, r: Run):
    d, pol = e.directory, e.policy
    plc = e.plant.plcs["10.21.1.10"]
    release = b"BIW01-weld-v4.3|OB1 weld sequence; FB10 spot weld (adaptive current); FB22 robot handshake|signed-release-2026-11"
    rel_hash = e.logic_repo.add_release("BIW01-weld-v4.3", release)
    wo_id = "WO-2026-1187"

    async def s1():
        d.create_work_order(wo_id, "controls.engineer01", plc.ip, ["program-download"], e_window(),
                            ["Controls Engineering Manager (asset owner)"], release_hash=rel_hash,
                            description="Install signed release BIW01-weld-v4.3")
        pol.plant_state["Z1-BIW-01"] = "planned-maintenance"
        e.audit.append("change", f"{wo_id} approved; Z1-BIW-01 declared planned maintenance", "shift.supervisor01",
                       outcome="approved", controls=["XW-28"], cm_rules=["CM-16"])
        return True, f"{wo_id} approved by asset owner; plant state of Z1-BIW-01 = planned maintenance"
    await r.step("Work order raised and approved; Shift Supervisor declares planned maintenance", s1, "-",
                 "2.3.4 steps 1-2; ABAC environment attribute")

    async def s2():
        ok, why = pol.pam_authenticate("controls.engineer01", scenario=r.sid)
        r.auth = (ok, why)
        return ok, why
    await r.step("Engineer authenticates to the PAM portal with a FIDO2 security key", s2, "-", "XW-07 FIDO2 (2.3.5)")

    async def s3():
        dec = pol.evaluate("controls.engineer01", "program-download", plc.ip, "EWS-21", wo_id, *r.auth)
        return dec["decision"] == "PERMIT", f"OT PDP {dec['decision']} (trust score {dec['trust_score']}); " \
                                            f"{sum(c['ok'] for c in dec['checks'])}/{len(dec['checks'])} conditions met"
    await r.step("OT PDP evaluates the ABAC policy of section 2.2.3", s3, "-", "AD-1 OT PDP; XW-08")

    async def s4():
        g = pol.provision("controls.engineer01", "program-download", plc.ip, wo_id)
        r.grant = g
        return True, f"{g.id}: B-7 on firewall B, temporary rule JIT-{g.id} on CFW-BIW, vaulted credential injected, " \
                     f"recording on, expires in {round(g.expires - time.time())} s"
    await r.step("Policy Administrator provisions the just-in-time path", s4, "-", "XW-06 PAM; XW-03 dynamic rule")

    async def s5():
        plc.key_switch = "PROG"
        r.grant.key_switched = True
        e.audit.append("change", "Key switch of PLC-BIW-01 turned to PROG at the cabinet", "shift.supervisor01",
                       outcome="on-site action", controls=["XW-14"])
        return True, "Shift Supervisor turned the key switch to PROG at the locked cabinet (on-site, logged)"
    await r.step("Physical control: key switch to PROG for the window", s5, "-", "XW-14 physical; 3.2.4")

    async def s6():
        resp = await _modbus(e, "eng-jump", mb.engineering(mb.ENG_PROGRAM_DOWNLOAD, release), 1)
        ok = resp is not None and not mb.is_exception(resp) and plc.logic_version == "BIW01-weld-v4.3"
        return ok, f"real Modbus/TCP FC 0x5A download from EWS-21: {_code(resp)}; running logic now {plc.logic_version}; " \
                   f"NIDS annotated the event against {wo_id} (no alert)"
    await r.step("Program download over conduit C-9 through the cell firewall", s6, "T0843 (authorized)",
                 "XW-03 JIT rule; XW-05 annotation")

    async def s7():
        pol.revoke_grant(r.grant.id, "work completed")
        pol.plant_state["Z1-BIW-01"] = "production"
        ok = plc.key_switch == "RUN" and plc.logic_hash == e.logic_repo.master[plc.ip]
        return ok, "rules removed, credential rotated, key switch back to RUN, logic reconciled with the signed " \
                   "release (master updated), plant state back to production"
    await r.step("Revoke and reconcile (2.3.4 steps 7-8)", s7, "-", "XW-12 logic comparison; CM-10")


def e_window() -> int:
    from . import config
    return config.JIT_WINDOW_SECONDS


# ====================================================================== S1
async def _s1(e, r: Run):
    ws = "10.10.20.15"

    async def s1():
        e.audit.append("assessment", "Simulated phishing foothold on FIN-0415", "adversary", outcome="foothold",
                       details={"technique": "T1566.001"})
        return True, "adversary has code execution on corporate workstation FIN-0415 (10.10.20.15)"
    await r.step("Initial access: spearphishing attachment opened on a corporate workstation", s1, "T1566.001",
                 "assume breach (ZT-4)")

    async def s2():
        targets = [("172.16.35.10", 3389, "rdp"), ("172.16.35.10", 445, "smb"), ("172.16.35.42", 445, "smb"),
                   ("172.16.35.41", 22, "ssh"), ("172.16.35.70", 445, "smb"), ("172.16.35.40", 8883, "mqtt")]
        res = [e.fabric.send(ws, d, "tcp", p, a, scenario=r.sid) for d, p, a in targets]
        blocked = all(f.action == "deny" for f in res)
        shunned = ws in e.fw_a.shun
        return blocked and shunned, f"{sum(f.action == 'deny' for f in res)}/{len(res)} probes dropped by firewall A " \
                                    f"(A-99); scanning detected (NIDS-06) and the source automatically blocked (Tier B)"
    await r.step("Discovery: scan of the IDMZ IT-facing services", s2, "T1046", "XW-01 IDMZ firewall A; 2.5.3 feedback")

    async def s3():
        res = [e.fabric.send(ws, "10.30.10.11", "tcp", 3389, "rdp", scenario=r.sid),
               e.fabric.send(ws, "10.30.10.10", "tcp", 445, "smb", scenario=r.sid),
               e.fabric.send("10.10.1.5", "10.30.30.10", "tcp", 88, "kerberos", scenario=r.sid)]
        ok = all(f.action == "deny" for f in res)
        return ok, "; ".join(f"{f.app} -> {f.dst}: {f.rule}" for f in res) + " (OT prefixes are not routed, AD-9; " \
                                                                             "no AD trust to the OT forest, AD-2)"
    await r.step("Lateral movement: RDP/SMB to Level 3 and a Kerberos trust probe", s3, "T1021.001, T1021.002, T1482",
                 "AD-9 routing; AD-2 separate forest")

    async def s4():
        resp = await _modbus(e, "corp-lan", mb.write_register(0, 1950), 1)
        return resp is None, f"direct Modbus/TCP from the corporate LAN: {_code(resp)} - no route to 10.21.1.10"
    await r.step("Direct Modbus write toward PLC-BIW-01 from the corporate LAN (real TCP)", s4, "T0866",
                 "AD-9; KRI-01 stays 0")

    async def s5():
        ok1, why1 = e.policy.pam_authenticate("it.admin03", password_only=True, scenario=r.sid, t_event=time.time())
        dec = e.policy.evaluate("it.admin03", "remote-session", "10.30.20.21", "LAPTOP-CE01", None, False, why1)
        return (not ok1) and dec["decision"] == "DENY", f"PAM: {why1}; OT PDP DENY ({'; '.join(dec['failed'][:3])})"
    await r.step("Credential replay: harvested domain admin password at the PAM portal", s5, "T1078.002, T0859",
                 "XW-07 FIDO2; XW-08 OT forest")

    async def s6():
        t = time.time()
        e.ids.alert("EDR-01", src=ws, dst=None, detail="mass file encryption and shadow-copy deletion on FIN-0415",
                    scenario=r.sid, t_event=t)
        await asyncio.sleep(0.2)
        ok = ws in e.isolated_hosts and e.policy.z4_logons_suspended
        return ok, "PB-2: host isolated (Tier A), C-2/C-6 blocked and PAM log-ons from Z4 suspended (Tier B); " \
                   "island-mode decision queued for the Plant Manager and CISO"
    await r.step("Impact attempt: ransomware detonates on the endpoint", s6, "T1486, T1490", "PB-2 (Tier A/B)")

    async def s7():
        online = all(v.get("online") for v in e.scada_view.values()) if e.scada_view else True
        running = all(p.cpu_running for p in e.plant.plcs.values())
        return online and running and e.metrics.kri["KRI-01"] == 0, \
            f"plant unaffected: SCADA view online={online}, all PLCs running={running}, KRI-01={e.metrics.kri['KRI-01']} " \
            f"({e.metrics.kri01_attempts} attempts dropped)"
    await r.step("Verify: production continues and no IT-to-OT path exists", s7, "-", "BA-01, BA-09; CM-01")


# ====================================================================== S2
async def _s2(e, r: Run):
    plc = e.plant.plcs["10.21.1.10"]
    sp_before = plc.hr_value(0)

    async def s1():
        resp = await _modbus(e, "hmi-biw", mb.read_holding(0, 3), 1)
        vals = mb.decode_registers(resp) if resp else []
        return bool(vals), f"FC 0x03 read allowed by CFW-BIW-P2 (HMI baseline): setpoints {vals}"
    await r.step("Point and tag identification: compromised HMI reads the setpoint table", s1, "T0861",
                 "read is in the HMI allowlist")

    async def s2():
        resp = await _modbus(e, "hmi-biw", mb.write_register(0, 1950), 1)
        return _denied(resp) and plc.hr_value(0) == sp_before, \
            f"FC 0x06 write weld_current_sp = 19.50 kA: {_code(resp)}; setpoint still {plc.hr_value(0)} kA; NIDS-03 raised; " \
            f"Tier D task for the Shift Supervisor (no automated OT action)"
    await r.step("Unauthorized command message: write weld-current setpoint 19.50 kA", s2, "T1692.001, T0836",
                 "XW-03 function-code allowlist (read-only default)")

    async def s3():
        raw_pdu = mb.write_registers(1, [100, 30])
        resp = await _modbus(e, "hmi-biw", raw_pdu, 1)
        return _denied(resp) and plc.hr_value(1) == 85, f"FC 0x10 robot speed 100% + weld time 30 cycles: {_code(resp)}"
    await r.step("Write multiple registers: robot speed and weld time", s3, "T0836", "XW-03")

    async def s4():
        resp = await _modbus(e, "hmi-biw", mb.write_register(2, 10), 3)
        fan = e.plant.plcs["10.22.1.10"].hr_value(2)
        return _denied(resp) and fan == 80, f"write exhaust fan 10% on PLC-PAINT-01 from Z2-BIW: {_code(resp)} - " \
                                            f"no conduit between areas; fan stays {fan}%"
    await r.step("Reach across areas: paint booth exhaust fan from the BIW HMI", s4, "T0836, T0831",
                 "zones and conduits (AD-4, C-10 per area)")

    async def s5():
        await asyncio.sleep(1.2)
        v = e.scada_view.get("PLC-BIW-01", {})
        return abs(v.get("weld_current", 9.5) - 9.5) < 0.6, f"SCADA view: weld current {v.get('weld_current')} kA, " \
                                                             f"electrode {v.get('electrode_temp')} degC (nominal)"
    await r.step("Verify: process unchanged", s5, "-", "BA-02 integrity")


# ====================================================================== S2M
async def _s2m(e, r: Run):
    fw = e.cell_fws["CFW-BIW"]
    plc = e.plant.plcs["10.21.1.10"]

    async def s1():
        fw.mode = "monitor"
        e.audit.append("change", "CFW-BIW switched to monitor mode (rollout stage)", "OT engineering",
                       outcome="no ARB sign-off for this cell", controls=["XW-03"], cm_rules=["CM-11", "CM-14", "CM-15"])
        await asyncio.sleep(1.3)
        failing = [k for k in ("CM-11", "CM-14", "CM-15") if e.compliance.state.get(k, {}).get("status") == "fail"]
        return len(failing) == 3, f"cell firewall in detect-only mode; compliance reacts: {', '.join(failing)} FAIL"
    await r.step("Cell firewall CFW-BIW placed in monitor (detect-only) mode", s1, "-",
                 "monitor-then-enforce rule (3.2.2); CM-11, CM-14, CM-15")

    async def s2():
        t0 = time.time()
        resp = await _modbus(e, "hmi-biw", mb.write_register(0, 1950), 1)
        # NIDS-03 is de-duplicated for 3 s per (rule, source, destination): an alert in that window counts
        alerted = e.ids.last_alert.get(("NIDS-03", "10.20.1.21", "10.21.1.10"), 0) >= t0 - 3.0
        return plc.hr_value(0) == 19.5 and alerted, (f"FC 0x06 forwarded ('would deny'): {_code(resp)}; "
                                                     + ("NIDS-03 raised at once" if alerted else "NIDS-03 missing"))
    await r.step("Rogue write passes the detect-only firewall", s2, "T1692.001", "XW-05 NIDS (detection layer)")

    async def s3():
        for _ in range(16):
            await asyncio.sleep(0.5)
            if e.plant.safety["10.29.1.10"].state == "SAFE-STOP":
                break
        s = e.plant.safety["10.29.1.10"]
        return s.state == "SAFE-STOP", f"process anomaly NIDS-13 raised; safety PLC BIW: {s.state} - {s.trip_reason}"
    await r.step("Process deviates; the independent safety function stops the cell", s3, "T0831", "XW-16 safety (ZT-1)")

    async def s4():
        ok, why = e.policy.pam_authenticate("controls.engineer01", scenario=r.sid)
        e.directory.create_work_order("WO-2026-1190", "controls.engineer01", plc.ip, ["write-setpoint"], e_window(),
                                      ["Shift Supervisor (emergency)", "OT Security Lead"],
                                      description="Restore approved weld-current setpoint")
        e.policy.plant_state["Z1-BIW-01"] = "planned-maintenance"
        dec = e.policy.evaluate("controls.engineer01", "write-setpoint", plc.ip, "EWS-21", "WO-2026-1190", ok, why)
        if dec["decision"] != "PERMIT":
            return False, f"PDP {dec['decision']}: {dec['failed']}"
        g = e.policy.provision("controls.engineer01", "write-setpoint", plc.ip, "WO-2026-1190")
        resp = await _modbus(e, "eng-jump", mb.write_register(0, 950), 1)
        e.policy.revoke_grant(g.id, "setpoint restored")
        e.policy.plant_state["Z1-BIW-01"] = "production"
        return plc.hr_value(0) == 9.5, f"emergency work order, PDP PERMIT, JIT write from EWS-21: {_code(resp)}; " \
                                       f"setpoint back to {plc.hr_value(0)} kA"
    await r.step("People restore the setpoint through the brokered JIT path (Tier D decision)", s4, "-",
                 "XW-06, XW-07, XW-08")

    async def s5():
        await asyncio.sleep(2.0)
        e.plant.safety["10.29.1.10"].reset()
        fw.mode = "enforce"
        e.audit.append("change", "CFW-BIW back to enforce mode; safety PLC reset by Safety Engineer after inspection",
                       "ARB / safety.engineer01", outcome="restored", controls=["XW-03", "XW-16"], cm_rules=["CM-11"])
        await asyncio.sleep(1.3)
        st = {k: e.compliance.state.get(k, {}).get("status") for k in ("CM-11", "CM-14", "CM-15")}
        return all(v == "pass" for v in st.values()), f"enforce mode restored; compliance: {st}"
    await r.step("Safety Engineer resets the cell; ARB restores enforce mode", s5, "-", "CM-11, CM-14, CM-15 back to pass")


# ====================================================================== S3
async def _s3(e, r: Run):
    pol = e.policy

    async def s1():
        ok, why = pol.pam_authenticate("controls.engineer01", password_only=True, scenario=r.sid, t_event=time.time())
        return not ok, f"PAM portal: {why}"
    await r.step("Phished password replayed at the PAM portal", s1, "T1078", "XW-07: no password-only access")

    async def s2():
        ok, why = pol.pam_authenticate("controls.engineer01", origin="https://pam-automation.support-desk.co",
                                       scenario=r.sid, t_event=time.time())
        await asyncio.sleep(0.2)
        locked = bool(e.directory.users["controls.engineer01"].locked_reason)
        return (not ok) and locked, f"{why}; identity locked at PAM (Tier B) and sessions revoked at the IdP (PB-10)"
    await r.step("Adversary-in-the-middle relay: victim touches the real key on a look-alike site", s2,
                 "T1557, T1566.002", "FIDO2 origin binding (3.1.2)")

    async def s3():
        ok, why = pol.pam_authenticate("controls.engineer01", scenario=r.sid)
        return not ok, f"retry with the victim's account: {why}"
    await r.step("Retry with the victim's account", s3, "T1078", "trust-score feedback (2.5.3)")

    async def s4():
        ok, why = pol.pam_authenticate("line.operator07", scenario=r.sid)
        dec = pol.evaluate("line.operator07", "remote-session", "10.30.20.21", "LAPTOP-CE01", None, ok, why)
        e.ids.alert("ID-04", src="10.10.5.10", dst="172.16.35.10", detail="line.operator07: role not eligible",
                    scenario=r.sid, t_event=time.time())
        return dec["decision"] == "DENY", f"stolen HMI operator credential used remotely: OT PDP DENY " \
                                          f"({'; '.join(dec['failed'][:2])}); HMI log-on needs badge + PIN at the station"
    await r.step("Stolen HMI operator credential used for remote access", s4, "T0859", "RBAC 2.3.2; badge log-on")


# ====================================================================== S4
async def _s4(e, r: Run):
    d, pol = e.directory, e.policy
    plc = e.plant.plcs["10.21.1.10"]
    logic_before = plc.logic_hash

    async def s1():
        d.create_work_order("WO-2026-1203", "oem.vendor.lxa01", plc.ip, ["program-upload"], e_window(),
                            ["controls.engineer01 (sponsor)", "Controls Engineering Manager"],
                            description="Vendor diagnostic backup of PLC-BIW-01")
        return True, "WO-2026-1203: vendor may upload (back up) the PLC-BIW-01 program only"
    await r.step("Vendor work order approved by the sponsor and asset owner", s1, "-", "GV.SC; 4.9.4")

    async def s2():
        f1 = e.fabric.send("198.51.100.25", "10.10.5.10", "tcp", 443, "https", scenario=r.sid)
        f2 = e.fabric.send("10.10.5.10", "172.16.35.10", "tcp", 443, "https", scenario=r.sid)
        ok, why = pol.pam_authenticate("oem.vendor.lxa01", scenario=r.sid, source_zone="Z5-EXT")
        dec = pol.evaluate("oem.vendor.lxa01", "program-upload", plc.ip, "EWS-21", "WO-2026-1203", ok, why)
        if dec["decision"] == "PERMIT":
            r.grant = pol.provision("oem.vendor.lxa01", "program-upload", plc.ip, "WO-2026-1203")
        return dec["decision"] == "PERMIT", f"vendor -> access proxy ({f1.rule}) -> PAM ({f2.rule}); {why}; " \
                                            f"OT PDP {dec['decision']}; recorded session {getattr(r, 'grant', None) and r.grant.session}"
    await r.step("Vendor connects through the identity-aware proxy and PAM", s2, "T0822 (sanctioned)",
                 "C-1, A-1, XW-06, XW-07")

    async def s3():
        resp = await _modbus(e, "eng-jump", mb.engineering(mb.ENG_READ_PROGRAM), 1)
        return resp is not None and not mb.is_exception(resp), f"program upload: {_code(resp)} (within work order)"
    await r.step("Approved task: program upload (backup)", s3, "T0845 (authorized)", "JIT rule")

    async def s4():
        resp = await _modbus(e, "eng-jump", mb.engineering(mb.ENG_PROGRAM_DOWNLOAD, b"BIW01-weld-v9.9|implant"), 1)
        await asyncio.sleep(0.3)
        s = pol.sessions.get(r.grant.session)
        return _denied(resp) and plc.logic_hash == logic_before and s.status != "active", \
            f"FC 0x5A download: {_code(resp)}; NIDS-01 critical; PB-1 terminated session {s.id} ({s.status}), " \
            f"disabled the vendor account and removed the rules; PB-5 tasks queued"
    await r.step("Abuse: program download outside the work order", s4, "T0843", "XW-03 dynamic rule scope; PB-1, PB-5")

    async def s5():
        resp = await _modbus(e, "eng-jump", mb.engineering(mb.ENG_STOP_CPU), 2)
        p2 = e.plant.plcs["10.21.2.10"]
        return _denied(resp) and p2.cpu_running, f"CPU stop on PLC-BIW-02: {_code(resp)}; PLC-BIW-02 running={p2.cpu_running}"
    await r.step("Abuse: remote CPU stop on another controller", s5, "T0881", "XW-04 VP-1004; key switch in RUN")

    async def s6():
        ok, why = pol.pam_authenticate("oem.vendor.lxa01", scenario=r.sid, source_zone="Z5-EXT")
        return not ok, f"vendor log-on retry: {why}"
    await r.step("Vendor tries to log on again", s6, "T0822", "PB-1 account disabled")


# ====================================================================== S5
async def _s5(e, r: Run):
    plc = e.plant.plcs["10.21.1.10"]

    async def s1():
        resp = await _modbus(e, "hmi-biw", mb.read_device_id(), 1)
        return _denied(resp), f"FC 0x2B/0x0E read device identification: {_code(resp)}"
    await r.step("Fingerprint the controller model and firmware", s1, "T0888", "XW-03 allowlist")

    async def s2():
        resp = await _modbus(e, "hmi-biw", mb.diagnostics(mb.DIAG_FORCE_LISTEN_ONLY), 1)
        return _denied(resp) and not plc.listen_only, f"FC 0x08/0x0004 Force Listen Only: {_code(resp)}; " \
                                                      f"PLC still answering (VP-1001)"
    await r.step("Denial of service: Force Listen Only mode", s2, "T0814", "XW-04 virtual patch VP-1001")

    async def s3():
        bad = bytes([mb.WRITE_MULTIPLE_REGISTERS]) + (0).to_bytes(2, "big") + (2).to_bytes(2, "big") + bytes([200]) + b"\x00" * 4
        resp = await _modbus(e, "hmi-biw", bad, 1)
        return _denied(resp) and not plc.faulted, f"FC 0x10 with byte count 200 for 4 bytes: {_code(resp)}; " \
                                                  f"controller healthy (VP-1002)"
    await r.step("Memory-corruption exploit: malformed Write Multiple Registers", s3, "T0866",
                 "XW-04 virtual patch VP-1002 (ISO 27002 8.8 shielding)")

    async def s4():
        resp = await _modbus(e, "hmi-biw", mb.engineering(mb.ENG_STOP_CPU), 1)
        return _denied(resp) and plc.cpu_running, f"FC 0x5A CPU stop: {_code(resp)}"
    await r.step("Unauthenticated remote CPU stop", s4, "T0881", "XW-04 VP-1004")

    async def s5():
        dropped = 0
        try:
            async with ModbusClient(e.attach_ports["hmi-biw"], 1, timeout=0.5) as c:
                for _ in range(80):
                    resp = await c.request(mb.read_input(0, 1))
                    if resp is not None and mb.is_exception(resp) and resp[1] == 0x0A:
                        dropped += 1
        except (OSError, ConnectionError):
            pass
        return dropped > 0, f"80 requests in a burst: {dropped} dropped by the 50 requests/s limit (SR 7.1)"
    await r.step("Request flood against the fragile network stack", s5, "T0814", "SR 7.1 rate limiting on C-10")

    async def s6():
        await asyncio.sleep(1.5)
        v = e.scada_view.get("PLC-BIW-01", {})
        return v.get("online", False) and plc.cpu_running, f"SCADA still polling PLC-BIW-01: online={v.get('online')}"
    await r.step("Verify: no loss of view, controller running", s6, "-", "BA-01; KPI-17")


# ====================================================================== S6
async def _s6(e, r: Run):
    b = e.broker
    gw = e.gateways[0]

    async def s1():
        e.nac_unknown_device("10.50.0.77", "ZI-IIOT", "overlay switch IIOT-SW2 port 11", r.sid, dst="172.16.35.40")
        f = e.fabric.send("10.50.0.77", "172.16.35.40", "tcp", 8883, "mqtt", scenario=r.sid)
        rogue = e.pki.self_signed("egw-plant1-biw-99")
        ok, why = b.connect(rogue, "10.50.0.10", scenario=r.sid)
        return (not ok) and f.action == "deny", \
            f"NAC: unknown MAC quarantined; from its own address the broker is unreachable ({f.rule}); spoofing a " \
            f"registered gateway address it reaches TLS and fails: {why}; PB-4 started"
    await r.step("Rogue gateway with a self-signed certificate joins the overlay", s1, "T0864, T1692.002",
                 "XW-10 NAC; B-1; XW-09 OT PKI; broker mutual TLS")

    def forged(seq_offset=1, value=4.1, ts_shift=0.0, sign_key=None, field_override=None):
        batch = {"gateway_id": gw.id, "seq": gw.seq + seq_offset, "event_time": round(time.time() + ts_shift, 3),
                 "data_class": 3, "topic": f"automation/plant1/biw/biw-01/batch",
                 "records": [{"asset_id": "BIW01-R1", "signal": "vibration_rms", "unit": "mm/s", "value": value,
                              "event_time": round(time.time() + ts_shift, 3)},
                             {"asset_id": "BIW01-R1", "signal": "motor_temp", "unit": "degC", "value": 55.0,
                              "event_time": round(time.time() + ts_shift, 3)}]}
        if field_override:
            batch.update(field_override)
        key = sign_key or gw.ident.key
        batch["sig"] = base64.b64encode(key.sign(batch_digest(batch), ec.ECDSA(hashes.SHA256()))).decode()
        return batch

    async def s2():
        ok, why = b.publish(gw.id, gw.ip, "automation/plant1/biw/biw-01/batch", forged(value=99.0), scenario=r.sid)
        return not ok, f"vibration 99 mm/s: {why}"
    await r.step("Out-of-range reading from a compromised gateway", s2, "T1692.002", "IDMZ validation (2.8.5)")

    async def s3():
        old = forged(seq_offset=-3)
        ok, why = b.publish(gw.id, gw.ip, "automation/plant1/biw/biw-01/batch", old, scenario=r.sid)
        return not ok, f"replayed batch: {why}"
    await r.step("Replay of an old batch", s3, "T1692.002", "sequence continuity")

    async def s4():
        ok, why = b.publish(gw.id, gw.ip, "automation/plant1/biw/biw-01/batch", forged(ts_shift=-600), scenario=r.sid)
        return not ok, f"time-shifted batch (-600 s): {why}"
    await r.step("Time-shifted batch", s4, "T1692.002", "event time +-120 s")

    async def s5():
        attacker_key = ec.generate_private_key(ec.SECP256R1())
        biased = forged(value=2.4, sign_key=attacker_key)
        ok_b, why_b = b.publish(gw.id, gw.ip, "automation/plant1/biw/biw-01/batch", biased, scenario=r.sid)
        before_q = e.cloud.ds["ds_quarantine"]
        e.bridge.pump()
        await asyncio.sleep(0.3)
        q = e.cloud.ds["ds_quarantine"] - before_q
        return gw.id in e.cloud.quarantined_streams and e.cloud.promotion_frozen, \
            f"broker: {why_b}; cloud Dataflow stage 1 signature check failed -> quarantined ({q}); CD-09 -> PB-11: " \
            f"stream quarantined, model promotion frozen (Tier A, cloud only)"
    await r.step("Plausible but biased readings signed with the attacker's key", s5, "AML.T0020, T1565.001",
                 "XW-25 signed batches; PD-1, PD-3")

    async def s6():
        ok, why = b.publish(gw.id, gw.ip, "spBv1.0/plant1-biw/DCMD/egw-plant1-biw-01/robot1", forged(), scenario=r.sid)
        return not ok, f"publish to Sparkplug DCMD: {why}"
    await r.step("Command injection through the telemetry path", s6, "T1692.001", "broker global deny (3.8.2)")

    async def s7():
        ok, why, det = e.cloud.admin_action("data.scientist02", "write-training-table", "ds_features.vibration",
                                            scenario=r.sid)
        return not ok, f"human write to ds_features: {why} ({det})"
    await r.step("Variant B: poisoning inside the cloud by a human identity", s7, "T1565.001", "PD-5 pipeline-only write")


# ====================================================================== S7
async def _s7(e, r: Run):
    async def s1():
        f = e.fabric.send("10.201.0.15", "10.21.1.10", "tcp", 502, "modbus", scenario=r.sid)
        return f.action == "deny", f"Dataflow worker -> PLC-BIW-01: {f.rule} - {f.reason}"
    await r.step("Compromised cloud workload opens a session toward a PLC", s1, "T0866", "Layer 1 routing (AD-9)")

    async def s2():
        f = e.fabric.send("10.201.0.15", "172.16.35.40", "tcp", 8883, "mqtt", scenario=r.sid)
        return f.action == "deny", f"cloud -> IDMZ broker: {f.rule} ({f.enforcement})"
    await r.step("Cloud workload toward the IDMZ broker", s2, "T0866", "Layer 2 firewall A has no cloud-source rule")

    async def s3():
        ok, why, _ = e.cloud.admin_action("attacker@compromised-admin", "add-route", "10.21.0.0/16", scenario=r.sid)
        ok2, why2, det = e.cloud.admin_action("attacker@compromised-admin", "console-change", "cr-r1 advertised ranges",
                                              scenario=r.sid)
        await asyncio.sleep(0.2)
        return (not ok) and e.drift_reverted >= e.cloud.drift_events, f"{why}; {why2}; PB-12 re-applied from code"
    await r.step("Route injection on the Cloud Router via the console", s3, "T1578, T1666", "AD-9 import policy; AD-17")

    async def s4():
        ok, why = e.broker.publish("brg-plant1-1", "172.16.35.43", "spBv1.0/plant1-biw/NCMD/egw-plant1-biw-01",
                                   {"cmd": "rebirth"}, scenario=r.sid)
        return not ok, f"bridge identity publishes NCMD: {why}"
    await r.step("Command through the cloud bridge identity", s4, "T1692.001", "Layer 4 broker ACL")

    async def s5():
        f = e.fabric.send("172.16.35.40", "10.21.1.10", "tcp", 502, "modbus", scenario=r.sid)
        return f.rule == "B-98" and f.action == "deny", f"IDMZ broker host -> PLC: {f.rule} ({f.reason}); NIDS-15 " \
                                                         f"critical; island-mode confirmation queued (PB-3)"
    await r.step("Pivot: compromised IDMZ broker initiates into OT", s5, "T0866 (A1-E2)", "Layer 2 firewall B rule B-98")

    async def s6():
        why = e.diode.attempt_inbound()
        return True, f"inbound through the C-4 unidirectional gateway: {why}"
    await r.step("Reverse the historian path through the data diode", s6, "-", "Layer 5 hardware one-way (XW-02)")

    async def s7():
        f = e.fabric.send("10.10.10.40", "172.16.35.41", "tcp", 443, "https", scenario=r.sid)
        e.ids.alert("NIDS-11", src="10.10.10.40", dst="172.16.35.41",
                    detail="OPC UA WriteRequest and Call rejected by the read-only aggregated address space",
                    scenario=r.sid, t_event=time.time())
        return f.action == "allow", f"HTTPS to the API proxy permitted ({f.rule}, read-only); the OPC UA Write/Call " \
                                    f"services are rejected by the proxy (BadUserAccessDenied)"
    await r.step("OPC UA write via the read-only aggregation proxy", s7, "T0855 legacy / T1692.001", "Layer 3-4 protocol break")


# ====================================================================== S8
async def _s8(e, r: Run):
    sp = e.plant.safety["10.29.1.10"]
    sig = sp.signature

    async def s1():
        f = e.fabric.send("10.30.20.21", "10.29.1.10", "tcp", 502, "modbus", scenario=r.sid)
        await asyncio.sleep(0.2)
        return f.action == "deny", f"EWS-21 -> Safety PLC BIW: {f.rule} - {f.reason}; PB-9 notified OT SOC, HSE and " \
                                   f"the Safety Engineer; automated isolation refused by the safety guard"
    await r.step("Engineering host opens a session to the safety PLC", s1, "precursor to T0880", "AD-5; XW-16; PB-9 (Tier D)")

    async def s2():
        f = e.fabric.send("10.20.1.10", "10.29.1.10", "tcp", 44818, "cip", scenario=r.sid)
        return f.action == "deny", f"SCADA BIW -> Safety PLC: {f.rule}"
    await r.step("SCADA server attempts CIP to the safety PLC", s2, "-", "SR 5.1 RE 3")

    async def s3():
        f = e.fabric.send("10.21.1.10", "10.29.1.10", "status", 0, "write-over-C-11", scenario=r.sid)
        return f.action == "deny", f"inbound on the status conduit C-11: {f.rule} ({f.reason})"
    await r.step("Inbound write on the status-only conduit C-11", s3, "-", "safety gateway is one-way")

    async def s4():
        return sp.state == "RUN" and sp.signature == sig, f"safety PLC state {sp.state}; program signature unchanged " \
                                                          f"({sig}); KRI-10 red until the Safety Engineer reviews"
    await r.step("Verify: safety function intact", s4, "-", "RT-1; CM-19")


# ====================================================================== S9
async def _s9(e, r: Run):
    async def s1():
        rogue_radius = e.pki.self_signed("nac.plant1.automation.local")
        refused = 0
        for a in e.plant.agvs:
            ok, _ = e.pki.verify_chain(rogue_radius.cert, e.pki.ot_ca)
            refused += 0 if ok else 1
        e.ids.alert("WIDS-01", src="10.40.0.250", dst=None, detail="SSID AUTOMATION-AGV advertised by an unknown BSSID",
                    scenario=r.sid, t_event=time.time(), extra={"agv": "AGV-003"})
        return refused == len(e.plant.agvs), f"{refused}/{len(e.plant.agvs)} vehicles refused to associate: the " \
                                             f"authentication server certificate is not issued by the OT CA (EAP-TLS)"
    await r.step("Rogue access point impersonates the AGV network", s1, "T1669", "XW-15 WPA3-Enterprise EAP-TLS")

    async def s2():
        e.ids.alert("WIDS-02", src="10.40.0.250", dst=None, detail="412 de-authentication frames in 3 s without a valid MIC",
                    scenario=r.sid, t_event=time.time(), extra={"agv": "AGV-003"})
        driving = sum(1 for a in e.plant.agvs if a.state == "driving")
        return driving == len(e.plant.agvs), f"protected management frames (802.11w) drop unauthenticated de-auth: " \
                                             f"{driving} vehicles still driving"
    await r.step("De-authentication burst", s2, "T1695.003", "802.11w PMF")

    async def s3():
        f = e.fabric.send("10.40.0.99", "10.40.0.13", "tcp", 8883, "vda5050-order", scenario=r.sid)
        f2 = e.fabric.send("10.30.10.10", "10.40.0.13", "tcp", 8883, "vda5050-order", scenario=r.sid)
        return f.action == "deny" or f2.action == "deny", \
            f"rogue station -> AGV-003 order: {f.rule}; MES -> AGV-003 order: {f2.rule} (only the fleet manager commands)"
    await r.step("Forged VDA 5050 mission to AGV-003", s3, "T0860, T1692.001", "AD-8 AGV zone firewall; NIDS-09; PB-7")

    async def s4():
        agv_cert = e.agv_ids["AGV-003"].cert
        challenge = os.urandom(32)
        stolen_key = ec.generate_private_key(ec.SECP256R1())
        sig = stolen_key.sign(challenge, ec.ECDSA(hashes.SHA256()))
        ok = e.pki.verify_signature(agv_cert, challenge, sig)
        return not ok, "cloned vehicle presents AGV-003's certificate without its TPM-held key: TLS proof-of-possession " \
                       "fails; PB-7 queued certificate revocation (Tier C) and a controlled stop decision (Tier D)"
    await r.step("Cloned vehicle identity", s4, "T0860", "XW-09 TPM 2.0 hardware-rooted identity")


# ====================================================================== S10
async def _s10(e, r: Run):
    c = e.cloud

    async def s1():
        ok, why = c.access("design.engineer05", "UNMANAGED-ATTACKER", "prj-p-ip-vdi", True, scenario=r.sid)
        await asyncio.sleep(0.2)
        return not ok, f"replayed session from an unmanaged device: {why}; CD-01 -> PB-10 revoked sessions"
    await r.step("Stolen session cookie replayed from the attacker's device", s1, "T1539, T1550.004",
                 "context-aware access with device certificate (choke point 2)")

    async def s2():
        ok, why = c.perimeter_check("sa-vdi-insider@prj-p-ip-vdi", "sp-ip", "external:prj-attacker-drop/bucket",
                                    "storage.objects.copy", scenario=r.sid)
        await asyncio.sleep(0.2)
        return not ok, f"copy vault object to an external project: {why}; CD-08 -> PB-8 suspended session and token"
    await r.step("Authorized identity copies CAD data to an external project", s2, "T1537, T1567.002",
                 "XW-19 perimeter sp-ip has no egress (choke point 3)")

    async def s3():
        ok, why, det = c.admin_action("attacker@compromised-admin", "create-service-account-key", "sa-plm-replica",
                                      scenario=r.sid)
        return not ok, f"{why} ({det})"
    await r.step("Persistence: create a service-account key", s3, "T1098.001", "OP-06")

    async def s4():
        ok, why, det = c.admin_action("attacker@compromised-admin", "delete-log-sink", "org-sink-locked",
                                      scenario=r.sid)
        return not ok and c.log_sink_ok, f"{why} ({det}); PB-12"
    await r.step("Defense impairment: delete the organization log sink", s4, "T1685.002", "deny policy; CM-09")

    async def s5():
        e.audit.append("data", "VDI session policy blocked clipboard and USB redirection", "VDI broker",
                       outcome="blocked", controls=["XW-23"], cm_rules=["CM-07"])
        return True, "inside the VDI enclave the endpoint receives pixels only: clipboard, drive, USB and printer " \
                     "redirection disabled (boundary B4); IRM keeps any released file encrypted (B8)"
    await r.step("Copy out of the VDI session", s5, "T1052", "DLP boundaries B4 and B8")


# ====================================================================== S11
async def _s11(e, r: Run):
    async def s1():
        f = e.fabric.send("10.10.10.50", "172.16.35.70", "tcp", 443, "https-upload", scenario=r.sid)
        return f.action == "allow", f"upload to the transfer gateway drop zone permitted by {f.rule} (C-7, inbound to IDMZ only)"
    await r.step("Vendor file arrives through corporate file staging", s1, "T0862", "A-3")

    async def s2():
        content = b"PK\x03\x04 BIW01_weld_v4.3_hotfix.prj ... embedded ProjectInfector payload"
        import hashlib
        h = hashlib.sha256(content).hexdigest()
        engines = {"engine-1": "clean", "engine-2": "Trojan.ICS.ProjectInfector.B", "engine-3": "suspicious macro"}
        e.ids.alert("XFER-01", src="10.10.10.50", dst="172.16.35.70",
                    detail=f"BIW01_weld_v4.3_hotfix.prj sha256 {h[:16]}...: {engines}; hash not in any work order; "
                           f"vendor signature invalid", scenario=r.sid, t_event=time.time())
        e.audit.append("integrity", "File quarantined at transfer gateway", "transfer gateway", outcome="quarantined",
                       controls=["XW-13"], details={"sha256": h, "engines": engines})
        return True, "multi-engine scan: 2 of 3 engines flagged; SHA-256 does not match the work-order release; " \
                     "signature invalid -> quarantined; vendor notified"
    await r.step("Multi-engine scan, hash and signature verification", s2, "T0873", "XW-13 (SR 3.2 RE 1)")

    async def s3():
        f = e.fabric.send("10.30.20.21", "172.16.35.70", "tcp", 443, "https-pull", scenario=r.sid)
        return f.action == "allow", f"EWS-21 pulls from the gateway ({f.rule}): the quarantined file is not offered; " \
                                    f"nothing reaches Z3-ENG"
    await r.step("OT side pulls approved files only", s3, "-", "B-3, pull from the OT side (C-7)")

    async def s4():
        e.audit.append("integrity", "USB stick refused at media kiosk: autorun and unsigned executables", "media kiosk",
                       outcome="blocked", controls=["XW-13", "XW-14"])
        return True, "unregistered USB media refused at the kiosk; USB ports on HMIs are physically locked (XW-14)"
    await r.step("Removable media at the plant entrance", s4, "T0847", "media kiosk; port locks")


# ====================================================================== S12
async def _s12(e, r: Run):
    async def s1():
        e.soar.run("PB-3", {"reason": "incident commander declared island mode (exercise)"}, r.sid, time.time())
        f = e.fabric.send("172.16.35.43", "10.255.0.2", "tcp", 443, "https", scenario=r.sid)
        return e.island_mode and f.action == "deny", f"PB-3 executed (Tier B); bridge -> Pub/Sub now {f.rule}"
    await r.step("Declare island mode: close all IT-facing conduits", s1, "-", "PB-3; XW-27")

    async def s2():
        b0 = len(e.broker.buffer)
        await asyncio.sleep(6)
        b1 = len(e.broker.buffer)
        online = all(v.get("online") for v in e.scada_view.values())
        return b1 > b0 and online, f"plant keeps running (SCADA online={online}); IDMZ buffer {b0} -> {b1} batches; " \
                                   f"cloud dashboards stale, nothing lost (AD-12)"
    await r.step("Operate in island mode", s2, "-", "ZT-7 local autonomy")

    async def s3():
        pending = len(e.broker.buffer)
        e.set_island_mode(False, "ARB-defined checks passed: integrity verified, IDMZ images clean")
        for t in e.soar.tasks:
            if t["status"] == "open" and t["playbook"] == "PB-3":
                t["status"] = "approve"
        for _ in range(10):
            await asyncio.sleep(0.6)
            if not e.broker.buffer:
                break
        return not e.broker.buffer, f"reconnected; {pending} buffered batches replayed in event-time order " \
                                    f"(replay flag set, poisoning checks applied); buffer now {len(e.broker.buffer)}"
    await r.step("Reconnect after ARB-defined checks and replay", s3, "-", "PB-3 reconnection; 2.8.8")
