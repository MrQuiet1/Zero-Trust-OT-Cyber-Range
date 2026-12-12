"""The orchestrator: builds every component of the architecture, runs the
real-time loops, routes alerts to playbooks and produces dashboard snapshots."""
from __future__ import annotations

import asyncio
import random
import time
from typing import Optional

from . import config
from . import modbus as mb
from .audit import AuditLog
from .broker import CloudBridge, DataDiode, EdgeGateway, IdmzBroker
from .cloud import Cloud
from .compliance import Compliance, Metrics, summarize
from .events import EventBus
from .firewalls import build_cell_firewalls, build_firewall_a, build_firewall_b, cell_firewall_for
from .identity import Directory
from .ids import NIDS, RULES
from .network import AREA_OF_CELL, AttachmentServer, Fabric, Flow, ModbusClient, attachment_specs
from .pki import PKI
from .plant import Plant
from .policy import LogicRepository, PolicyEngine
from .soar import SOAR, PLAYBOOKS, SAFETY_RULES
from .topology import (HOSTS, UNIT_TO_PLC, ZONE_BY_ID, name_of, topology_payload, zone_of)

CD_META = {
    "CD-01": ("Session or token used from an unmanaged device or new network", "high", "T1539, T1550.004", "PB-10"),
    "CD-02": ("Role granted outside the pipeline", "high", "T1098.003, T1548.005", "PB-10"),
    "CD-03": ("Log sink, bucket or audit configuration change attempted", "critical", "T1685.002", "PB-12"),
    "CD-04": ("Key creation, external principal, access-level or org-policy change attempted", "high",
              "T1098.001, T1556.009", "PB-10"),
    "CD-05": ("Out-of-pipeline change, project move or non-approved location", "high", "T1666, T1535, T1578.001", "PB-12"),
    "CD-06": ("Key version disabled or scheduled for destruction", "critical", "T1485, T1490", "PB-12"),
    "CD-07": ("Bulk or unusual reads of Level 4 objects", "high", "T1530, T1213, T1119", "PB-8"),
    "CD-08": ("Perimeter violation: egress attempt from sp-ip or sp-ml", "critical", "T1537, T1567.002", "PB-8"),
    "CD-09": ("Ingestion anomaly: signature failures or unexpected publisher", "high", "T1692.002, T1565.001", "PB-11"),
    "CD-10": ("Training table written by a non-pipeline identity, or unsigned model", "critical",
              "T1565.001, AML.T0018", "PB-11"),
}

NIDS_SENSORS = ["Z3.5-RA", "Z3.5-DATA", "Z3.5-XFER", "Z3-OPS", "Z3-ENG", "Z3-SEC", "Z2-BIW", "Z2-PAINT", "Z2-ASSY",
                "Z1-BIW-01", "Z1-PAINT-01", "Z1-ASSY-07", "ZW-AGV", "ZI-IIOT", "log:FW-A", "log:FW-B", "log:PAM",
                "log:OT-directory"]


class Engine:
    def __init__(self):
        self.bus = EventBus()
        self.audit = AuditLog(config.EVIDENCE_DIR / "audit_log.jsonl")
        self.metrics = Metrics()
        self._build()
        self.tasks: list[asyncio.Task] = []
        self.attachments: dict[str, AttachmentServer] = {}
        self.attach_ports: dict[str, int] = {}
        self.scenario_status: dict[str, dict] = {}
        self.current_scenario: Optional[str] = None
        self.started = time.time()
        self.running = False

    def _build(self):
        self.plant = Plant()
        self.pki = PKI()
        self.directory = Directory()
        self.fw_a = build_firewall_a()
        self.fw_b = build_firewall_b()
        self.cell_fws = build_cell_firewalls()
        self.fabric = Fabric(self)
        self.island_mode = False
        self.isolated_hosts: dict[str, str] = {}
        self.unknown_devices: set[str] = set()
        self.known_ot_devices = {ip for ip, h in HOSTS.items() if ZONE_BY_ID[h["zone"]].rank <= 3.5}
        self.corp_routes = ["10.10.0.0/16", "10.11.0.0/24", "172.16.35.0/27", "172.16.35.32/27",
                            "172.16.35.64/27", "10.200.0.0/24", "10.201.0.0/22", "10.202.0.0/21",
                            "10.203.0.0/22", "10.255.0.0/24"]
        self.drift_reverted = 0
        self._pb_last = {}
        self.logic_repo = LogicRepository(self.plant)
        self.policy = PolicyEngine(self)
        self.ids = NIDS(self)
        self.soar = SOAR(self)
        self.cloud = Cloud(self, self.pki)
        self.compliance = Compliance(self)
        for s in NIDS_SENSORS:
            self.compliance.sensor_heartbeat[s] = time.time()
        # Machine identities (real X.509, ECDSA P-256)
        ot = self.pki.ot_ca
        sensors = self.plant.sensors
        self.gateways = [
            EdgeGateway(self.pki.issue("egw-plant1-biw-01", ot, 365), "10.50.0.10", "biw", [sensors[0], sensors[1]]),
            EdgeGateway(self.pki.issue("egw-plant1-paint-01", ot, 365), "10.50.0.11", "paint", [sensors[2]]),
            EdgeGateway(self.pki.issue("egw-plant1-assy-01", ot, 365), "10.50.0.12", "assy", [sensors[3]]),
        ]
        self.agv_ids = {a.id: self.pki.issue(a.id.lower() + ".fleet.plant1", ot, 90) for a in self.plant.agvs}
        self.nac_radius = self.pki.issue("nac.plant1.automation.local", ot, 365, ou="OT Servers")
        self.bridge_id = self.pki.issue("brg-plant1-1", self.pki.hybrid_ca, 365, ou="Hybrid Workloads")
        self.broker = IdmzBroker(self, self.pki)
        self.bridge = CloudBridge(self, self.bridge_id)
        self.diode = DataDiode()
        self.cloud.load_registry(self.gateways)
        for g in self.gateways:
            self.broker.connect(g.ident, g.ip)
        self.broker.connect(self.bridge_id, "172.16.35.43")
        self.scada_view: dict[str, dict] = {}
        self.scada_ok: dict[str, bool] = {}
        self.telemetry_history: dict[str, list] = {}
        self.audit.append("governance", "Cyber range started: architecture baseline loaded", "system",
                          outcome="ok", controls=["XW-28"],
                          details={"zones": len(ZONE_BY_ID), "pki": "Root CA + OT Device Issuing CA + Hybrid CA"})

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        self.running = True
        for spec in attachment_specs():
            srv = AttachmentServer(self, spec["key"], spec["ip"], spec["label"])
            port = await srv.start(spec["port"])
            self.attachments[spec["key"]] = srv
            self.attach_ports[spec["key"]] = port
        loop = asyncio.get_running_loop()
        self.tasks = [loop.create_task(c) for c in (self._tick_loop(), self._scada_loop(), self._iiot_loop(),
                                                    self._compliance_loop(), self._broadcast_loop())]
        self.bus.emit("system", "Cyber range running", "info",
                      ports={k: v for k, v in self.attach_ports.items()})

    async def stop(self) -> None:
        self.running = False
        for t in self.tasks:
            t.cancel()
        for t in self.tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        for srv in self.attachments.values():
            await srv.stop()

    async def reset(self) -> None:
        await self.stop()
        self.bus.clear()
        self.metrics = Metrics()
        self._build()
        self.scenario_status = {}
        self.current_scenario = None
        await self.start()

    def restore_baseline(self, reason: str = "baseline restored before the next exercise") -> None:
        """Return containment state to the approved baseline while keeping all evidence and history."""
        self.fw_a.shun.clear()
        self.fw_a.closed_conduits.clear()
        self.isolated_hosts.clear()
        for u in self.directory.users.values():
            u.locked_reason = ""
        for d in self.directory.devices.values():
            d.quarantined = False
        self.policy.z4_logons_suspended = False
        self.policy.blocked_assets.clear()
        for p in self.plant.plcs.values():
            if p.listen_only or p.faulted:
                p.restart()
            p.hr = list(p.nominal_hr)
            p.key_switch = "RUN"
        for s in self.plant.safety.values():
            if s.state != "RUN":
                s.reset()
        for fw in self.cell_fws.values():
            fw.mode = fw.approved_mode
        for a in self.plant.agvs:
            if a.revoked:
                a.revoked = False
                self.pki.revoked.discard(self.agv_ids[a.id].cert.serial_number)
        if self.island_mode:
            self.set_island_mode(False, reason)
        self.cloud.suspended.clear()
        self.cloud.quarantined_streams.clear()
        self.cloud.freeze_promotion(False)
        self.unknown_devices.clear()
        self.metrics.safety_reviewed = self.metrics.kri["KRI-10"]
        for t in self.soar.tasks:
            if t["status"] == "open":
                t["status"] = "superseded (baseline restored)"
        self._pb_last.clear()
        self.audit.append("governance", "Containment state restored to the approved baseline", "cyber range operator",
                          outcome=reason, controls=["XW-28"])
        self.bus.emit("system", f"Baseline restored: {reason}", "info")

    # ------------------------------------------------------------------ helpers used by components
    def cell_fw(self, plc_ip: str):
        return cell_firewall_for(plc_ip, self.cell_fws)

    def record_flow(self, flow: Flow, quiet: bool = False, bg: bool = False) -> None:
        if flow.src in self.isolated_hosts:
            flow.action, flow.rule, flow.enforcement = "deny", "EDR-ISOLATION", "Endpoint isolation (Tier A)"
            flow.reason = f"host isolated: {self.isolated_hosts[flow.src]}"
        self.ids.observe_flow(flow)
        if not quiet:
            d = flow.to_dict()
            d["bg"] = bg
            self.bus.emit("flow", f"{flow.action.upper()} {name_of(flow.src)} -> {name_of(flow.dst)} "
                                  f"{flow.app} ({flow.rule})", "info" if flow.action == "allow" else "medium", **d)
        if flow.action == "deny" and not bg:
            self.audit.append("flow", f"deny {flow.src}->{flow.dst} {flow.proto}/{flow.port}", flow.enforcement,
                              outcome=flow.rule, controls=["XW-01", "XW-03"], cm_rules=["CM-11"],
                              details={"reason": flow.reason, "conduit": flow.conduit, "scenario": flow.scenario})

    def flow_event(self, src, dst, proto, port, app, action, rule, enforcement, reason, conduit, bg=False):
        f = Flow(src, dst, proto, port, app, action, enforcement, rule, conduit, reason, zone_of(src), zone_of(dst),
                 self.current_scenario, time.time())
        d = f.to_dict()
        d["bg"] = bg
        self.bus.emit("flow", f"{action.upper()} {name_of(src)} -> {name_of(dst)} {app} ({rule})",
                      "info" if action == "allow" else "medium", **d)
        if action == "deny" and not bg:
            self.audit.append("flow", f"deny {src}->{dst} {app}", enforcement, outcome=rule, controls=["XW-03"],
                              cm_rules=["CM-11"], details={"reason": reason, "scenario": self.current_scenario})
        return f

    # ------------------------------------------------------------------ Modbus path (real frames)
    def handle_modbus(self, src: str, req: mb.Request, raw_len: int, scenario: Optional[str]) -> Optional[bytes]:
        t0 = time.perf_counter()
        now = time.time()
        plc_ip = UNIT_TO_PLC.get(req.unit_id)
        if plc_ip is None:
            return mb.exception_pdu(req.function, mb.EX_GATEWAY_TARGET_NO_RESPONSE)
        sz, dz = zone_of(src), zone_of(plc_ip)
        conduit = "C-9" if sz == "Z3-ENG" else ("C-10" if AREA_OF_CELL.get(dz) == sz else None)
        if sz == "Z3-ENG" and plc_ip in self.policy.blocked_assets:
            self.flow_event(src, plc_ip, "tcp", 502, "modbus", "deny", "PB-5-BLOCK", "Area / cell firewall",
                            "engineering access to this cell blocked by PB-5 (Tier C, analyst-approved)", "C-9")
            return mb.exception_pdu(req.function, mb.EX_GATEWAY_PATH_UNAVAILABLE)
        if conduit is None:
            reason = f"no conduit from {sz} to {dz}: an area's SCADA reaches only its own cells (C-10)"
            self.flow_event(src, plc_ip, "tcp", 502, "modbus", "deny", "AREA-ISOLATION", "Area / cell firewall", reason, None)
            self.ids.alert("NIDS-04", src=src, dst=plc_ip, detail=f"{req.describe()} from outside the cell's conduits",
                           scenario=scenario, t_event=now)
            return mb.exception_pdu(req.function, mb.EX_GATEWAY_PATH_UNAVAILABLE)
        fw = self.cell_fw(plc_ip)
        verdict = fw.inspect(src, plc_ip, req, raw_len, config.CELL_FW_MAX_RATE)
        self.metrics.fw_latency_us.append((time.perf_counter() - t0) * 1e6)
        self.ids.observe_modbus(src, plc_ip, req, verdict, scenario, now)
        is_read = req.function in mb.READ_FUNCTIONS
        if not is_read or verdict.action != "allow" or random.random() < 0.08:
            self.flow_event(src, plc_ip, "tcp", 502, "modbus", "allow" if verdict.action == "allow" else
                            ("allow" if verdict.action == "would-deny" else "deny"), verdict.rule, f"{fw.id} ({fw.mode})",
                            f"{req.describe()}: {verdict.reason}", conduit, bg=is_read and verdict.action == "allow")
        if verdict.action == "deny":
            return mb.exception_pdu(req.function, mb.EX_GATEWAY_PATH_UNAVAILABLE)
        plc = self.plant.plcs[plc_ip]
        resp = plc.handle(req.pdu)
        if not is_read:
            self.audit.append("change", f"{req.describe()} delivered to {plc.name}", name_of(src),
                              outcome="accepted" if resp is not None and not mb.is_exception(resp) else "refused by controller",
                              controls=["XW-03", "XW-12"], cm_rules=["CM-10"],
                              details={"rule": verdict.rule, "firewall_mode": fw.mode, "key_switch": plc.key_switch})
        return resp

    def malformed_frame(self, src: str, length: int, scenario: Optional[str]) -> None:
        self.ids.alert("NIDS-12", src=src, dst=None, detail=f"MBAP length field {length} invalid (VP-1003): session reset",
                       scenario=scenario, t_event=time.time())

    def nac_unknown_device(self, ip: str, zone: str, port_label: str, scenario: Optional[str],
                           dst: str = "10.21.1.10") -> None:
        self.unknown_devices.add(ip)
        self.flow_event(ip, dst, "tcp", 502 if dst.startswith("10.2") else 8883, "unknown-device", "deny",
                        "NAC-QUARANTINE", "NAC (802.1X/MAB) on the access switch",
                        f"unknown MAC on {port_label}: placed in the quarantine VLAN, no path to any service", None)
        self.ids.alert("NAC-01", src=ip, dst=None, detail=f"{port_label}: MAC 3C:22:FB:9A:10:7E not in inventory",
                       scenario=scenario, t_event=time.time(), extra={"zone": zone})

    def nac_quarantine(self, ip: Optional[str]) -> None:
        if ip:
            self.unknown_devices.discard(ip)
            self.audit.append("change", f"Port of {ip} moved to quarantine VLAN after on-site confirmation",
                              "NAC", outcome="resolved", controls=["XW-10"], cm_rules=["CM-13"])

    def isolate_it_host(self, ip: Optional[str]) -> None:
        if ip:
            self.isolated_hosts[ip] = "EDR network containment (PB-2, Tier A)"

    def set_island_mode(self, on: bool, reason: str) -> None:
        if self.island_mode == on:
            return
        self.island_mode = on
        self.plant.island_mode = on
        self.bus.emit("system", f"Island mode {'DECLARED' if on else 'ENDED'}: {reason}", "high" if on else "info",
                      island_mode=on, reason=reason)
        self.audit.append("resilience", f"Island mode {'on' if on else 'off'}", "PB-3", outcome=reason,
                          controls=["XW-27", "XW-01"], cm_rules=["CM-20"])

    def revoke_agv(self, agv_id: Optional[str]) -> None:
        for a in self.plant.agvs:
            if a.id == agv_id:
                a.revoked = True
                self.pki.revoke(self.agv_ids[a.id])
                self.audit.append("pki", f"Certificate of {a.id} revoked for new sessions", "OT CA",
                                  outcome="revoked", controls=["XW-09", "XW-15"], cm_rules=["CM-17"])

    def cloud_detect(self, cd: str, detail: str, scenario: Optional[str], t_event: float, **ctx) -> None:
        title, sev, attck, pb = CD_META[cd]
        if cd in ("CD-07", "CD-08"):
            self.metrics.kri["KRI-17"] += 1
        RULES.setdefault(cd, (title, sev, attck, "cloud"))
        ev = self.ids.alert(cd, src=None, dst=None, detail=detail, scenario=scenario, t_event=t_event,
                            extra={"zone": "Z5-GCP-SEC", "playbook": pb, **ctx}, dedupe=2.0)
        if ev is not None:
            self._run_pb(pb, {**ctx, "target": ctx.get("identity") or ctx.get("gateway") or ""}, scenario, t_event,
                         key=f"{pb}:{ctx.get('identity') or ctx.get('gateway')}")
            if pb == "PB-12":
                self.drift_reverted = self.cloud.drift_events

    def _run_pb(self, pb: str, ctx: dict, scenario: Optional[str], t_alert: Optional[float], key: str = "") -> None:
        k = key or pb
        now = time.time()
        if now - self._pb_last.get(k, 0) < 15:
            return
        self._pb_last[k] = now
        self.soar.run(pb, ctx, scenario, t_alert)

    def on_alert(self, rule: str, d: dict, ev) -> None:
        """Route detections to playbooks (section 3.3.4 triggers)."""
        sc, t = d.get("scenario"), ev.ts
        src, dst = d.get("src"), d.get("dst")
        if rule == "NIDS-06" and src and zone_of(src) and ZONE_BY_ID[zone_of(src)].rank >= 4:
            self._run_pb("ZT-FB", {"kind": "scan-block", "src": src}, sc, t, key=f"scan:{src}")
        elif rule == "EDR-01":
            self._run_pb("PB-2", {"host": src}, sc, t)
        elif rule == "ID-01":
            self._run_pb("ZT-FB", {"kind": "identity-risk", "user": d.get("user")}, sc, t, key=f"idrisk:{d.get('user')}")
            self._run_pb("PB-10", {"identity": d.get("user")}, sc, t, key=f"pb10:{d.get('user')}")
        elif rule in ("NIDS-01", "ID-03", "NIDS-02", "NIDS-05"):
            sess = next((s for s in self.policy.sessions.values() if s.status == "active" and s.target == src), None)
            if sess is not None:
                user = self.directory.users.get(sess.user)
                if user and user.role == "OEM Vendor Engineer":
                    self._run_pb("PB-1", {"session": sess.id, "user": sess.user, "grant": sess.grant, "asset": dst},
                                 sc, t, key=f"pb1:{sess.id}")
            self._run_pb("PB-5", {"asset": dst}, sc, t, key=f"pb5:{dst}")
        elif rule in ("NIDS-03", "NIDS-13", "NIDS-14", "NIDS-12"):
            target = dst or ""
            self._run_pb("ZT-FB", {"kind": "alert-only", "target": name_of(target) if target else "-",
                                   "zone": zone_of(target) if target else None,
                                   "action": "Shift Supervisor and Controls Engineer verify the process state and "
                                             "the source host (Tier D)"}, sc, t, key=f"alertonly:{rule}:{target}")
        elif rule in ("NAC-01", "BRK-01"):
            self._run_pb("PB-4", {"ip": src, "zone": d.get("zone") or zone_of(src or "")}, sc, t, key=f"pb4:{src}")
        elif rule == "NIDS-08":
            self._run_pb("PB-9", {"target": name_of(dst or ""), "zone": zone_of(dst or "")}, sc, t, key=f"pb9:{dst}")
        elif rule in ("NIDS-09", "WIDS-01", "WIDS-02"):
            self._run_pb("PB-7", {"agv": d.get("agv", "AGV-003")}, sc, t, key=f"pb7:{rule}")
        elif rule == "NIDS-15":
            self.soar.task("PB-3", "B", "Confirmed IDMZ compromise? Declare island mode (PB-3)", "Plant", "Z3.5-DATA", sc,
                           note="defined automatic trigger once an analyst confirms the compromise", kind="approval",
                           on_approve=lambda: self.soar.run("PB-3", {"reason": "confirmed IDMZ compromise"}, sc))

    # ------------------------------------------------------------------ loops
    async def _tick_loop(self):
        last = time.time()
        n = 0
        while self.running:
            await asyncio.sleep(config.TICK)
            now = time.time()
            dt, last = now - last, now
            n += 1
            for zone, reason in self.plant.tick(dt):
                self.bus.emit("alert", f"SAFETY FUNCTION: {zone} safe stop - {reason}", "critical",
                              rule="SAFETY-TRIP", zone=zone, detail=reason + " (independent of all security controls)",
                              scenario=self.current_scenario, attck="", level="1-0")
                self.audit.append("resilience", f"Safety function tripped in {zone}", "safety PLC", outcome="safe state",
                                  controls=["XW-16"], cm_rules=["CM-19"], details={"reason": reason})
            self.ids.check_process(self.plant)
            self.policy.expire()
            for fw in self.cell_fws.values():
                fw.purge_expired()
            self.fw_b.purge_expired()
            for s in NIDS_SENSORS:
                self.compliance.sensor_heartbeat[s] = now
            if n % 4 == 0:
                self._background_flows()

    def _background_flows(self):
        b = dict(quiet=False)
        pick = random.choice
        flows = [
            ("10.50.0.10", "172.16.35.40", "tcp", 8883, "mqtt"),
            ("10.30.10.11", "172.16.35.42", "tcp", 5450, "historian"),
            ("10.30.30.15", "172.16.35.45", "tcp", 6514, "syslog-tls"),
            ("10.30.10.10", "10.20.1.10", "tcp", 4840, "opcua"),
            ("10.30.40.10", pick([a.ip for a in self.plant.agvs]), "tcp", 8883, "vda5050"),
            ("10.20.1.10", "10.99.0.10", "mirror", 0, "span"),
        ]
        for src, dst, proto, port, app in random.sample(flows, 3):
            f = self.fabric.send(src, dst, proto, port, app, quiet=True)
            d = f.to_dict()
            d["bg"] = True
            self.bus.emit("flow", f"{f.action.upper()} {name_of(src)} -> {name_of(dst)} {app}", "info", **d)
        if not self.island_mode:
            self.flow_event("172.16.35.43", "10.255.0.2", "tcp", 443, "pubsub", "allow", "A-4", "IDMZ firewall A",
                            "cloud publisher bridge -> Pub/Sub over PSC", "C-5", bg=True)
        self.flow_event("10.29.1.10", "10.21.1.10", "status", 0, "safety-status", "allow", "C-11", "Safety gateway",
                        "safety status out only", "C-11", bg=True)

    async def _scada_loop(self):
        polls = {"scada-biw": [1, 2], "scada-paint": [3], "scada-assy": [4]}
        clients: dict[str, ModbusClient] = {}
        while self.running:
            await asyncio.sleep(config.SCADA_POLL)
            for key, units in polls.items():
                try:
                    if key not in clients:
                        c = ModbusClient(self.attach_ports[key], timeout=0.8)
                        await c.__aenter__()
                        clients[key] = c
                    c = clients[key]
                    for u in units:
                        plc = self.plant.plcs[UNIT_TO_PLC[u]]
                        hr = await c.request(mb.read_holding(0, len(plc.hr)), unit=u)
                        ir = await c.request(mb.read_input(0, len(plc.ir)), unit=u)
                        ok = hr is not None and ir is not None and not mb.is_exception(ir)
                        if ok:
                            hv, iv = mb.decode_registers(hr), mb.decode_registers(ir)
                            self.scada_view[plc.name] = {
                                **{m.name: round(v / m.scale, 2) for m, v in zip(plc.hr_meta, hv)},
                                **{m.name: round(v / m.scale, 2) for m, v in zip(plc.ir_meta, iv)},
                                "ts": time.time(), "online": True}
                            self.scada_ok[plc.name] = True
                        else:
                            if self.scada_ok.get(plc.name, True):
                                self.ids.alert("NIDS-14", src=HOSTS_BY_KEY[key], dst=plc.ip,
                                               detail=f"{plc.name} did not answer the supervisory poll",
                                               scenario=self.current_scenario)
                            self.scada_ok[plc.name] = False
                            if plc.name in self.scada_view:
                                self.scada_view[plc.name]["online"] = False
                            await c.__aexit__()
                            clients.pop(key, None)
                            break
                except (OSError, asyncio.TimeoutError, ConnectionError):
                    clients.pop(key, None)
        for c in clients.values():
            await c.__aexit__()

    async def _iiot_loop(self):
        while self.running:
            await asyncio.sleep(config.IIOT_PERIOD)
            t = time.time() - self.started
            for g in self.gateways:
                if not g.online:
                    continue
                b = g.make_batch(t, self.plant.wear)
                self.broker.publish(g.id, g.ip, b["topic"], b, size=len(str(b)))
            self.diode.transmit_from_ot(4)
            self.bridge.pump()
            adv = self.cloud.maybe_advise()
            if adv:
                self.bus.emit("cloud", f"ML advisory ({'verified' if adv['verified'] else 'UNVERIFIED'}): "
                                       f"{adv['asset_id']} {adv['condition']}, RUL {adv['remaining_useful_life_h']} h",
                              "info", **adv)

    async def _compliance_loop(self):
        while self.running:
            await asyncio.sleep(config.COMPLIANCE_PERIOD)
            try:
                self.compliance.evaluate()
            except Exception as exc:  # keep the loop alive and make the failure visible
                self.bus.emit("system", f"compliance evaluation error: {exc}", "high")

    async def _broadcast_loop(self):
        while self.running:
            await asyncio.sleep(config.TICK)
            self.bus.broadcast({"kind": "telemetry", "data": self.telemetry()})

    # ------------------------------------------------------------------ snapshots
    def telemetry(self) -> dict:
        p = self.plant
        return {
            "ts": time.time(),
            "scada": self.scada_view,
            "plcs": {pl.name: pl.snapshot() for pl in p.plcs.values()},
            "safety": [s.snapshot() for s in p.safety.values()],
            "agvs": [{"id": a.id, "x": round(a.x, 1), "y": round(a.y, 1), "state": a.state, "revoked": a.revoked,
                      "battery": round(a.battery, 1)} for a in p.agvs],
            "iiot": {s.sid: {"value": round(s.value, 2), "unit": s.unit, "asset": s.asset} for s in p.sensors},
            "island_mode": self.island_mode,
            "broker": self.broker.snapshot(),
            "cloud": {"curated": self.cloud.ds["ds_curated"], "quarantine": self.cloud.ds["ds_quarantine"],
                      "verified_share": self.cloud.snapshot()["verified_share"]},
        }

    def snapshot(self) -> dict:
        rules = list(self.compliance.state.values())
        chain = self.audit.verify()
        return {
            "ts": time.time(), "uptime": round(time.time() - self.started), "island_mode": self.island_mode,
            "scenario": self.current_scenario, "scenarios": self.scenario_status,
            "telemetry": self.telemetry(),
            "firewalls": {"A": self.fw_a.to_dict(), "B": self.fw_b.to_dict(),
                          "cells": {k: v.to_dict() for k, v in self.cell_fws.items()},
                          "isolated_hosts": self.isolated_hosts},
            "zt": self.policy.snapshot(),
            "soar": {"tasks": self.soar.open_tasks(), "actions": self.soar.recent_actions(),
                     "playbooks": PLAYBOOKS, "safety_rules": SAFETY_RULES, "refusals": self.soar.refusals},
            "compliance": {"rules": rules, "summary": summarize(rules) if rules else {},
                           "kpis": self.compliance.kpis(), "kris": self.compliance.kris(),
                           "exceptions": self.compliance.exception_health(),
                           "history": list(self.compliance.history)[-20:]},
            "cloud": self.cloud.snapshot(),
            "pki": {"root": self.pki.root.cn, "issuing": [self.pki.ot_ca.cn, self.pki.hybrid_ca.cn],
                    "gateways": [{"cn": g.id, "serial": g.ident.serial_hex,
                                  "days_left": round(self.pki.days_left(g.ident.cert))} for g in self.gateways],
                    "revoked": len(self.pki.revoked)},
            "audit": {"entries": len(self.audit.entries), "head": self.audit.head[:16], "valid": chain["valid"]},
            "alerts": self.bus.recent("alert", 60),
            "flows": [f for f in self.bus.recent("flow", 120) if not f["details"].get("bg")][-40:],
            "soar_events": self.bus.recent("soar", 40),
            "zt_events": self.bus.recent("zt", 30),
            "attachments": [{"key": k, "port": v, "ip": self.attachments[k].ip, "label": self.attachments[k].label}
                            for k, v in self.attach_ports.items()],
            "metrics": {"kri01_attempts": self.metrics.kri01_attempts, "fw_latency_p99_ms": self.metrics.p99_latency_ms(),
                        "suppressed_duplicates": self.ids.suppressed},
        }

    def topology(self) -> dict:
        return topology_payload()


HOSTS_BY_KEY = {"scada-biw": "10.20.1.10", "scada-paint": "10.20.2.10", "scada-assy": "10.20.4.10"}
