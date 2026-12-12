"""Network fabric and the real Modbus/TCP attachment points.

`Fabric.send()` decides any IP flow by walking the layers the architecture puts
between two zones (section 2.8.4): routing (AD-9: OT prefixes are not routed
from IT or the cloud), the two IDMZ firewalls, the site-operations, AGV-zone and
safety boundaries, and cell-to-cell isolation (AD-4).

`AttachmentServer` opens a real TCP listener for each switch port of the plant
(config.ATTACH_BASE + offset). Every Modbus/TCP frame received is parsed byte
by byte, checked against the conduit register and the cell firewall, and only
then delivered to the PLC. The PLC is never reachable except through this path.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, asdict
from typing import Optional

from . import config
from . import modbus as mb
from .firewalls import Decision, IdmzFirewall, CellFirewall, cell_firewall_for
from .topology import (ATTACHMENTS, UNIT_TO_PLC, ZONE_BY_ID, find_conduit, is_ot_address, name_of, zone_of)

AREA_OF_CELL = {"Z1-BIW-01": "Z2-BIW", "Z1-BIW-02": "Z2-BIW", "Z1-PAINT-01": "Z2-PAINT", "Z1-ASSY-07": "Z2-ASSY"}


@dataclass
class Flow:
    src: str
    dst: str
    proto: str
    port: int
    app: str
    action: str
    enforcement: str
    rule: str
    conduit: Optional[str]
    reason: str
    src_zone: Optional[str]
    dst_zone: Optional[str]
    scenario: Optional[str] = None
    ts: float = 0.0
    alert: bool = False

    def to_dict(self):
        d = asdict(self)
        d["src_name"] = name_of(self.src)
        d["dst_name"] = name_of(self.dst)
        return d


class Fabric:
    def __init__(self, engine):
        self.e = engine

    def send(self, src: str, dst: str, proto: str, port: int, app: str, scenario: Optional[str] = None,
             quiet: bool = False) -> Flow:
        sz, dz = zone_of(src), zone_of(dst)
        d = self._decide(src, dst, proto, port, app, sz, dz)
        flow = Flow(src, dst, proto, port, app, d.action, d.enforcement, d.rule, d.conduit, d.reason, sz, dz,
                    scenario, time.time(), d.alert)
        self.e.record_flow(flow, quiet=quiet)
        return flow

    def _decide(self, src, dst, proto, port, app, sz, dz) -> Decision:
        e = self.e
        if sz is None or dz is None:
            return Decision("deny", "UNKNOWN", "Network", "unknown address")
        if sz == dz == "ZW-AGV":
            return Decision("deny", "AGV-FW-99", "Wireless controller (client isolation)",
                            "vehicle-to-vehicle and rogue-station traffic is blocked at the access points; only the "
                            "fleet manager may command vehicles (AD-8)", None, True)
        if sz == dz:
            return Decision("allow", "INTRA-ZONE", f"{sz} switching", "communication inside one zone", None)
        szo, dzo = ZONE_BY_ID[sz], ZONE_BY_ID[dz]

        # Safety zones accept nothing inbound (AD-5); only status leaves on C-11.
        if dzo.kind == "safety":
            return Decision("deny", "SAFETY-GW", "Safety gateway / hard-wired interface",
                            "no inbound path to a safety zone exists (AD-5, SR 5.1 RE 3)", None, True)
        if szo.kind == "safety":
            if app == "safety-status" and find_conduit(sz, dz, "status", 0):
                return Decision("allow", "C-11", "Safety gateway", "safety status out only (read-only)", "C-11")
            return Decision("deny", "SAFETY-GW", "Safety gateway", "the safety zone sends status only", None)

        # Layer 1 - routing (AD-9): OT prefixes are never advertised to corporate IT or Google Cloud.
        if szo.rank >= 4 and is_ot_address(dst):
            return Decision("deny", "AD-9-NO-ROUTE", "Corporate core / Cloud Router import policy",
                            f"no route to OT prefix {dst}: OT address space is not advertised beyond the "
                            f"OT-facing IDMZ firewall (AD-9)", None, True)

        # IDMZ boundaries
        if dzo.kind == "idmz" or szo.kind == "idmz":
            other = szo if dzo.kind == "idmz" else dzo
            if szo.kind == "idmz" and dzo.kind == "idmz":
                return Decision("deny", "AD-3", "IDMZ segmentation",
                                "IDMZ functions are separated; no pass-through between RA, DATA and XFER (AD-3)")
            fw: IdmzFirewall = e.fw_a if other.rank >= 4 else e.fw_b
            if fw is e.fw_a and e.island_mode:
                return Decision("deny", "PB-3-ISLAND", fw.label, "island mode: all IT-facing conduits closed (PB-3)")
            return fw.evaluate(src, dst, proto, port)

        # Inside OT (Levels 3 to 0 and overlays)
        if szo.rank <= 3 and dzo.rank <= 3:
            if szo.kind == "overlay":
                return Decision("deny", "AD-6", "Edge gateway / overlay switch",
                                "IIoT overlay has no path into control networks; it publishes to the IDMZ only (AD-6)")
            if dzo.kind == "overlay":
                return Decision("deny", "AD-6", "Edge gateway", "nothing may initiate into the IIoT overlay")
            if "ZW-AGV" in (sz, dz):
                peer = dst if sz == "ZW-AGV" else src
                if peer == "10.30.40.10" and port == 8883:
                    return Decision("allow", "AGV-FW-1", "AGV zone firewall", "fleet manager <-> AGVs (VDA 5050 over MQTT/TLS)", "C-12")
                return Decision("deny", "AGV-FW-99", "AGV zone firewall",
                                "only the fleet manager may communicate with vehicles (AD-8)", None, True)
            if szo.level == "1-0" and dzo.level == "1-0":
                return Decision("deny", "AD-4", "Cell firewall",
                                "cell-to-cell traffic without a documented conduit is denied (AD-4)")
            if dz == "ZM-OOB" or sz == "ZM-OOB":
                return Decision("allow" if dz == "ZM-OOB" else "deny", "C-14", "TAP / SPAN",
                                "mirror traffic one-way to monitoring" if dz == "ZM-OOB" else
                                "monitoring sensors have no transmit path into production networks", "C-14")
            c = find_conduit(sz, dz, proto, port)
            if c is None:
                return Decision("deny", "OT-NO-CONDUIT", "Site operations / area firewall",
                                f"no conduit from {sz} to {dz} for {proto}/{port}")
            if dzo.level == "1-0" and app not in ("modbus",):
                return Decision("deny", f"{c.id}-DPI", "Cell firewall",
                                f"{app} is not an allowlisted industrial function on {c.id}")
            if c.id == "C-3":
                return Decision("deny", "C-3", "OT-facing IDMZ firewall", "C-3 starts in the IDMZ only")
            return Decision("allow", c.id, c.enforcement, c.content, c.id)

        # IT and cloud (Levels 4 and 5)
        if sz == "Z5-EXT" and dst == "10.10.5.10" and port == 443:
            return Decision("allow", "EDGE-IAP", "Internet edge and identity-aware access proxy",
                            "first hop of C-1: per-request authentication before any IDMZ session", "C-1")
        c = find_conduit(sz, dz, proto, port)
        if c is not None:
            return Decision("allow", c.id, c.enforcement, c.content, c.id)
        if sz == "Z4-CORP" and dz == "Z4-IP":
            return Decision("deny", "ISFW-IP", "Internal segmentation firewall (Z4-IP)",
                            "Level 4 design data is reachable only through the VDI broker and PLM front end")
        return Decision("deny", "NO-CONDUIT", "Perimeter / firewall policy", f"no conduit from {sz} to {dz}")


class AttachmentServer:
    """Real asyncio TCP listener representing one NAC-bound switch port."""

    def __init__(self, engine, key: str, ip: str, label: str):
        self.e = engine
        self.key, self.ip, self.label = key, ip, label
        self.server: Optional[asyncio.base_events.Server] = None
        self.port: int = 0
        self.connections = 0

    async def start(self, port: int) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", port)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self):
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 2)
            except (asyncio.TimeoutError, Exception):
                pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.connections += 1
        e = self.e
        src = self.ip
        sz = zone_of(src)
        scenario = e.current_scenario
        # Corporate LAN port: OT is simply not routed (AD-9).
        if sz is not None and ZONE_BY_ID[sz].rank >= 4:
            e.fabric.send(src, "10.21.1.10", "tcp", 502, "modbus", scenario=scenario)
            writer.close()
            return
        # Unknown device on a cell switch port: NAC places it in the quarantine VLAN.
        if self.key == "rogue-port":
            e.nac_unknown_device(src, "Z1-BIW-01", "switch BIW-01 port 24", scenario)
            writer.close()
            return
        try:
            while True:
                try:
                    header = await asyncio.wait_for(reader.readexactly(7), 30)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                    break
                tid, pid, length, unit = mb.parse_header(header)
                if length < 2 or length > 260:
                    e.malformed_frame(src, length, scenario)
                    break
                try:
                    pdu = await asyncio.wait_for(reader.readexactly(length - 1), 5)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                    break
                req = mb.Request(tid, pid, length, unit, pdu)
                resp = e.handle_modbus(src, req, 7 + len(pdu), e.current_scenario)
                if resp is not None:
                    writer.write(mb.mbap(tid, unit, resp))
                    await writer.drain()
        finally:
            try:
                writer.close()
            except Exception:
                pass


def resolve_plc(unit_id: int) -> Optional[str]:
    return UNIT_TO_PLC.get(unit_id)


class ModbusClient:
    """Small asyncio Modbus/TCP client used by SCADA, scenarios and tests."""

    def __init__(self, port: int, unit: int = 1, timeout: float = 2.0):
        self.port, self.unit, self.timeout = port, unit, timeout
        self.reader = self.writer = None
        self.tid = 0

    async def __aenter__(self):
        self.reader, self.writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.port), 3)
        return self

    async def __aexit__(self, *exc):
        if self.writer:
            self.writer.close()

    async def request(self, pdu: bytes, unit: Optional[int] = None, raw: Optional[bytes] = None) -> Optional[bytes]:
        self.tid = (self.tid + 1) % 65536
        try:
            return await mb.transact(self.reader, self.writer, self.tid, unit if unit is not None else self.unit, pdu,
                                     raw=raw, timeout=self.timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            return None


def attachment_specs():
    return [dict(a, port=config.ATTACH_BASE + a["offset"] if config.ATTACH_BASE else 0) for a in ATTACHMENTS]


def cell_fw(plc_ip: str, engine) -> Optional[CellFirewall]:
    return cell_firewall_for(plc_ip, engine.cell_fws)
