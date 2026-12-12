"""Process model of one AutoMation plant: PLCs that speak real Modbus PDUs, the
isolated safety PLCs, the AGV fleet and the IIoT sensor overlay.

The PLCs are deliberately "legacy": no authentication, unencrypted protocol,
and two firmware weaknesses that the cell firewall's virtual patches cover
(Force Listen Only diagnostics, malformed write length). That is the condition
section 3.2.1 describes as "permanently vulnerable"; the controls around the
PLC, not the PLC itself, provide the security.
"""
from __future__ import annotations

import hashlib
import math
import random
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from . import modbus as mb


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Reg:
    name: str
    unit: str
    scale: float
    lo: float      # engineering low limit (scaled units)
    hi: float      # engineering high limit


class PLC:
    """A Modbus server that processes request PDUs and returns response PDUs."""

    def __init__(self, ip: str, name: str, zone: str, unit_id: int, vendor: str, model: str, firmware: str,
                 legacy: bool, holding: list[tuple[Reg, float]], inputs: list[tuple[Reg, float]],
                 coils: list[tuple[str, bool]], discrete: list[tuple[str, bool]], logic_text: str):
        self.ip, self.name, self.zone, self.unit_id = ip, name, zone, unit_id
        self.vendor, self.model, self.firmware, self.legacy = vendor, model, firmware, legacy
        self.hr_meta = [r for r, _ in holding]
        self.ir_meta = [r for r, _ in inputs]
        self.hr = [int(round(v * r.scale)) for r, v in holding]
        self.ir = [int(round(v * r.scale)) for r, v in inputs]
        self.coil_names = [n for n, _ in coils]
        self.coils = [v for _, v in coils]
        self.di_names = [n for n, _ in discrete]
        self.di = [v for _, v in discrete]
        self.key_switch = "RUN"          # RUN: remote program changes are refused by the controller
        self.cpu_running = True
        self.listen_only = False         # set by diagnostics sub-function 0x0004 (communication DoS)
        self.faulted = False
        self.logic = logic_text.encode()
        self.logic_version = logic_text.split("|")[0]
        self.nominal_hr = list(self.hr)
        self.requests = 0
        self.writes = 0

    # ---------- helpers ----------
    @property
    def logic_hash(self) -> str:
        return sha(self.logic)

    def hr_value(self, i: int) -> float:
        return self.hr[i] / self.hr_meta[i].scale

    def ir_value(self, i: int) -> float:
        return self.ir[i] / self.ir_meta[i].scale

    def set_ir(self, i: int, value: float) -> None:
        self.ir[i] = max(0, min(65535, int(round(value * self.ir_meta[i].scale))))

    def device_identification(self) -> list[str]:
        return [self.vendor, self.model, self.firmware]

    # ---------- Modbus server ----------
    def handle(self, pdu: bytes) -> Optional[bytes]:
        """Process a request PDU. Returns None when the device does not answer."""
        if self.listen_only or self.faulted:
            return None
        if not pdu:
            return mb.exception_pdu(0, mb.EX_ILLEGAL_FUNCTION)
        self.requests += 1
        fc = pdu[0]
        try:
            if fc in (mb.READ_HOLDING_REGISTERS, mb.READ_INPUT_REGISTERS):
                addr, qty = struct.unpack(">HH", pdu[1:5])
                table = self.hr if fc == mb.READ_HOLDING_REGISTERS else self.ir
                if qty < 1 or qty > 125 or addr + qty > len(table):
                    return mb.exception_pdu(fc, mb.EX_ILLEGAL_ADDRESS)
                vals = table[addr:addr + qty]
                return bytes([fc, 2 * qty]) + b"".join(struct.pack(">H", v) for v in vals)
            if fc in (mb.READ_COILS, mb.READ_DISCRETE_INPUTS):
                addr, qty = struct.unpack(">HH", pdu[1:5])
                table = self.coils if fc == mb.READ_COILS else self.di
                if qty < 1 or addr + qty > len(table):
                    return mb.exception_pdu(fc, mb.EX_ILLEGAL_ADDRESS)
                bits = table[addr:addr + qty]
                nbytes = (qty + 7) // 8
                out = bytearray(nbytes)
                for i, b in enumerate(bits):
                    if b:
                        out[i // 8] |= 1 << (i % 8)
                return bytes([fc, nbytes]) + bytes(out)
            if fc == mb.WRITE_SINGLE_REGISTER:
                addr, val = struct.unpack(">HH", pdu[1:5])
                if addr >= len(self.hr):
                    return mb.exception_pdu(fc, mb.EX_ILLEGAL_ADDRESS)
                self.hr[addr] = val
                self.writes += 1
                return pdu[:5]
            if fc == mb.WRITE_SINGLE_COIL:
                addr, val = struct.unpack(">HH", pdu[1:5])
                if addr >= len(self.coils) or val not in (0x0000, 0xFF00):
                    return mb.exception_pdu(fc, mb.EX_ILLEGAL_VALUE)
                self.coils[addr] = val == 0xFF00
                self.writes += 1
                return pdu[:5]
            if fc == mb.WRITE_MULTIPLE_REGISTERS:
                addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
                if self.legacy and nbytes != len(pdu) - 6:
                    # Legacy firmware trusts the byte count and corrupts memory: controller faults.
                    self.faulted = True
                    self.cpu_running = False
                    return None
                if nbytes != 2 * qty or addr + qty > len(self.hr):
                    return mb.exception_pdu(fc, mb.EX_ILLEGAL_VALUE)
                for i in range(qty):
                    self.hr[addr + i] = struct.unpack(">H", pdu[6 + 2 * i:8 + 2 * i])[0]
                self.writes += 1
                return pdu[:5]
            if fc == mb.DIAGNOSTICS:
                sub = struct.unpack(">H", pdu[1:3])[0]
                if sub == mb.DIAG_FORCE_LISTEN_ONLY:
                    self.listen_only = True      # the device stops answering: loss of view
                    return None
                return pdu
            if fc == mb.ENCAPSULATED_INTERFACE:
                objs = self.device_identification()
                body = b""
                for i, s in enumerate(objs):
                    sb = s.encode()
                    body += bytes([i, len(sb)]) + sb
                return bytes([fc, 0x0E, 0x01, 0x01, 0x00, 0x00, len(objs)]) + body
            if fc == mb.ENGINEERING:
                sub = pdu[1] if len(pdu) > 1 else 0
                if sub == mb.ENG_READ_INFO:
                    info = f"{self.vendor}|{self.model}|{self.firmware}|key={self.key_switch}|logic={self.logic_version}".encode()
                    return bytes([fc, sub]) + info
                if sub == mb.ENG_READ_PROGRAM:
                    return bytes([fc, sub]) + self.logic[:200]
                if self.key_switch != "PROG":
                    # The key switch is in RUN with the key removed: the controller refuses (section 3.2.4).
                    return mb.exception_pdu(fc, mb.EX_DEVICE_FAILURE)
                if sub == mb.ENG_PROGRAM_DOWNLOAD:
                    self.logic = pdu[2:]
                    self.logic_version = self.logic.split(b"|")[0].decode(errors="replace")
                    return bytes([fc, sub, 0x00])
                if sub == mb.ENG_STOP_CPU:
                    self.cpu_running = False
                    return bytes([fc, sub, 0x00])
                if sub == mb.ENG_START_CPU:
                    self.cpu_running = True
                    return bytes([fc, sub, 0x00])
                if sub == mb.ENG_FIRMWARE_UPDATE:
                    self.firmware = pdu[2:].decode(errors="replace")[:16]
                    return bytes([fc, sub, 0x00])
                return mb.exception_pdu(fc, mb.EX_ILLEGAL_FUNCTION)
        except (struct.error, IndexError):
            return mb.exception_pdu(fc, mb.EX_ILLEGAL_VALUE)
        return mb.exception_pdu(fc, mb.EX_ILLEGAL_FUNCTION)

    def restart(self) -> None:
        self.listen_only = False
        self.faulted = False
        self.cpu_running = True

    def snapshot(self) -> dict:
        return {
            "ip": self.ip, "name": self.name, "zone": self.zone, "unit_id": self.unit_id,
            "vendor": self.vendor, "model": self.model, "firmware": self.firmware, "legacy": self.legacy,
            "key_switch": self.key_switch, "cpu_running": self.cpu_running, "listen_only": self.listen_only,
            "faulted": self.faulted, "logic_version": self.logic_version, "logic_hash": self.logic_hash[:16],
            "holding": {m.name: round(self.hr_value(i), 2) for i, m in enumerate(self.hr_meta)},
            "inputs": {m.name: round(self.ir_value(i), 2) for i, m in enumerate(self.ir_meta)},
            "coils": dict(zip(self.coil_names, self.coils)),
        }


class SafetyPLC:
    """Isolated safety controller. Its functions do not depend on any security control (ZT-1)."""

    def __init__(self, ip: str, name: str, zone: str, functions: list[str]):
        self.ip, self.name, self.zone = ip, name, zone
        self.functions = functions
        self.state = "RUN"            # RUN | SAFE-STOP
        self.trip_reason = ""
        self.trips = 0
        self.signature = sha(f"{name}|validated-safety-program|SIL2".encode())[:16]
        self.last_trip_ts: Optional[float] = None

    def trip(self, reason: str) -> None:
        if self.state != "SAFE-STOP":
            self.state = "SAFE-STOP"
            self.trip_reason = reason
            self.trips += 1
            self.last_trip_ts = time.time()

    def reset(self) -> None:
        self.state = "RUN"
        self.trip_reason = ""

    def snapshot(self) -> dict:
        return {"ip": self.ip, "name": self.name, "zone": self.zone, "state": self.state,
                "trip_reason": self.trip_reason, "trips": self.trips, "functions": self.functions,
                "program_signature": self.signature}


@dataclass
class AGV:
    id: str
    ip: str
    cert_serial: str
    phase: float
    speed: float = 0.012
    state: str = "driving"     # driving | docked | safe-stop
    battery: float = 95.0
    mission: str = "M-0001"
    x: float = 0.0
    y: float = 0.0
    revoked: bool = False


class Sensor:
    def __init__(self, sid: str, asset: str, signal: str, unit: str, lo: float, hi: float, base: float,
                 noise: float, area: str, cell: str):
        self.sid, self.asset, self.signal, self.unit = sid, asset, signal, unit
        self.lo, self.hi, self.base, self.noise = lo, hi, base, noise
        self.area, self.cell = area, cell
        self.value = base
        self.last_seen = time.time()

    def sample(self, t: float, wear: float = 0.0) -> float:
        self.value = self.base + wear + self.noise * math.sin(t * 1.7 + hash(self.sid) % 7) \
            + random.uniform(-self.noise, self.noise) * 0.4
        self.last_seen = time.time()
        return round(self.value, 3)


class Plant:
    def __init__(self):
        R = Reg
        self.plcs: dict[str, PLC] = {}
        self.plcs["10.21.1.10"] = PLC(
            "10.21.1.10", "PLC-BIW-01", "Z1-BIW-01", 1, "LegacyAutomation", "LX-500 CPU 3", "2.14.3", True,
            holding=[(R("weld_current_sp", "kA", 100, 8.0, 11.0), 9.5), (R("robot_speed_pct", "%", 1, 10, 100), 85),
                     (R("weld_time_cycles", "cyc", 1, 8, 16), 12)],
            inputs=[(R("weld_current", "kA", 100, 8.0, 11.0), 9.5), (R("electrode_temp", "degC", 1, 20, 320), 190),
                    (R("parts_completed", "pcs", 1, 0, 65535), 1200), (R("robot1_torque", "%", 1, 0, 100), 62),
                    (R("robot2_torque", "%", 1, 0, 100), 58)],
            coils=[("conveyor_run", True), ("fault_reset", False)],
            discrete=[("light_curtain_ok", True), ("door_closed", True)],
            logic_text="BIW01-weld-v4.2|OB1 weld sequence; FB10 spot weld; FB22 robot handshake|signed-release-2026-03")
        self.plcs["10.21.2.10"] = PLC(
            "10.21.2.10", "PLC-BIW-02", "Z1-BIW-02", 2, "ModernControls", "MC-1500 (62443-4-2 SL-C 2)", "4.6.1", False,
            holding=[(R("conveyor_speed_sp", "mm/s", 1, 200, 600), 450)],
            inputs=[(R("conveyor_speed", "mm/s", 1, 0, 650), 450), (R("motor_current", "A", 10, 0, 40), 18.5),
                    (R("parts_transferred", "pcs", 1, 0, 65535), 3400)],
            coils=[("conveyor_run", True)], discrete=[("zone_clear", True)],
            logic_text="BIW02-handling-v2.8|OB1 conveyor tracking; FB5 transfer|signed-release-2026-05")
        self.plcs["10.22.1.10"] = PLC(
            "10.22.1.10", "PLC-PAINT-01", "Z1-PAINT-01", 3, "LegacyAutomation", "LX-300 CPU 2", "1.9.8", True,
            holding=[(R("booth_temp_sp", "degC", 10, 18, 28), 23.0), (R("humidity_sp", "%RH", 10, 50, 75), 65.0),
                     (R("exhaust_fan_pct", "%", 1, 60, 100), 80)],
            inputs=[(R("booth_temp", "degC", 10, 15, 35), 23.0), (R("humidity", "%RH", 10, 30, 90), 65.0),
                    (R("solvent_lel", "%LEL", 10, 0, 100), 8.0), (R("airflow", "m3/s", 10, 0, 60), 42.0)],
            coils=[("spray_enable", True), ("purge", False)], discrete=[("ventilation_ok", True)],
            logic_text="PAINT01-booth-v3.1|OB1 booth climate; FB40 spray control|signed-release-2025-11")
        self.plcs["10.24.7.10"] = PLC(
            "10.24.7.10", "PLC-ASSY-07", "Z1-ASSY-07", 4, "LegacyAutomation", "LX-200 CPU 1", "1.4.2", True,
            holding=[(R("torque_sp", "Nm", 10, 30, 60), 45.0)],
            inputs=[(R("torque", "Nm", 10, 0, 80), 45.0), (R("station_count", "pcs", 1, 0, 65535), 5100)],
            coils=[("station_enable", True)], discrete=[("part_present", True)],
            logic_text="ASSY07-torque-v1.6|OB1 tightening program|signed-release-2025-08")

        self.safety = {
            "10.29.1.10": SafetyPLC("10.29.1.10", "Safety PLC BIW", "ZS-BIW",
                                    ["E-stop chain", "Light curtains", "Robot safe speed monitoring"]),
            "10.29.2.10": SafetyPLC("10.29.2.10", "Safety PLC PAINT", "ZS-PAINT",
                                    ["Solvent LEL interlock (25% LEL)", "Ventilation interlock", "Fire detection"]),
        }
        self.agvs = [AGV(f"AGV-00{i}", f"10.40.0.{10 + i}", f"7A:{i:02d}:C3", phase=i / 6.0) for i in range(1, 7)]
        self.sensors = [
            Sensor("vib-r1-gearbox", "BIW01-R1", "vibration_rms", "mm/s", 0.0, 25.0, 3.2, 0.35, "biw", "biw-01"),
            Sensor("temp-r1-motor", "BIW01-R1", "motor_temp", "degC", 10.0, 120.0, 54.0, 1.5, "biw", "biw-01"),
            Sensor("vib-paint-fan", "PAINT01-FAN2", "vibration_rms", "mm/s", 0.0, 25.0, 2.1, 0.25, "paint", "paint-01"),
            Sensor("energy-assy07", "ASSY07-STN", "power_kw", "kW", 0.0, 80.0, 18.0, 1.2, "assy", "assy-07"),
        ]
        self.wear = 0.0
        self.started = time.time()
        self.island_mode = False

    def plc_by_name(self, name: str) -> PLC:
        for p in self.plcs.values():
            if p.name == name:
                return p
        raise KeyError(name)

    # ---------- process dynamics ----------
    def tick(self, dt: float) -> list[tuple[str, str]]:
        """Advance the process. Returns safety trip events (zone, reason)."""
        t = time.time() - self.started
        trips: list[tuple[str, str]] = []
        rnd = random.uniform

        p = self.plcs["10.21.1.10"]
        if p.cpu_running and not p.faulted and self.safety["10.29.1.10"].state == "RUN":
            sp = p.hr_value(0)
            cur = p.ir_value(0) + (sp - p.ir_value(0)) * 0.35 + rnd(-0.04, 0.04)
            p.set_ir(0, cur)
            p.set_ir(1, 70 + cur * 12.6 + rnd(-3, 3))
            if random.random() < 0.5:
                p.ir[2] = (p.ir[2] + 1) % 65535
            spd = p.hr_value(1)
            p.set_ir(3, 40 + spd * 0.27 + 4 * math.sin(t / 3) + rnd(-1.5, 1.5))
            p.set_ir(4, 37 + spd * 0.25 + 4 * math.cos(t / 3.3) + rnd(-1.5, 1.5))
        else:
            p.set_ir(0, max(0.0, p.ir_value(0) * 0.6))
            p.set_ir(3, 0)
            p.set_ir(4, 0)
            p.set_ir(1, max(25.0, p.ir_value(1) - 2))

        p2 = self.plcs["10.21.2.10"]
        if p2.cpu_running and p2.coils[0]:
            v = p2.ir_value(0) + (p2.hr_value(0) - p2.ir_value(0)) * 0.3 + rnd(-3, 3)
            p2.set_ir(0, v)
            p2.set_ir(1, 6 + v * 0.028 + rnd(-0.3, 0.3))
            if random.random() < 0.6:
                p2.ir[2] = (p2.ir[2] + 1) % 65535
        else:
            p2.set_ir(0, p2.ir_value(0) * 0.5)

        pp = self.plcs["10.22.1.10"]
        sp_ok = pp.cpu_running and not pp.faulted
        paint_safety = self.safety["10.29.2.10"]
        fan = 100.0 if paint_safety.state != "RUN" else (pp.hr_value(2) if sp_ok else 80.0)
        temp = pp.ir_value(0) + (pp.hr_value(0) - pp.ir_value(0)) * 0.15 + rnd(-0.05, 0.05)
        hum = pp.ir_value(1) + (pp.hr_value(1) - pp.ir_value(1)) * 0.15 + rnd(-0.2, 0.2)
        spraying = pp.coils[0] and paint_safety.state == "RUN"
        lel_target = (2.0 + (100.0 - fan) * 0.30) if spraying else 1.0
        lel = pp.ir_value(2) + (lel_target - pp.ir_value(2)) * 0.25 + rnd(-0.15, 0.15)
        pp.set_ir(0, temp)
        pp.set_ir(1, hum)
        pp.set_ir(2, max(0.0, lel))
        pp.set_ir(3, fan * 0.52 + rnd(-0.4, 0.4))
        if lel >= 25.0:
            paint_safety.trip(f"Solvent concentration {lel:.1f}% LEL >= 25% LEL: spray stopped, purge at 100%")
            trips.append(("ZS-PAINT", paint_safety.trip_reason))

        pa = self.plcs["10.24.7.10"]
        if pa.cpu_running and not pa.faulted:
            pa.set_ir(0, pa.ir_value(0) + (pa.hr_value(0) - pa.ir_value(0)) * 0.4 + rnd(-0.4, 0.4))
            if random.random() < 0.3:
                pa.ir[1] = (pa.ir[1] + 1) % 65535

        # Safety BIW: electrode overheating stops the cell through the safety relay (independent function)
        if p.ir_value(1) > 300:
            self.safety["10.29.1.10"].trip(f"Electrode temperature {p.ir_value(1):.0f} degC > 300 degC: cell safe stop")
            trips.append(("ZS-BIW", self.safety["10.29.1.10"].trip_reason))
        p.di[0] = self.safety["10.29.1.10"].state == "RUN"
        pp.di[0] = paint_safety.state == "RUN"

        # AGVs move along a loop (positions in metres on a 100 x 60 plant map)
        for a in self.agvs:
            if a.state == "driving":
                a.phase = (a.phase + a.speed * dt / 0.5) % 1.0
                a.battery = max(20.0, a.battery - 0.004)
            ang = a.phase * 2 * math.pi
            a.x = 50 + 40 * math.cos(ang)
            a.y = 30 + 20 * math.sin(ang)

        self.wear = min(6.0, self.wear + 0.0008 * dt)
        return trips

    def reset(self) -> None:
        self.__init__()
