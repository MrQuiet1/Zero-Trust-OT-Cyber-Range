"""Enforcement points.

* IDMZ firewall A (IT-facing) and firewall B (OT-facing): the session rule bases
  A-1..A-6, A-99 and B-1..B-7, B-98, B-99 of section 3.8.3, written by direction
  of initiation. B-7 exists only while a just-in-time grant is active.
* Cell firewalls: protocol-aware deep-packet inspection of real Modbus/TCP PDUs,
  policy "source -> destination -> protocol -> function" with a read-only
  default, dynamic JIT rules, virtual-patch signatures and rate limits
  (section 3.2.2). Monitor mode forwards and records "would deny"; enforce mode
  blocks. The approved mode for every cell is enforce (monitor is a rollout
  stage only; CM-11 reports any deviation).
"""
from __future__ import annotations

import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import modbus as mb
from .topology import zone_of, is_ot_address, ZONE_BY_ID

ANY = "any"


@dataclass
class Rule:
    id: str
    src: set
    dst: set
    services: set               # {(proto, port)} or {("*", 0)}
    action: str                 # allow | deny
    conduit: str
    inspection: str = ""
    description: str = ""
    dynamic: bool = False
    expires: Optional[float] = None
    alert: bool = False
    enabled: bool = True
    hits: int = 0
    grant_id: Optional[str] = None

    def matches(self, src_ip: str, dst_ip: str, proto: str, port: int) -> bool:
        if not self.enabled:
            return False
        if self.expires is not None and time.time() > self.expires:
            return False
        return (_match_addr(self.src, src_ip) and _match_addr(self.dst, dst_ip)
                and (("*", 0) in self.services or (proto, port) in self.services))

    def to_dict(self) -> dict:
        return {"id": self.id, "src": sorted(self.src), "dst": sorted(self.dst),
                "services": sorted(f"{p}/{n}" for p, n in self.services), "action": self.action,
                "conduit": self.conduit, "inspection": self.inspection, "description": self.description,
                "dynamic": self.dynamic, "expires": self.expires, "enabled": self.enabled, "hits": self.hits}


def _match_addr(spec: set, ip: str) -> bool:
    if ANY in spec or ip in spec:
        return True
    z = zone_of(ip)
    if z and f"zone:{z}" in spec:
        return True
    if "ot:any" in spec and is_ot_address(ip):
        return True
    return False


@dataclass
class Decision:
    action: str          # allow | deny
    rule: str
    enforcement: str
    reason: str
    conduit: Optional[str] = None
    alert: bool = False


class IdmzFirewall:
    def __init__(self, name: str, label: str, rules: list[Rule]):
        self.name, self.label = name, label
        self.rules = rules
        self.approved_ids = {r.id for r in rules if not r.dynamic}
        self.shun: dict[str, str] = {}          # source ip -> reason (automated Tier B blocks)
        self.closed_conduits: set[str] = set()   # conduits closed by playbooks (PB-2, PB-3)

    def evaluate(self, src_ip: str, dst_ip: str, proto: str, port: int) -> Decision:
        if src_ip in self.shun:
            return Decision("deny", f"{self.name}-SHUN", self.label,
                            f"source blocked by automated containment: {self.shun[src_ip]}")
        for r in self.rules:
            if r.matches(src_ip, dst_ip, proto, port):
                if r.action == "allow" and r.conduit in self.closed_conduits:
                    continue
                r.hits += 1
                reason = r.description or r.id
                return Decision(r.action, r.id, self.label, reason, r.conduit, r.alert)
        return Decision("deny", f"{self.name}-IMPLICIT", self.label, "implicit deny")

    def add_dynamic(self, rule: Rule) -> None:
        # dynamic rules are inserted before the final deny rules
        idx = next((i for i, r in enumerate(self.rules) if r.id.endswith("-98") or r.id.endswith("-99")),
                   len(self.rules))
        self.rules.insert(idx, rule)

    def remove_dynamic(self, grant_id: str) -> int:
        before = len(self.rules)
        self.rules = [r for r in self.rules if not (r.dynamic and r.grant_id == grant_id)]
        return before - len(self.rules)

    def purge_expired(self) -> list[Rule]:
        now = time.time()
        expired = [r for r in self.rules if r.dynamic and r.expires is not None and r.expires < now]
        self.rules = [r for r in self.rules if r not in expired]
        return expired

    def dynamic_rules(self) -> list[Rule]:
        return [r for r in self.rules if r.dynamic]

    def to_dict(self) -> dict:
        return {"name": self.name, "label": self.label, "rules": [r.to_dict() for r in self.rules],
                "shun": self.shun, "closed_conduits": sorted(self.closed_conduits)}


def build_firewall_a() -> IdmzFirewall:
    t = {("tcp", 443)}
    rules = [
        Rule("A-1", {"10.10.5.10"}, {"172.16.35.10"}, t, "allow", "C-1/C-2", "Intrusion prevention",
             "Corporate access proxy -> PAM portal (HTTPS after enterprise authentication)"),
        Rule("A-2", {"10.10.10.40"}, {"172.16.35.41", "172.16.35.42"}, t, "allow", "C-6",
             "Intrusion prevention; read-only API", "Named integration host -> API proxy and historian replica"),
        Rule("A-3", {"10.10.10.50"}, {"172.16.35.70"}, t, "allow", "C-7", "Content inspection in gateway",
             "Corporate file staging -> transfer gateway drop zone"),
        Rule("A-4", {"172.16.35.43", "172.16.35.44", "172.16.35.70"}, {"10.255.0.2"}, t, "allow", "C-5/C-20/C-21",
             "Destination pinned to one address", "Publisher bridge, advisory mailbox, transfer gateway -> hub API endpoint"),
        Rule("A-5", {"172.16.35.45"}, {"10.204.0.10", "10.255.0.2"}, t, "allow", "C-15", "",
             "Log forwarder -> SIEM ingestion"),
        Rule("A-6", {"zone:Z3.5-RA", "zone:Z3.5-DATA", "zone:Z3.5-XFER"}, {"10.10.0.123"}, {("udp", 123)},
             "allow", "-", "", "IDMZ hosts -> authenticated time"),
        Rule("A-99", {ANY}, {ANY}, {("*", 0)}, "deny", "-", "Deny, log", "Default deny (IT-facing firewall)"),
    ]
    return IdmzFirewall("A", "IDMZ firewall A (IT-facing, vendor 1, fail closed)", rules)


def build_firewall_b() -> IdmzFirewall:
    rules = [
        Rule("B-1", {"10.50.0.10", "10.50.0.11", "10.50.0.12"}, {"172.16.35.40"}, {("tcp", 8883)}, "allow", "C-13",
             "MQTT protocol validation", "Edge gateways -> MQTT broker (OT-initiated)"),
        Rule("B-2", {"10.30.10.11"}, {"172.16.35.41", "172.16.35.42"}, {("tcp", 4840), ("tcp", 5450)}, "allow", "C-4",
             "Protocol validation", "Historian and OPC UA servers -> replica and aggregation proxy (reverse connect)"),
        Rule("B-3", {"10.30.20.21", "10.30.20.22", "10.30.10.12", "10.30.10.20"}, {"172.16.35.70"}, {("tcp", 443)},
             "allow", "C-7/C-21", "", "Level 3 patch, engineering and inference hosts -> transfer gateway (pull)"),
        Rule("B-4", {"10.30.10.10"}, {"172.16.35.44"}, {("tcp", 443)}, "allow", "C-20", "",
             "MES -> advisory mailbox (pull)"),
        Rule("B-5", {"10.30.30.15"}, {"172.16.35.45"}, {("tcp", 6514)}, "allow", "C-15", "",
             "OT log collector -> log forwarder (syslog over TLS)"),
        Rule("B-6", {"10.30.30.16", "10.30.30.10"}, {"172.16.35.10", "172.16.35.11"}, {("tcp", 443)}, "allow",
             "C-3 control", "", "PAM vault and OT policy service -> PAM components"),
        Rule("B-98", {"zone:Z3.5-DATA", "zone:Z3.5-XFER"}, {"ot:any"}, {("*", 0)}, "deny", "-",
             "Deny, log, alert", "IDMZ data and transfer functions may never initiate into OT", alert=True),
        Rule("B-99", {ANY}, {ANY}, {("*", 0)}, "deny", "-", "Deny, log", "Default deny (OT-facing firewall)"),
    ]
    return IdmzFirewall("B", "IDMZ firewall B (OT-facing, vendor 2, fail closed)", rules)


# ------------------------------------------------------------------ cell firewalls

@dataclass
class FunctionSpec:
    """Permitted Modbus functions: fc -> optional set of sub-functions or (lo, hi) address range."""
    allow: dict


@dataclass
class PolicyEntry:
    id: str
    src: set
    dst: set
    spec: FunctionSpec
    description: str


@dataclass
class DynamicRule:
    id: str
    src: str
    dst: str
    spec: FunctionSpec
    expires: float
    grant_id: str
    work_order: str
    user: str
    hits: int = 0


@dataclass
class Signature:
    id: str
    advisory: str
    description: str
    attck: str
    severity: str
    match: Callable[[mb.Request, int], bool]


@dataclass
class Verdict:
    action: str            # allow | deny | would-deny (monitor mode)
    rule: str
    reason: str
    signature: Optional[Signature] = None
    dynamic: Optional[DynamicRule] = None


READS = {mb.READ_COILS: None, mb.READ_DISCRETE_INPUTS: None, mb.READ_HOLDING_REGISTERS: None,
         mb.READ_INPUT_REGISTERS: None}

# Operator command coils (address ranges) that SCADA and HMIs may write: run/stop and fault reset
OPERATE = {mb.WRITE_SINGLE_COIL: (0, 1)}

ENG_READ = {mb.ENGINEERING: {mb.ENG_READ_PROGRAM, mb.ENG_READ_INFO}}


def _spec_allows(spec: FunctionSpec, req: mb.Request) -> bool:
    fc = req.function
    if fc not in spec.allow:
        return False
    cond = spec.allow[fc]
    if cond is None:
        return True
    if isinstance(cond, tuple):
        lo, hi = cond
        a = req.address
        q = req.quantity or 1
        return a is not None and lo <= a and a + q - 1 <= hi
    if isinstance(cond, set):
        return req.sub_function in cond
    return False


def _sig_force_listen_only(req: mb.Request, raw_len: int) -> bool:
    return req.function == mb.DIAGNOSTICS and req.sub_function == mb.DIAG_FORCE_LISTEN_ONLY


def _sig_malformed_write_multiple(req: mb.Request, raw_len: int) -> bool:
    if req.function != mb.WRITE_MULTIPLE_REGISTERS or len(req.pdu) < 6:
        return False
    qty, nbytes = struct.unpack(">HB", req.pdu[3:6])
    return nbytes != len(req.pdu) - 6 or nbytes != 2 * qty


def _sig_oversized(req: mb.Request, raw_len: int) -> bool:
    return len(req.pdu) > mb.MAX_PDU or req.length != len(req.pdu) + 1 or req.protocol_id != 0


def _sig_unauth_stop(req: mb.Request, raw_len: int) -> bool:
    return req.function == mb.ENGINEERING and req.sub_function == mb.ENG_STOP_CPU


VIRTUAL_PATCHES = [
    Signature("VP-1001", "ADV-2025-0412 (illustrative vendor advisory)",
              "Diagnostics 0x08/0x0004 Force Listen Only: legacy controller stops answering (loss of view)",
              "T0814 Denial of Service", "high", _sig_force_listen_only),
    Signature("VP-1002", "ADV-2024-1187 (illustrative vendor advisory)",
              "Write Multiple Registers with inconsistent byte count: memory corruption in legacy firmware",
              "T0866 Exploitation of Remote Services", "high", _sig_malformed_write_multiple),
    Signature("VP-1003", "Protocol anomaly",
              "Malformed MBAP header or PDU longer than 253 bytes", "T0866 Exploitation of Remote Services",
              "medium", _sig_oversized),
    Signature("VP-1004", "ADV-2023-0931 (illustrative vendor advisory)",
              "Unauthenticated remote CPU stop on legacy controller", "T0881 Service Stop", "critical",
              _sig_unauth_stop),
]


class CellFirewall:
    """Protocol-aware firewall in front of the PLCs of one area (DIN-rail, bridge mode)."""

    def __init__(self, fw_id: str, area_zone: str, cell_zones: list[str], plc_ips: list[str],
                 scada_ips: list[str], hmi_ips: list[str], eng_ips: list[str], critical: bool):
        self.id = fw_id
        self.area_zone = area_zone
        self.cell_zones = cell_zones
        self.plc_ips = set(plc_ips)
        self.critical = critical
        self.mode = "enforce"
        self.approved_mode = "enforce"
        self.mode_change_ref = ""
        self.policy: list[PolicyEntry] = [
            PolicyEntry(f"{fw_id}-P1", set(scada_ips), set(plc_ips), FunctionSpec({**READS, **OPERATE}),
                        "SCADA -> PLC: read tags; operator run/stop and fault-reset coils only"),
            PolicyEntry(f"{fw_id}-P2", set(hmi_ips), set(plc_ips), FunctionSpec({**READS, **OPERATE}),
                        "HMI -> PLC: read tags; operator coils only (no configuration change)"),
            PolicyEntry(f"{fw_id}-P3", set(eng_ips), set(plc_ips),
                        FunctionSpec({**READS, **ENG_READ, mb.DIAGNOSTICS: {mb.DIAG_RETURN_QUERY}}),
                        "Engineering jump hosts -> PLC: read and program upload at any time; "
                        "writes, download, stop and firmware only under a JIT rule"),
        ]
        self.dynamic: list[DynamicRule] = []
        self.signatures = list(VIRTUAL_PATCHES)
        self._rate: dict[str, deque] = defaultdict(deque)
        self.counters = {"allowed": 0, "denied": 0, "would_deny": 0, "vp_hits": 0, "rate_drops": 0}
        self.approved_policy_ids = [p.id for p in self.policy]

    def add_dynamic(self, rule: DynamicRule) -> None:
        self.dynamic.append(rule)

    def remove_dynamic(self, grant_id: str) -> int:
        n = len(self.dynamic)
        self.dynamic = [d for d in self.dynamic if d.grant_id != grant_id]
        return n - len(self.dynamic)

    def purge_expired(self) -> list[DynamicRule]:
        now = time.time()
        gone = [d for d in self.dynamic if d.expires < now]
        self.dynamic = [d for d in self.dynamic if d.expires >= now]
        return gone

    def _rate_ok(self, src: str, limit: int) -> bool:
        now = time.time()
        q = self._rate[src]
        q.append(now)
        while q and now - q[0] > 1.0:
            q.popleft()
        return len(q) <= limit

    def inspect(self, src_ip: str, dst_ip: str, req: mb.Request, raw_len: int, rate_limit: int) -> Verdict:
        verdict = self._decide(src_ip, dst_ip, req, raw_len, rate_limit)
        if verdict.action == "allow":
            self.counters["allowed"] += 1
        elif verdict.action == "deny":
            self.counters["denied"] += 1
        if verdict.signature is not None:
            self.counters["vp_hits"] += 1
        if verdict.action == "deny" and self.mode == "monitor" and verdict.rule != "RATE":
            self.counters["denied"] -= 1
            self.counters["would_deny"] += 1
            return Verdict("would-deny", verdict.rule, verdict.reason + " [monitor mode: forwarded]",
                           verdict.signature, verdict.dynamic)
        return verdict

    def _decide(self, src_ip, dst_ip, req, raw_len, rate_limit) -> Verdict:
        if not self._rate_ok(src_ip, rate_limit):
            self.counters["rate_drops"] += 1
            return Verdict("deny", "RATE", f"rate limit {rate_limit} requests/s per source exceeded (SR 7.1)")
        for sig in self.signatures:
            if sig.match(req, raw_len):
                return Verdict("deny", sig.id, f"virtual patch {sig.id}: {sig.description} [{sig.advisory}]", sig)
        for d in self.dynamic:
            if d.src == src_ip and d.dst == dst_ip and time.time() <= d.expires and _spec_allows(d.spec, req):
                d.hits += 1
                return Verdict("allow", d.id, f"dynamic JIT rule for {d.work_order} ({d.user})", dynamic=d)
        for p in self.policy:
            if src_ip in p.src and dst_ip in p.dst and _spec_allows(p.spec, req):
                return Verdict("allow", p.id, p.description)
        known = any(src_ip in p.src for p in self.policy)
        why = "function not in allowlist for this source (read-only default)" if known else \
            "source is not an allowlisted peer of this controller (proxy identity)"
        return Verdict("deny", f"{self.id}-DEFAULT", f"{req.describe()}: {why}")

    def policy_is_approved(self) -> bool:
        return self.mode == self.approved_mode and [p.id for p in self.policy] == self.approved_policy_ids

    def to_dict(self) -> dict:
        return {"id": self.id, "area": self.area_zone, "cells": self.cell_zones, "mode": self.mode,
                "approved_mode": self.approved_mode, "critical": self.critical, "counters": dict(self.counters),
                "policy": [{"id": p.id, "src": sorted(p.src), "dst": sorted(p.dst), "description": p.description}
                           for p in self.policy],
                "dynamic": [{"id": d.id, "src": d.src, "dst": d.dst, "expires": d.expires, "work_order": d.work_order,
                             "user": d.user, "hits": d.hits,
                             "functions": sorted(f"0x{k:02X}" for k in d.spec.allow)} for d in self.dynamic],
                "virtual_patches": [{"id": s.id, "advisory": s.advisory, "description": s.description,
                                     "attck": s.attck} for s in self.signatures]}


def build_cell_firewalls() -> dict[str, CellFirewall]:
    eng = ["10.30.20.21", "10.30.20.22"]
    return {
        "CFW-BIW": CellFirewall("CFW-BIW", "Z2-BIW", ["Z1-BIW-01", "Z1-BIW-02"], ["10.21.1.10", "10.21.2.10"],
                                ["10.20.1.10"], ["10.20.1.21"], eng, critical=True),
        "CFW-PAINT": CellFirewall("CFW-PAINT", "Z2-PAINT", ["Z1-PAINT-01"], ["10.22.1.10"],
                                  ["10.20.2.10"], [], eng, critical=True),
        "CFW-ASSY": CellFirewall("CFW-ASSY", "Z2-ASSY", ["Z1-ASSY-07"], ["10.24.7.10"],
                                 ["10.20.4.10"], ["10.20.4.21"], eng, critical=False),
    }


def cell_firewall_for(plc_ip: str, fws: dict[str, CellFirewall]) -> Optional[CellFirewall]:
    for fw in fws.values():
        if plc_ip in fw.plc_ips:
            return fw
    return None


def zone_rank(ip: str) -> float:
    z = zone_of(ip)
    return ZONE_BY_ID[z].rank if z else 5.0
