"""IIoT telemetry path: edge gateways -> IDMZ MQTT broker -> cloud publisher bridge
(sections 2.8.2, 2.8.5, 3.7.1 and 3.8.2).

* Gateways authenticate with X.509 certificates from the OT Device Issuing CA
  and sign every batch (ECDSA P-256) with gateway id, sequence and event time.
* The broker enforces certificate-subject ACLs (publish only to the gateway's
  own area; Sparkplug NCMD/DCMD denied globally; no subscribe), packet and rate
  limits, and validates schema, range, event time (+-120 s), sequence
  continuity and topic-to-identity binding. Failures are quarantined in the
  IDMZ and counted per device.
* Valid messages enter a seven-day store-and-forward buffer (AD-12). The cloud
  bridge publishes only when the IT-facing conduit is open (not in island mode),
  and replays in event-time order after reconnection.
"""
from __future__ import annotations

import base64
import time
from collections import defaultdict, deque
from typing import Optional

from . import config
from .pki import PKI, Identity, batch_digest


def topic_area(topic: str) -> Optional[str]:
    parts = topic.split("/")
    if len(parts) >= 3 and parts[0] == "automation":
        return parts[2]
    return None


class EdgeGateway:
    def __init__(self, ident: Identity, ip: str, area: str, sensors: list):
        self.id = ident.cn
        self.ident = ident
        self.ip = ip
        self.area = area
        self.sensors = sensors
        self.seq = 0
        self.online = True

    def make_batch(self, t: float, wear: float = 0.0) -> dict:
        self.seq += 1
        recs = []
        for s in self.sensors:
            w = wear if s.signal == "vibration_rms" and s.area == "biw" else 0.0
            recs.append({"asset_id": s.asset, "signal": s.signal, "unit": s.unit, "value": s.sample(t, w),
                         "event_time": round(time.time(), 3)})
        batch = {"gateway_id": self.id, "seq": self.seq, "event_time": round(time.time(), 3), "data_class": 3,
                 "topic": f"automation/{config.SITE}/{self.area}/{self.sensors[0].cell}/batch", "records": recs}
        batch["sig"] = base64.b64encode(self.ident.sign(batch_digest(batch))).decode()
        return batch


class IdmzBroker:
    def __init__(self, engine, pki: PKI):
        self.e = engine
        self.pki = pki
        self.limits = {s.signal + "@" + s.asset: (s.lo, s.hi) for s in engine.plant.sensors}
        self.last_seq: dict[str, int] = {}
        self.rate: dict[str, deque] = defaultdict(deque)
        self.buffer: deque = deque(maxlen=200000)   # demo-scale seven-day buffer
        self.quarantine: dict[str, int] = defaultdict(int)
        self.accepted = 0
        self.rejected_connections = 0
        self.gaps = 0
        self.duplicates = 0
        self.connected: dict[str, str] = {}          # client cn -> role

    # ---------------------------------------------------------------- connection (TLS client auth)
    def connect(self, ident: Identity, src_ip: str, listener: str = "ot-facing",
                scenario: Optional[str] = None) -> tuple[bool, str]:
        if listener != "ot-facing":
            self.rejected_connections += 1
            return False, "no listener on the IT-facing interface (section 3.8.2)"
        flow = self.e.fabric.send(src_ip, "172.16.35.40", "tcp", 8883, "mqtt", scenario=scenario, quiet=True)
        if flow.action != "allow":
            self.rejected_connections += 1
            return False, f"firewall B: {flow.reason}"
        issuing = self.pki.hybrid_ca if ident.cn.startswith("brg-") else self.pki.ot_ca
        ok, why = self.pki.verify_chain(ident.cert, issuing)
        if not ok:
            self.rejected_connections += 1
            self.e.ids.alert("BRK-01", src=src_ip, dst="172.16.35.40", detail=f"{ident.cn}: {why}",
                             scenario=scenario, t_event=time.time())
            return False, f"TLS handshake failed: {why}"
        role = "cloud-bridge" if ident.cn.startswith("brg-") else "edge-gateway"
        self.connected[ident.cn] = role
        return True, f"mutual TLS 1.3 established; role {role}; {why}"

    # ---------------------------------------------------------------- ACL
    def acl(self, cn: str, op: str, topic: str) -> tuple[bool, str]:
        role = self.connected.get(cn)
        if role is None:
            return False, "client not connected"
        if "/NCMD/" in topic or "/DCMD/" in topic or topic.startswith("$SYS"):
            return False, "global deny: Sparkplug node/device command topics and broker internals"
        if role == "edge-gateway":
            if op != "publish":
                return False, "edge gateways may not subscribe"
            area = cn.split("-")[2] if cn.count("-") >= 3 else ""
            if topic.startswith(f"automation/{config.SITE}/{area}/"):
                return True, "publish permitted to own area sub-tree"
            return False, f"topic outside the certificate subject's sub-tree automation/{config.SITE}/{area}/#"
        if role == "cloud-bridge":
            if op == "subscribe" and topic.startswith(f"automation/{config.SITE}/"):
                return True, "bridge may subscribe"
            return False, "cloud bridge may not publish (deny publish #)"
        return False, "no role"

    # ---------------------------------------------------------------- publish + validation
    def publish(self, cn: str, src_ip: str, topic: str, payload: dict, size: int = 0,
                scenario: Optional[str] = None) -> tuple[bool, str]:
        ok, why = self.acl(cn, "publish", topic)
        if not ok:
            if "command topics" in why:
                self.e.ids.alert("BRK-03", src=src_ip, dst="172.16.35.40", detail=f"{cn} -> {topic}: {why}",
                                 scenario=scenario, t_event=time.time())
            else:
                self.e.ids.alert("BRK-02", src=src_ip, dst="172.16.35.40", detail=f"{cn} -> {topic}: {why}",
                                 scenario=scenario, t_event=time.time())
            self.quarantine[cn] += 1
            return False, f"ACL: {why}"
        now = time.time()
        q = self.rate[cn]
        q.append(now)
        while q and now - q[0] > 1:
            q.popleft()
        if len(q) > config.BROKER_MAX_RATE:
            self.quarantine[cn] += 1
            return False, "rate limit 50 messages/s exceeded"
        if size > config.BROKER_MAX_PACKET:
            self.quarantine[cn] += 1
            return False, "packet larger than 64 KiB"
        reason = self._validate(cn, topic, payload)
        if reason:
            self.quarantine[cn] += 1
            self.e.ids.alert("BRK-02", src=src_ip, dst="172.16.35.40", detail=f"{cn}: {reason}",
                             scenario=scenario, t_event=now, dedupe=2.0)
            return False, f"quarantined in IDMZ: {reason}"
        self.accepted += 1
        self.buffer.append(payload)
        return True, "accepted into store-and-forward buffer"

    def _validate(self, cn: str, topic: str, b: dict) -> Optional[str]:
        for f in ("gateway_id", "seq", "event_time", "records", "sig", "data_class"):
            if f not in b:
                return f"schema: missing field {f}"
        if b["gateway_id"] != cn:
            return f"gateway_id {b['gateway_id']} does not match certificate subject {cn}"
        if topic_area(topic) != topic_area(b.get("topic", topic)):
            return "topic does not match payload"
        if abs(time.time() - float(b["event_time"])) > config.EVENT_TIME_TOLERANCE:
            return f"event time outside +-{config.EVENT_TIME_TOLERANCE} s of the IDMZ clock (time-shift/replay)"
        last = self.last_seq.get(cn, 0)
        if b["seq"] <= last:
            self.duplicates += 1
            return f"duplicate or replayed sequence {b['seq']} (last {last})"
        if b["seq"] > last + 1 and last:
            self.gaps += 1      # gaps are flagged, not rejected
        for r in b["records"]:
            key = r.get("signal", "") + "@" + r.get("asset_id", "")
            lo, hi = self.limits.get(key, (None, None))
            if lo is None:
                return f"unknown signal {key}"
            if not (lo <= float(r["value"]) <= hi):
                return f"{key} = {r['value']} outside engineering range [{lo}, {hi}]"
        self.last_seq[cn] = b["seq"]
        return None

    def snapshot(self) -> dict:
        return {"accepted": self.accepted, "buffered": len(self.buffer), "quarantine": dict(self.quarantine),
                "rejected_connections": self.rejected_connections, "gaps": self.gaps,
                "duplicates": self.duplicates, "connected": self.connected}


class CloudBridge:
    """IDMZ cloud publisher bridge (sa-plant-publisher via X.509 workload identity federation)."""

    def __init__(self, engine, ident: Identity):
        self.e = engine
        self.ident = ident
        self.published = 0
        self.replayed = 0
        self.was_island = False

    def pump(self, max_items: int = 500) -> int:
        e = self.e
        if e.island_mode:
            self.was_island = True
            return 0
        if not e.broker.buffer:
            return 0
        flow = e.fabric.send("172.16.35.43", "10.255.0.2", "tcp", 443, "https", quiet=True)
        if flow.action != "allow":
            return 0
        n = 0
        replay = self.was_island
        items = sorted(list(e.broker.buffer)[:max_items], key=lambda b: b["event_time"]) if replay else \
            list(e.broker.buffer)[:max_items]
        for _ in range(len(items)):
            e.broker.buffer.popleft()
        for b in items:
            if e.cloud.pubsub_publish("sa-plant-publisher", "vpc-c-hub", b, replay=replay):
                n += 1
        self.published += n
        if replay:
            self.replayed += n
            e.bus.emit("broker", f"Reconnection: {n} buffered batches replayed in event-time order (flag replay)",
                       "info", replayed=n)
            e.audit.append("resilience", "Store-and-forward replay after island mode", "cloud bridge",
                           outcome=f"{n} batches", controls=["XW-17", "XW-27"], cm_rules=["CM-20"])
            self.was_island = False
        return n


class DataDiode:
    """Hardware unidirectional gateway on conduit C-4 (Body-in-White and Paint)."""

    def __init__(self):
        self.transmitted = 0
        self.inbound_attempts = 0

    def transmit_from_ot(self, records: int) -> None:
        self.transmitted += records

    def attempt_inbound(self) -> str:
        self.inbound_attempts += 1
        return ("physically impossible: the OT-side module has an optical transmitter and no receiver; "
                "the IDMZ-side module can only receive (section 3.8.1)")
