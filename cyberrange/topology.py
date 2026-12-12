"""Zones, conduits, hosts and the illustrative address plan.

Zone and conduit identifiers, Purdue levels and target security levels are taken
unchanged from the architecture documents (sections 2.4.2, 2.4.4, 2.7.8, 2.11.3
and 2.11.4). The documents state that IP ranges are illustrative; the plan below
is the one value fixed for this implementation and is printed in the report.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, asdict
from typing import Optional

FR_ORDER = ["IAC", "UC", "SI", "DC", "RDF", "TRE", "RA"]


@dataclass
class Zone:
    id: str
    name: str
    level: str               # Purdue level label: "5", "4", "3.5", "3", "2", "1-0", "overlay", "cross"
    rank: float              # numeric level used for rules (5 .. 0)
    kind: str                # external | cloud | it | ip | idmz | ot | safety | wireless | overlay | mgmt
    sl_t: str                # target security level as published
    vector: Optional[list]   # SL-T vector {IAC, UC, SI, DC, RDF, TRE, RA}
    subnets: list
    contents: str
    layout: dict = field(default_factory=dict)  # x, y, w, h for the dashboard

    def to_dict(self):
        return asdict(self)


Z = Zone
ZONES: list[Zone] = [
    Z("Z5-EXT", "External / Internet", "5", 5.0, "external", "none", None,
      ["198.51.100.0/24", "203.0.113.0/24"], "OEM vendors, remote workforce, internet, adversary infrastructure",
      {"x": 12, "y": 22, "w": 150, "h": 70}),
    Z("Z5-GCP-EDGE", "GCP internet edge", "5", 5.0, "cloud", "SL-eq 3", [3, 3, 3, 2, 3, 3, 3],
      ["192.0.2.0/24"], "External load balancer, Cloud Armor, Identity-Aware Proxy",
      {"x": 186, "y": 22, "w": 140, "h": 70}),
    Z("Z5-GCP-NET", "GCP routing VPC", "5", 5.0, "cloud", "SL-eq 3", [3, 3, 3, 2, 3, 2, 3],
      ["10.200.0.0/24", "10.255.0.0/24"], "Hub VPC, interconnect attachments, Cloud Routers, PSC endpoint 10.255.0.2",
      {"x": 336, "y": 22, "w": 150, "h": 70}),
    Z("Z5-GCP-IIOT", "GCP sp-iiot", "5", 5.0, "cloud", "SL-eq 2", [2, 2, 2, 2, 2, 2, 2],
      ["10.201.0.0/22"], "Pub/Sub ingestion, Dataflow validation, BigQuery datasets",
      {"x": 496, "y": 22, "w": 150, "h": 70}),
    Z("Z5-GCP-ML", "GCP sp-ml", "5", 5.0, "cloud", "SL-eq 3", [3, 3, 3, 3, 3, 2, 2],
      ["10.202.0.0/21"], "Training, signed model registry, advisory service",
      {"x": 656, "y": 22, "w": 150, "h": 70}),
    Z("Z5-GCP-IP", "GCP sp-ip", "5", 5.0, "cloud", "SL-eq 4", [4, 3, 3, 4, 4, 3, 2],
      ["10.203.0.0/22"], "PLM vault replica, engineering VDI, supplier exchange (no egress)",
      {"x": 816, "y": 22, "w": 150, "h": 70}),
    Z("Z5-GCP-SEC", "GCP sp-sec / sp-mgmt", "5", 5.0, "cloud", "SL-eq 3", [3, 3, 3, 2, 3, 3, 3],
      ["10.204.0.0/24"], "Central log buckets, Security Command Center, Google Security Operations, pipeline",
      {"x": 976, "y": 22, "w": 196, "h": 70}),
    Z("Z4-CORP", "Corporate IT", "4", 4.0, "it", "SL-eq 2", [2, 2, 2, 2, 2, 2, 2],
      ["10.10.0.0/16"], "ERP, e-mail, user endpoints, CMMS, corporate access proxy, corporate directory",
      {"x": 12, "y": 122, "w": 560, "h": 64}),
    Z("Z4-IP", "IP Enclave", "4", 4.0, "ip", "SL-eq 4", [4, 3, 3, 4, 4, 3, 2],
      ["10.11.0.0/24"], "PLM/CAD vault, process engineering repositories, on-premises VDI pool",
      {"x": 590, "y": 122, "w": 230, "h": 64}),
    Z("Z3.5-RA", "IDMZ Remote Access", "3.5", 3.5, "idmz", "SL 3", [3, 3, 3, 2, 3, 3, 3],
      ["172.16.35.0/27"], "PAM portal and session proxy, MFA proxy",
      {"x": 120, "y": 236, "w": 250, "h": 58}),
    Z("Z3.5-DATA", "IDMZ Data Exchange", "3.5", 3.5, "idmz", "SL 3", [3, 2, 3, 2, 3, 3, 3],
      ["172.16.35.32/27"], "MQTT broker pair, OPC UA aggregation proxy, historian replica, cloud bridge, log forwarder",
      {"x": 390, "y": 236, "w": 300, "h": 58}),
    Z("Z3.5-XFER", "IDMZ Transfer and Update", "3.5", 3.5, "idmz", "SL 3", [3, 3, 3, 2, 3, 3, 2],
      ["172.16.35.64/27"], "File transfer gateway, multi-engine scanning, media kiosk",
      {"x": 710, "y": 236, "w": 250, "h": 58}),
    Z("Z3-OPS", "Site Operations", "3", 3.0, "ot", "SL 2", [2, 2, 2, 2, 2, 2, 2],
      ["10.30.10.0/24"], "MES, plant historian, edge inference node, patch server",
      {"x": 12, "y": 346, "w": 220, "h": 58}),
    Z("Z3-ENG", "Engineering", "3", 3.0, "ot", "SL 3", [3, 3, 3, 3, 3, 3, 2],
      ["10.30.20.0/24"], "Hardened engineering jump hosts, logic version control, offline backups",
      {"x": 246, "y": 346, "w": 220, "h": 58}),
    Z("Z3-SEC", "OT Security Services", "3", 3.0, "ot", "SL 3", [3, 3, 3, 3, 3, 3, 3],
      ["10.30.30.0/24"], "OT directory (separate forest), OT PDP, OT CA, NAC, firewall manager, NIDS console, log collector, PAM vault",
      {"x": 480, "y": 346, "w": 250, "h": 58}),
    Z("Z3-FLEET", "AGV Fleet Management", "3", 3.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.30.40.0/24"], "VDA 5050 master control (fleet manager), fleet broker",
      {"x": 744, "y": 346, "w": 200, "h": 58}),
    Z("ZM-OOB", "Out-of-band Management and Monitoring", "cross", 2.5, "mgmt", "SL 3", [3, 3, 3, 2, 3, 3, 2],
      ["10.99.0.0/24"], "TAP and SPAN aggregation, NIDS sensors, management interfaces",
      {"x": 1000, "y": 346, "w": 172, "h": 250}),
    Z("Z2-PRESS", "Area Supervisory - Press", "2", 2.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.20.3.0/24"], "SCADA server and HMIs, Press shop",
      {"x": 12, "y": 446, "w": 220, "h": 54}),
    Z("Z2-BIW", "Area Supervisory - Body-in-White", "2", 2.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.20.1.0/24"], "SCADA server and HMIs, Body-in-White",
      {"x": 246, "y": 446, "w": 220, "h": 54}),
    Z("Z2-PAINT", "Area Supervisory - Paint", "2", 2.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.20.2.0/24"], "SCADA server and HMIs, Paint shop",
      {"x": 480, "y": 446, "w": 220, "h": 54}),
    Z("Z2-ASSY", "Area Supervisory - Final Assembly", "2", 2.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.20.4.0/24"], "SCADA server and HMIs with shared log-on (exception LX-004)",
      {"x": 714, "y": 446, "w": 230, "h": 54}),
    Z("Z1-BIW-01", "Cell BIW-01 Welding (critical)", "1-0", 1.0, "ot", "SL 3", [2, 2, 3, 1, 3, 2, 3],
      ["10.21.1.0/24"], "Legacy PLC (LX-001), legacy robot controllers (LX-002), weld guns, I/O",
      {"x": 12, "y": 540, "w": 180, "h": 58}),
    Z("Z1-BIW-02", "Cell BIW-02 Handling", "1-0", 1.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.21.2.0/24"], "Modern PLC and robot controller with OPC UA certificates",
      {"x": 202, "y": 540, "w": 160, "h": 58}),
    Z("Z1-PAINT-01", "Cell PAINT-01 Booth (critical)", "1-0", 1.0, "ot", "SL 3", [2, 2, 3, 1, 3, 2, 3],
      ["10.22.1.0/24"], "Paint booth PLC, solvent LEL measurement, ventilation",
      {"x": 372, "y": 540, "w": 170, "h": 58}),
    Z("Z1-ASSY-07", "Cell ASSY-07 Torque", "1-0", 1.0, "ot", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.24.7.0/24"], "Torque station PLC behind an unmanaged switch (LX-005)",
      {"x": 552, "y": 540, "w": 150, "h": 58}),
    Z("ZW-AGV", "AGV Mobile Zone", "1-0", 1.0, "wireless", "SL 2", [2, 2, 2, 1, 2, 2, 2],
      ["10.40.0.0/22"], "AGVs with TPM 2.0 certificates, WPA3-Enterprise EAP-TLS access points",
      {"x": 712, "y": 540, "w": 130, "h": 58}),
    Z("ZI-IIOT", "IIoT Sensor Overlay", "overlay", 1.0, "overlay", "SL 2", [2, 2, 2, 2, 2, 2, 1],
      ["10.50.0.0/22"], "Vibration, thermal and energy sensors; TPM-backed edge gateways; no control path",
      {"x": 852, "y": 540, "w": 140, "h": 58}),
    Z("ZS-BIW", "Safety Zone - Body-in-White", "1-0", 0.5, "safety", "SL 4 (RDF)", [3, 3, 3, 1, 4, 2, 3],
      ["10.29.1.0/24"], "Safety PLC, e-stop chain, light curtains, safety scanners (isolated)",
      {"x": 12, "y": 640, "w": 260, "h": 52}),
    Z("ZS-PAINT", "Safety Zone - Paint", "1-0", 0.5, "safety", "SL 4 (RDF)", [3, 3, 3, 1, 4, 2, 3],
      ["10.29.2.0/24"], "Safety PLC, LEL interlock, ventilation interlock (isolated)",
      {"x": 300, "y": 640, "w": 260, "h": 52}),
]
ZONE_BY_ID = {z.id: z for z in ZONES}

# Hosts: ip -> (name, zone, role, managed/legacy note)
HOSTS: dict[str, dict] = {}


def _h(ip, name, zone, role, **kw):
    HOSTS[ip] = {"ip": ip, "name": name, "zone": zone, "role": role, **kw}


_h("198.51.100.25", "OEM vendor laptop (internet)", "Z5-EXT", "vendor")
_h("203.0.113.66", "Adversary infrastructure / AiTM relay", "Z5-EXT", "adversary")
_h("192.0.2.10", "External Application LB + Cloud Armor + IAP", "Z5-GCP-EDGE", "edge")
_h("10.255.0.2", "Private Service Connect endpoint (Google APIs)", "Z5-GCP-NET", "psc")
_h("10.200.0.5", "Cloud Router R1", "Z5-GCP-NET", "router")
_h("10.201.0.15", "Dataflow worker sa-df-ingest", "Z5-GCP-IIOT", "workload")
_h("10.202.0.20", "Vertex AI training job sa-ml-train", "Z5-GCP-ML", "workload")
_h("10.203.0.30", "Engineering VDI workstation pool", "Z5-GCP-IP", "vdi")
_h("10.204.0.10", "Google Security Operations ingestion", "Z5-GCP-SEC", "siem")
_h("10.10.5.10", "Corporate identity-aware access proxy", "Z4-CORP", "access-proxy")
_h("10.10.1.5", "Corporate AD domain controller", "Z4-CORP", "dc")
_h("10.10.10.40", "ERP/MES integration host", "Z4-CORP", "integration")
_h("10.10.10.50", "Corporate file staging", "Z4-CORP", "file-staging")
_h("10.10.10.60", "CMMS maintenance planning (advisory connector)", "Z4-CORP", "cmms")
_h("10.10.20.15", "Corporate workstation FIN-0415", "Z4-CORP", "workstation")
_h("10.10.20.30", "Design engineer workstation (managed)", "Z4-CORP", "workstation")
_h("10.11.0.10", "PLM/CAD vault", "Z4-IP", "plm")
_h("10.11.0.20", "On-premises VDI pool", "Z4-IP", "vdi")
_h("172.16.35.10", "PAM access portal / session broker", "Z3.5-RA", "pam-portal")
_h("172.16.35.11", "PAM session manager (protocol proxy)", "Z3.5-RA", "pam-proxy")
_h("172.16.35.40", "MQTT 5 broker pair (VIP)", "Z3.5-DATA", "mqtt-broker")
_h("172.16.35.41", "OPC UA aggregation proxy / read-only API proxy", "Z3.5-DATA", "opcua-proxy")
_h("172.16.35.42", "Historian replica", "Z3.5-DATA", "historian-replica")
_h("172.16.35.43", "Cloud publisher bridge", "Z3.5-DATA", "cloud-bridge")
_h("172.16.35.44", "Advisory mailbox", "Z3.5-DATA", "advisory-mailbox")
_h("172.16.35.45", "IDMZ log forwarder", "Z3.5-DATA", "log-forwarder")
_h("172.16.35.70", "File transfer gateway (multi-engine scan)", "Z3.5-XFER", "transfer-gw")
_h("172.16.35.71", "Media scanning kiosk", "Z3.5-XFER", "kiosk")
_h("10.30.10.10", "MES", "Z3-OPS", "mes")
_h("10.30.10.11", "Plant historian", "Z3-OPS", "historian")
_h("10.30.10.12", "Edge inference node", "Z3-OPS", "inference")
_h("10.30.10.20", "Level 3 patch server", "Z3-OPS", "patch")
_h("10.30.20.21", "Engineering jump host EWS-21", "Z3-ENG", "jump-host")
_h("10.30.20.22", "Engineering jump host EWS-22", "Z3-ENG", "jump-host")
_h("10.30.20.30", "Logic version control and backup", "Z3-ENG", "logic-repo")
_h("10.30.30.10", "OT directory and OT policy service (OT PDP)", "Z3-SEC", "ot-pdp")
_h("10.30.30.11", "OT Device Issuing CA", "Z3-SEC", "ot-ca")
_h("10.30.30.12", "NAC policy server", "Z3-SEC", "nac")
_h("10.30.30.13", "Industrial firewall manager", "Z3-SEC", "fw-manager")
_h("10.30.30.14", "OT NIDS console", "Z3-SEC", "nids")
_h("10.30.30.15", "OT log collector", "Z3-SEC", "log-collector")
_h("10.30.30.16", "PAM credential vault", "Z3-SEC", "pam-vault")
_h("10.30.40.10", "AGV fleet manager (VDA 5050 master control)", "Z3-FLEET", "fleet-manager")
_h("10.20.1.10", "SCADA server BIW", "Z2-BIW", "scada")
_h("10.20.1.21", "Operator HMI BIW-1", "Z2-BIW", "hmi")
_h("10.20.2.10", "SCADA server PAINT", "Z2-PAINT", "scada")
_h("10.20.3.10", "SCADA server PRESS", "Z2-PRESS", "scada")
_h("10.20.4.10", "SCADA server ASSY", "Z2-ASSY", "scada")
_h("10.20.4.21", "Operator HMI ASSY (shared log-on, LX-004)", "Z2-ASSY", "hmi")
_h("10.21.1.10", "PLC-BIW-01 (legacy, LX-001)", "Z1-BIW-01", "plc", legacy=True)
_h("10.21.1.20", "Robot controller R1 (legacy, LX-002)", "Z1-BIW-01", "robot", legacy=True)
_h("10.21.2.10", "PLC-BIW-02 (modern)", "Z1-BIW-02", "plc")
_h("10.22.1.10", "PLC-PAINT-01", "Z1-PAINT-01", "plc", legacy=True)
_h("10.24.7.10", "PLC-ASSY-07", "Z1-ASSY-07", "plc", legacy=True)
_h("10.29.1.10", "Safety PLC BIW (LX-006)", "ZS-BIW", "safety-plc")
_h("10.29.2.10", "Safety PLC PAINT", "ZS-PAINT", "safety-plc")
for _i in range(1, 7):
    _h(f"10.40.0.{10 + _i}", f"AGV-00{_i}", "ZW-AGV", "agv")
_h("10.50.0.10", "Edge gateway egw-plant1-biw-01", "ZI-IIOT", "edge-gateway")
_h("10.50.0.11", "Edge gateway egw-plant1-paint-01", "ZI-IIOT", "edge-gateway")
_h("10.50.0.12", "Edge gateway egw-plant1-assy-01", "ZI-IIOT", "edge-gateway")
_h("10.99.0.10", "TAP aggregator", "ZM-OOB", "tap")

# Prefixes that make up "OT" for AD-9 route filtering and the org firewall address group ag-ot-prefixes
OT_PREFIXES = [ipaddress.ip_network(n) for n in (
    "10.20.0.0/14", "10.24.0.0/16", "10.29.0.0/16", "10.30.0.0/16",
    "10.40.0.0/22", "10.50.0.0/22", "10.99.0.0/24")]


@dataclass
class Conduit:
    id: str
    src: list
    dst: list
    content: str
    initiation: str
    enforcement: str
    sl_t: str
    services: list            # (proto, port) tuples, or ["*"] for protocol-aware DPI conduits

    def to_dict(self):
        d = asdict(self)
        d["services"] = [list(s) if isinstance(s, tuple) else s for s in self.services]
        return d


C = Conduit
L1 = ["Z1-BIW-01", "Z1-BIW-02", "Z1-PAINT-01", "Z1-ASSY-07"]
L2 = ["Z2-PRESS", "Z2-BIW", "Z2-PAINT", "Z2-ASSY"]
CONDUITS: list[Conduit] = [
    C("C-1", ["Z5-EXT"], ["Z3.5-RA"], "HTTPS to PAM gateway after enterprise authentication", "Inbound to IDMZ",
      "Internet edge, identity-aware proxy, IT-facing IDMZ firewall (A-1)", "SL 3", [("tcp", 443)]),
    C("C-2", ["Z4-CORP"], ["Z3.5-RA"], "HTTPS to PAM gateway", "Inbound to IDMZ",
      "IT-facing IDMZ firewall (A-1)", "SL 3", [("tcp", 443)]),
    C("C-3", ["Z3.5-RA"], ["Z3-ENG", "Z3-OPS"], "Brokered RDP/SSH to named hosts only (JIT)", "From IDMZ into OT",
      "OT-facing IDMZ firewall (B-7 dynamic), PAM", "SL 3", [("tcp", 3389), ("tcp", 22)]),
    C("C-4", ["Z3-OPS"], ["Z3.5-DATA"], "Historian replication; OPC UA reverse connect", "Outbound from OT",
      "OT-facing IDMZ firewall (B-2); unidirectional gateway for BIW and Paint", "SL 3 (RDF 4 with diode)",
      [("tcp", 4840), ("tcp", 5450)]),
    C("C-5", ["Z3.5-DATA"], ["Z5-GCP-NET", "Z5-GCP-IIOT"], "TLS publication to Pub/Sub over private connectivity",
      "Outbound from IDMZ", "IT-facing IDMZ firewall (A-4); VPC-SC ingress rule c5", "SL 3", [("tcp", 443)]),
    C("C-6", ["Z4-CORP"], ["Z3.5-DATA"], "Read-only queries to historian replica and API proxy", "From IT to IDMZ",
      "IT-facing IDMZ firewall (A-2); API proxy", "SL 3", [("tcp", 443)]),
    C("C-7", ["Z4-CORP", "Z3-ENG", "Z3-OPS"], ["Z3.5-XFER"], "Files, patches, signatures after scanning; pulled from OT side",
      "Pull from OT side", "Transfer gateway; A-3 and B-3", "SL 3", [("tcp", 443)]),
    C("C-8", ["Z3-OPS"], L2, "MES orders to SCADA; SCADA data to historian", "Bidirectional, allowlisted",
      "Site operations firewall", "SL 2", [("tcp", 4840), ("tcp", 5450)]),
    C("C-9", ["Z3-ENG"], L2 + L1, "Engineering protocols; program download only under JIT", "From engineering",
      "Area and cell firewalls; dynamic rules", "SL 3", ["*"]),
    C("C-10", L2, L1, "Industrial protocols restricted to required functions", "From supervisory",
      "Cell firewall with deep-packet inspection", "SL 2 (SL 3 into critical cells)", ["*"]),
    C("C-11", ["ZS-BIW", "ZS-PAINT"], L1 + L2, "Safety status, read-only", "From safety",
      "Safety gateway (status out only); no inbound writes", "SL 4 (RDF)", [("status", 0)]),
    C("C-12", ["Z3-FLEET"], ["ZW-AGV"], "VDA 5050 missions; vehicle state", "Bidirectional, authenticated",
      "AGV zone firewall; wireless controller (WPA3-Enterprise EAP-TLS)", "SL 2", [("tcp", 8883)]),
    C("C-13", ["ZI-IIOT"], ["Z3.5-DATA"], "Sensor telemetry, MQTT 5 over TLS 1.3, publish only", "Outbound from sensors",
      "Edge gateway; broker ACL; OT-facing IDMZ firewall (B-1)", "SL 3", [("tcp", 8883)]),
    C("C-14", ["Z3-OPS", "Z3-ENG", "Z3-FLEET"] + L2 + L1 + ["ZW-AGV", "ZI-IIOT"], ["ZM-OOB"],
      "Mirrored traffic (one-way)", "To monitoring", "TAPs / SPAN; management firewall", "SL 3", [("mirror", 0)]),
    C("C-15", ["Z3-SEC", "Z3.5-DATA"], ["Z3.5-DATA", "Z5-GCP-SEC", "Z5-GCP-NET"], "Security events and alerts", "Outbound from OT",
      "B-5 then A-5", "SL 3", [("tcp", 6514), ("tcp", 443)]),
    C("C-16", ["Z4-CORP"], ["Z5-GCP-IIOT", "Z5-GCP-ML"], "Workforce console, API and notebook access", "From managed endpoints",
      "Context-aware access, perimeter access levels, IAM", "SL-eq 3", [("tcp", 443)]),
    C("C-17", ["Z4-IP"], ["Z5-GCP-IP"], "Encrypted PLM replica, write-only", "From replicator in Z4-IP",
      "Segmentation firewall, sp-ip ingress rule, retention lock", "SL-eq 4", [("tcp", 443)]),
    C("C-18", ["Z5-EXT", "Z4-CORP"], ["Z5-GCP-EDGE", "Z5-GCP-IP"], "VDI pixel streams; supplier exchange portal", "From users",
      "Cloud Armor, client certificate, IAP, VDI broker", "SL-eq 4", [("tcp", 443)]),
    C("C-19", ["Z4-CORP"], ["Z5-GCP-ML"], "Signed maintenance advisories, pulled", "From Z4-CORP",
      "sp-ml ingress rule (subscriber), signature check", "SL-eq 3", [("tcp", 443)]),
    C("C-20", ["Z3.5-DATA", "Z3-OPS"], ["Z5-GCP-ML", "Z3.5-DATA"], "Signed advisories for MES display (pulled twice)",
      "Outbound from IDMZ, then outbound from OT", "A-4, B-4, advisory mailbox validation", "SL 3", [("tcp", 443)]),
    C("C-21", ["Z3.5-XFER", "Z3-OPS"], ["Z5-GCP-ML", "Z3.5-XFER"], "Signed model packages for the edge inference node",
      "Outbound from IDMZ, then outbound from OT", "A-4, B-3, transfer gateway scan and signature check", "SL 3", [("tcp", 443)]),
    C("CC-1", ["Z5-GCP-ML"], ["Z5-GCP-IIOT"], "Training reads curated features", "sp-ml egress / sp-iiot ingress",
      "VPC-SC rule for sa-ml-train, bigquery.dataViewer", "SL-eq 3", [("api", 443)]),
    C("CC-2", ["Z5-GCP-ML"], ["Z5-GCP-IIOT"], "Prediction writes advisory dataset", "sp-ml egress",
      "VPC-SC rule for sa-ml-serve, one dataset", "SL-eq 3", [("api", 443)]),
    C("CC-3", ["Z5-GCP-IIOT", "Z5-GCP-ML", "Z5-GCP-IP"], ["Z5-GCP-SEC"], "Log routing to central buckets", "All perimeters",
      "VPC-SC rules for logging identities", "SL-eq 3", [("api", 443)]),
    C("CC-4", ["Z5-GCP-SEC"], ["Z5-GCP-IIOT", "Z5-GCP-ML", "Z5-GCP-IP"], "Pipeline apply identity manages resources", "From sp-mgmt",
      "VPC-SC rules for sa-tf-apply from pipeline network", "SL-eq 3", [("api", 443)]),
    C("CC-5", ["Z5-GCP-SEC"], ["Z5-GCP-IIOT", "Z5-GCP-ML", "Z5-GCP-IP"], "Read-only posture and sensitive-data scans",
      "From sp-sec", "VPC-SC rules for scanning agents", "SL-eq 3 (SL-eq 4 to sp-ip)", [("api", 443)]),
]
CONDUIT_BY_ID = {c.id: c for c in CONDUITS}

# Real TCP attachment points of the cell firewalls (offset from config.ATTACH_BASE)
ATTACHMENTS = [
    {"key": "scada-biw", "offset": 0, "ip": "10.20.1.10", "label": "Z2-BIW switch port 10 - SCADA server BIW (C-10)"},
    {"key": "hmi-biw", "offset": 1, "ip": "10.20.1.21", "label": "Z2-BIW switch port 21 - Operator HMI BIW-1 (C-10)"},
    {"key": "eng-jump", "offset": 2, "ip": "10.30.20.21", "label": "Z3-ENG switch port 21 - Engineering jump host EWS-21 (C-9)"},
    {"key": "corp-lan", "offset": 3, "ip": "10.10.20.15", "label": "Z4-CORP access port - corporate workstation FIN-0415 (no conduit)"},
    {"key": "rogue-port", "offset": 4, "ip": "10.21.1.250", "label": "Z1-BIW-01 unused switch port 24 - unknown device (NAC)"},
    {"key": "scada-paint", "offset": 5, "ip": "10.20.2.10", "label": "Z2-PAINT switch port 10 - SCADA server PAINT (C-10)"},
    {"key": "scada-assy", "offset": 6, "ip": "10.20.4.10", "label": "Z2-ASSY switch port 10 - SCADA server ASSY (C-10)"},
]

# Modbus unit identifiers addressing PLCs behind the cell firewalls
UNIT_TO_PLC = {1: "10.21.1.10", 2: "10.21.2.10", 3: "10.22.1.10", 4: "10.24.7.10"}
PLC_TO_UNIT = {v: k for k, v in UNIT_TO_PLC.items()}


def zone_of(ip: str) -> Optional[str]:
    if ip in HOSTS:
        return HOSTS[ip]["zone"]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best, best_len = None, -1
    for z in ZONES:
        for n in z.subnets:
            net = ipaddress.ip_network(n)
            if addr in net and net.prefixlen > best_len:
                best, best_len = z.id, net.prefixlen
    return best


def rank_of(zone_id: Optional[str]) -> float:
    if zone_id is None:
        return 5.0
    return ZONE_BY_ID[zone_id].rank


def is_ot_address(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in OT_PREFIXES)


def find_conduit(src_zone: str, dst_zone: str, proto: str = "*", port: int = 0) -> Optional[Conduit]:
    """Return the registered conduit that permits a session initiated from src_zone to dst_zone."""
    for c in CONDUITS:
        if src_zone in c.src and dst_zone in c.dst:
            if c.services == ["*"] or proto == "*":
                return c
            for s in c.services:
                if isinstance(s, tuple) and s[0] == proto and (s[1] == port or s[1] == 0):
                    return c
    return None


def name_of(ip: str) -> str:
    return HOSTS.get(ip, {}).get("name", ip)


def topology_payload() -> dict:
    return {
        "zones": [z.to_dict() for z in ZONES],
        "conduits": [c.to_dict() for c in CONDUITS],
        "hosts": list(HOSTS.values()),
        "fr_order": FR_ORDER,
        "ot_prefixes": [str(n) for n in OT_PREFIXES],
    }
