"""Google Cloud landing-zone model (sections 3.6 and 3.7).

Implements the decisions that matter for the scenarios: organization policies
OP-01..OP-22 (preventive), context-aware access with device certificates,
VPC Service Controls perimeters and named cloud conduits (CC-1..CC-5, C-5,
C-16..C-21), Pub/Sub with the C-5 ingress rule, the seven-stage Dataflow
validation with signature verification against the device registry, BigQuery
datasets with a pipeline-only write path, a signed advisory-only ML model, and
cloud detections CD-01..CD-12 feeding playbooks PB-8, PB-10, PB-11, PB-12.
"""
from __future__ import annotations

import base64
import hashlib
import json
import statistics
import time
from collections import defaultdict, deque
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .pki import PKI, batch_digest
from .topology import OT_PREFIXES

ORG_POLICIES = {
    "OP-01": "gcp.resourceLocations = R1, R2", "OP-02": "pubsub.enforceInTransitRegions",
    "OP-03": "gcp.restrictServiceUsage", "OP-04": "gcp.restrictNonCmekServices",
    "OP-05": "gcp.restrictCmekCryptoKeyProjects", "OP-06": "iam.managed.disableServiceAccountKeyCreation",
    "OP-07": "iam.automaticIamGrantsForDefaultServiceAccounts", "OP-08": "compute.vmExternalIpAccess (deny all)",
    "OP-09": "storage.publicAccessPrevention", "OP-10": "storage.restrictAuthTypes",
    "OP-11": "iam.managed.allowedPolicyMembers", "OP-12": "cloudkms.allowedProtectionLevels = HSM",
    "OP-13": "cloudkms.minimumDestroyScheduledDuration = 30d", "OP-14": "compute.requireShieldedVm",
    "OP-15": "compute.managed.allowedVlanAttachmentEncryption = IPSEC", "OP-16": "compute.restrictVpnPeerIPs",
    "OP-17": "compute.restrictLoadBalancerCreationForTypes", "OP-18": "gcp.restrictTLSVersion",
    "OP-19": "compute.restrictNonConfidentialComputing", "OP-20": "ainotebooks.disableFileDownloads",
    "OP-21": "compute.requireVpcFlowLogs", "OP-22": "iam.workloadIdentityPoolProviders",
}

PERIMETERS = {
    "sp-iiot": {"ingress": {"C-5": ("sa-plant-publisher", "vpc-c-hub", "roles/pubsub.publisher"),
                            "CC-1": ("sa-ml-train", "sp-ml", "roles/bigquery.dataViewer"),
                            "CC-2": ("sa-ml-serve", "sp-ml", "roles/bigquery.dataEditor:ds_advisory"),
                            "C-16": ("grp-data-scientists", "al_corp_managed", "roles/bigquery.dataViewer")},
                "egress": {"CC-3": ("logging", "sp-sec")}},
    "sp-ml": {"ingress": {"C-19": ("sa-cmms-advisory", "vpc-c-hub", "roles/pubsub.subscriber"),
                          "C-20": ("sa-idmz-advisory", "vpc-c-hub", "roles/pubsub.subscriber"),
                          "C-21": ("sa-xfer-model", "vpc-c-hub", "roles/storage.objectViewer")},
              "egress": {"CC-1": ("sa-ml-train", "sp-iiot"), "CC-2": ("sa-ml-serve", "sp-iiot"),
                         "CC-3": ("logging", "sp-sec")}},
    "sp-ip": {"ingress": {"C-17": ("sa-plm-replica", "vpc-c-hub", "roles/storage.objectCreator"),
                          "C-18": ("grp-design-engineers", "al_corp_managed", "vdi")},
              "egress": {"CC-3": ("logging", "sp-sec")}},
    "sp-sec": {"ingress": {"CC-3": ("logging", "*", "roles/logging.bucketWriter")}, "egress": {"CC-5": ("scanner", "*")}},
    "sp-mgmt": {"ingress": {}, "egress": {"CC-4": ("sa-tf-apply", "*")}},
}
APPROVED_CONDUITS = {p: sorted(set(v["ingress"]) | set(v["egress"])) for p, v in PERIMETERS.items()}


class Cloud:
    def __init__(self, engine, pki: PKI):
        self.e = engine
        self.pki = pki
        self.policies = {k: True for k in ORG_POLICIES}
        self.deployed_perimeter_conduits = {p: list(v) for p, v in APPROVED_CONDUITS.items()}
        self.registry = {}                       # gateway cn -> certificate (device registry manifest)
        self.ds = {"ds_raw": 0, "ds_quarantine": 0, "ds_curated": 0, "ds_features": 0, "ds_advisory": 0}
        self.trust = defaultdict(lambda: 100.0)
        self.verified = 0
        self.sig_failures = 0
        self.last_seq = {}
        self.quarantined_streams: set[str] = set()
        self.promotion_frozen = False
        self.suspended: dict[str, str] = {}
        self.blocked_destinations: set[str] = set()
        self.cloud_routes = ["10.10.0.0/16", "10.11.0.0/24", "172.16.35.64/27"]   # learned from on-premises
        self.route_rejections = 0
        self.drift_events = 0
        self.egress_attempts = 0
        self.egress_investigated = 0
        self.sa_keys = 0
        self.external_ips = 0
        self.unsigned_models = 0
        self.human_writes_to_training = 0
        self.log_sink_ok = True
        self.advisories: deque = deque(maxlen=30)
        self.curated_vibration: deque = deque(maxlen=120)
        self.model_key = ec.generate_private_key(ec.SECP384R1())   # kr-ml signing key (Cloud HSM)
        self.model = {"name": "pdm-gearbox-rul", "version": "v7", "signed": True,
                      "lineage": "ds_features@snapshot-2026-11-14; commit 4f2c1a9; run 2211"}
        self.model["signature"] = base64.b64encode(self.model_key.sign(
            json.dumps({k: v for k, v in self.model.items() if k != "signed"}, sort_keys=True).encode(),
            ec.ECDSA(hashes.SHA384()))).decode()[:44] + "..."
        self.last_advisory = 0.0

    # ---------------------------------------------------------------- device registry export (daily, signed manifest)
    def load_registry(self, gateways: list) -> None:
        for g in gateways:
            self.registry[g.id] = g.ident.cert

    # ---------------------------------------------------------------- preventive guardrails
    def admin_action(self, actor: str, action: str, resource: str, scenario: Optional[str] = None,
                     via_pipeline: bool = False) -> tuple[bool, str, Optional[str]]:
        """Evaluate a control-plane change. Returns (allowed, reason, detection)."""
        now = time.time()
        if action == "create-service-account-key":
            self.e.cloud_detect("CD-04", f"{actor} attempted to create a key for {resource}", scenario, now,
                                identity=actor)
            return False, "denied by OP-06 iam.managed.disableServiceAccountKeyCreation", "CD-04"
        if action == "delete-log-sink":
            self.e.cloud_detect("CD-03", f"{actor} attempted to delete the organization log sink", scenario, now,
                                identity=actor, resource=resource)
            return False, "denied by IAM deny policy on log sinks and buckets", "CD-03"
        if action == "disable-org-policy":
            self.e.cloud_detect("CD-04", f"{actor} attempted to change organization policy {resource}", scenario, now,
                                identity=actor)
            return False, "organization policy changes are made only by the pipeline with ARB approval", "CD-04"
        if action == "add-route":
            if any(_overlaps(resource, n) for n in OT_PREFIXES):
                self.route_rejections += 1
                return False, f"Cloud Router import policy rejects OT prefix {resource} (AD-9)", None
            return False, "routes are changed only by the pipeline", None
        if action == "console-change":
            if via_pipeline:
                return True, "applied by sa-tf-apply from the pipeline", None
            self.drift_events += 1
            self.e.cloud_detect("CD-05", f"console change by {actor} on {resource} (drift from code)", scenario, now,
                                identity=actor, resource=resource)
            return True, "change applied in console - drift detected; re-apply from code triggered", "CD-05"
        if action == "write-training-table":
            self.human_writes_to_training += 1
            self.e.cloud_detect("CD-10", f"{actor} attempted to write {resource}", scenario, now, identity=actor)
            return False, "no human identity has write permission on training datasets (3.7.4)", "CD-10"
        return False, "unknown action", None

    # ---------------------------------------------------------------- context-aware access (Enterprise/Cloud PDP)
    def access(self, user: str, device_id: str, resource: str, fido2_ok: bool, scenario: Optional[str] = None
               ) -> tuple[bool, str]:
        dev = self.e.directory.devices.get(device_id)
        if user in self.suspended:
            return False, f"identity suspended ({self.suspended[user]})"
        if not fido2_ok:
            return False, "phishing-resistant authentication required"
        if dev is None or not (dev.managed and dev.device_cert and dev.disk_encrypted):
            self.e.cloud_detect("CD-01", f"session for {user} presented from {device_id} without a managed-device "
                                f"certificate (access level al_corp_managed not met)", scenario, time.time(),
                                identity=user)
            return False, "access level al_corp_managed not met: no device certificate bound to the request"
        return True, f"context-aware access granted ({resource})"

    # ---------------------------------------------------------------- VPC Service Controls
    def perimeter_check(self, identity: str, source_perimeter: str, dest: str, operation: str,
                        scenario: Optional[str] = None) -> tuple[bool, str]:
        if identity in self.suspended:
            return False, f"identity suspended ({self.suspended[identity]})"
        egress = PERIMETERS.get(source_perimeter, {}).get("egress", {})
        dest_perimeter = dest.split(":")[0]
        for cid, (ident, target) in egress.items():
            if target == dest_perimeter and (ident == identity or ident == "logging" and operation == "log"):
                return True, f"permitted by egress rule {cid}"
        if source_perimeter in ("sp-ip", "sp-ml"):
            self.egress_attempts += 1
            self.e.cloud_detect("CD-08", f"{identity}: {operation} from {source_perimeter} to {dest} violates the "
                                f"perimeter (no egress rule)", scenario, time.time(), identity=identity,
                                destination=dest)
        return False, f"VPC Service Controls: no egress rule from {source_perimeter} to {dest} (Policy Denied)"

    # ---------------------------------------------------------------- Pub/Sub + Dataflow + BigQuery
    def pubsub_publish(self, identity: str, network: str, batch: dict, replay: bool = False) -> bool:
        rule = PERIMETERS["sp-iiot"]["ingress"]["C-5"]
        if (identity, network) != rule[:2]:
            return False
        self.ds["ds_raw"] += 1
        self._dataflow(batch, replay)
        return True

    def _dataflow(self, b: dict, replay: bool) -> None:
        gw = b.get("gateway_id", "?")
        if gw in self.quarantined_streams:
            self.ds["ds_quarantine"] += 1
            return
        cert = self.registry.get(gw)
        sig_ok = False
        if cert is not None:
            try:
                sig_ok = self.pki.verify_signature(cert, batch_digest(b), base64.b64decode(b.get("sig", "")))
            except Exception:
                sig_ok = False
        if not sig_ok:
            self.sig_failures += 1
            self.ds["ds_quarantine"] += 1
            self.trust[gw] = max(0.0, self.trust[gw] - 20)
            self.e.cloud_detect("CD-09", f"batch {gw}#{b.get('seq')} failed signature verification against the "
                                f"device registry (stage 1)", self.e.current_scenario, time.time(), gateway=gw)
            return
        self.verified += 1
        last = self.last_seq.get(gw, 0)
        if b["seq"] <= last:
            self.ds["ds_quarantine"] += 1
            return
        self.last_seq[gw] = b["seq"]
        for r in b["records"]:
            if r["signal"] == "vibration_rms" and r["asset_id"] == "BIW01-R1":
                self.curated_vibration.append(float(r["value"]))
        self.ds["ds_curated"] += 1
        self.trust[gw] = min(100.0, self.trust[gw] + 0.5)
        if self.ds["ds_curated"] % 5 == 0:
            self.ds["ds_features"] += 1

    def maybe_advise(self) -> Optional[dict]:
        """Batch prediction: signed, advisory only (AD-7). Never writes to OT."""
        now = time.time()
        if now - self.last_advisory < 20 or len(self.curated_vibration) < 10:
            return None
        self.last_advisory = now
        mean = statistics.fmean(self.curated_vibration)
        rul = max(5, int(400 - mean * 45))
        condition = "degrading" if mean > 5.0 else "normal"
        adv = {"asset_id": "BIW01-R1 gearbox", "condition": condition, "vibration_mean_mm_s": round(mean, 2),
               "remaining_useful_life_h": rul, "recommended_action": "inspect gearbox at next planned stop"
               if condition == "degrading" else "no action", "model": f"{self.model['name']} {self.model['version']}",
               "verified": not self.promotion_frozen, "ts": now,
               "route": "C-19 pull -> CMMS proposed notification (planner approval required)"}
        body = json.dumps(adv, sort_keys=True).encode()
        adv["signature"] = base64.b64encode(self.model_key.sign(body, ec.ECDSA(hashes.SHA384()))).decode()[:32] + "..."
        self.advisories.append(adv)
        self.ds["ds_advisory"] += 1
        return adv

    # ---------------------------------------------------------------- response helpers (Tier A)
    def suspend_identity(self, identity: Optional[str], reason: str) -> None:
        if identity:
            self.suspended[identity] = reason

    def block_destination(self, dest: Optional[str]) -> None:
        if dest:
            self.blocked_destinations.add(dest)
            self.egress_investigated = self.egress_attempts

    def quarantine_stream(self, gw: Optional[str]) -> None:
        if gw:
            self.quarantined_streams.add(gw)

    def freeze_promotion(self, on: bool) -> None:
        self.promotion_frozen = on

    def reapply_from_code(self, resource: Optional[str]) -> None:
        self.policies = {k: True for k in ORG_POLICIES}
        self.deployed_perimeter_conduits = {p: list(v) for p, v in APPROVED_CONDUITS.items()}
        self.log_sink_ok = True

    def snapshot(self) -> dict:
        total = self.verified + self.sig_failures
        return {"datasets": dict(self.ds), "verified": self.verified, "signature_failures": self.sig_failures,
                "verified_share": round(100.0 * self.verified / total, 1) if total else 100.0,
                "trust": {k: round(v, 1) for k, v in self.trust.items()},
                "quarantined_streams": sorted(self.quarantined_streams), "promotion_frozen": self.promotion_frozen,
                "suspended": self.suspended, "advisories": list(self.advisories)[-5:],
                "model": {k: v for k, v in self.model.items()}, "policies_enforced": sum(self.policies.values()),
                "egress_attempts": self.egress_attempts, "egress_investigated": self.egress_investigated,
                "route_rejections": self.route_rejections, "drift_events": self.drift_events,
                "cloud_routes": self.cloud_routes}


def _overlaps(prefix: str, net) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_network(prefix, strict=False).overlaps(net)
    except ValueError:
        return False


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()
