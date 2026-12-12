"""Component tests on a fully built (not started) engine: telemetry validation, OT PDP,
cloud perimeters, the SOAR safety guard and the hash-chained evidence log."""
import time

import pytest

from cyberrange.audit import AuditLog
from cyberrange.engine import Engine


@pytest.fixture()
def e():
    return Engine()


def test_broker_accepts_signed_batch_and_quarantines_forgeries(e):
    gw = e.gateways[0]
    batch = gw.make_batch(time.time())
    ok, why = e.broker.publish(gw.id, gw.ip, batch["topic"], batch)
    assert ok, why
    replay = dict(batch)                                   # same sequence number again
    ok, why = e.broker.publish(gw.id, gw.ip, batch["topic"], replay)
    assert not ok and "replayed sequence" in why
    other = e.gateways[1].make_batch(time.time())          # identity / payload mismatch
    ok, why = e.broker.publish(gw.id, gw.ip, batch["topic"], other)
    assert not ok and "does not match certificate subject" in why


def test_broker_denies_sparkplug_command_topics(e):
    gw = e.gateways[0]
    ok, why = e.broker.acl(gw.id, "publish", "spBv1.0/plant1/DCMD/biw/robot1")
    assert not ok and "command topics" in why


def test_ot_pdp_permits_only_with_work_order_fido2_and_plant_state(e):
    plc = "10.21.1.10"
    e.directory.create_work_order("WO-T-1", "controls.engineer01", plc, ["program-download"], 300,
                                  ["Controls Engineering Manager (asset owner)"], description="test")
    auth = e.policy.pam_authenticate("controls.engineer01")
    assert auth[0], auth[1]
    dec = e.policy.evaluate("controls.engineer01", "program-download", plc, "EWS-21", "WO-T-1", *auth)
    assert dec["decision"] == "DENY"                       # cell still in production
    e.policy.plant_state["Z1-BIW-01"] = "planned-maintenance"
    dec = e.policy.evaluate("controls.engineer01", "program-download", plc, "EWS-21", "WO-T-1", *auth)
    assert dec["decision"] == "PERMIT", [c for c in dec["checks"] if not c["ok"]]
    dec = e.policy.evaluate("it.admin03", "program-download", plc, "EWS-21", "WO-T-1",
                            *e.policy.pam_authenticate("it.admin03"))
    assert dec["decision"] == "DENY"                       # corporate identity, no OT forest account


def test_jit_grant_opens_and_closes_the_path(e):
    plc = "10.21.1.10"
    e.directory.create_work_order("WO-T-2", "controls.engineer01", plc, ["program-download"], 300,
                                  ["Controls Engineering Manager (asset owner)"], description="test")
    g = e.policy.provision("controls.engineer01", "program-download", plc, "WO-T-2")
    assert any(r.id.startswith("B-7") for r in e.fw_b.dynamic_rules())
    assert e.cell_fws["CFW-BIW"].dynamic
    e.policy.revoke_grant(g.id, "test complete")
    assert not e.fw_b.dynamic_rules() and not e.cell_fws["CFW-BIW"].dynamic
    assert e.plant.plcs[plc].key_switch == "RUN"


def test_vpc_service_controls_block_ip_exfiltration(e):
    ok, why = e.cloud.perimeter_check("sa-plm-replica", "sp-ip", "external-bucket:exfil", "copy")
    assert not ok and "no egress rule" in why
    ok, _ = e.cloud.perimeter_check("logging", "sp-ip", "sp-sec:logs", "log")
    assert ok


def test_soar_never_automates_against_levels_2_to_0_or_safety(e):
    called = []
    res = e.soar.auto("PB-T", "B", "Isolate controller", "PLC-BIW-01", "Z1-BIW-01", lambda: called.append(1), None)
    assert not called and res["tier"] == "D"
    res = e.soar.auto("PB-T", "B", "Isolate safety PLC", "SIS-BIW", "ZS-BIW", lambda: called.append(1), None)
    assert not called and e.soar.refusals == 2
    e.soar.auto("PB-T", "B", "Isolate workstation", "FIN-0415", "Z4-CORP", lambda: called.append(1), None)
    assert called == [1]


def test_evidence_chain_detects_tampering():
    log = AuditLog(None)
    for i in range(3):
        log.append("change", f"entry {i}", "tester", outcome="ok")
    assert log.verify()["valid"]
    log.entries[1]["action"] = "entry 1 (edited after the fact)"
    v = log.verify()
    assert not v["valid"] and v["broken_at"] == 2
