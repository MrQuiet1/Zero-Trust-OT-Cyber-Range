"""IDMZ firewalls A/B (section 3.8.3) and the protocol-aware cell firewalls (section 3.2.2)."""
import time

from cyberrange import modbus as mb
from cyberrange.firewalls import (DynamicRule, FunctionSpec, build_cell_firewalls, build_firewall_a,
                                  build_firewall_b)

SCADA, HMI, EWS, PLC = "10.20.1.10", "10.20.1.21", "10.30.20.21", "10.21.1.10"


def _req(pdu: bytes) -> mb.Request:
    frame = mb.mbap(1, 1, pdu)
    return mb.Request(*mb.parse_header(frame[:7]), frame[7:])


def test_firewall_a_allows_only_the_brokered_paths():
    a = build_firewall_a()
    assert a.evaluate("10.10.5.10", "172.16.35.10", "tcp", 443).rule == "A-1"
    d = a.evaluate("10.10.20.15", "172.16.35.10", "tcp", 3389)        # corporate workstation RDP
    assert d.action == "deny" and d.rule == "A-99"


def test_firewall_b_idmz_can_never_initiate_into_ot():
    b = build_firewall_b()
    d = b.evaluate("172.16.35.40", "10.21.1.10", "tcp", 502)          # broker -> PLC
    assert d.action == "deny" and d.rule == "B-98" and d.alert
    assert b.evaluate("10.50.0.10", "172.16.35.40", "tcp", 8883).rule == "B-1"   # OT-initiated MQTT


def test_closed_conduit_is_skipped_and_falls_to_default_deny():
    b = build_firewall_b()
    b.closed_conduits.add("C-13")
    d = b.evaluate("10.50.0.10", "172.16.35.40", "tcp", 8883)
    assert d.action == "deny"


def test_cell_firewall_read_only_default_and_operator_coils():
    fw = build_cell_firewalls()["CFW-BIW"]
    assert fw.inspect(SCADA, PLC, _req(mb.read_holding(0, 3)), 12, 50).action == "allow"
    assert fw.inspect(HMI, PLC, _req(mb.write_coil(0, True)), 12, 50).action == "allow"
    v = fw.inspect(HMI, PLC, _req(mb.write_register(0, 1950)), 12, 50)
    assert v.action == "deny" and v.rule == "CFW-BIW-DEFAULT"


def test_virtual_patches_block_known_exploits():
    fw = build_cell_firewalls()["CFW-BIW"]
    v = fw.inspect(EWS, PLC, _req(mb.diagnostics(mb.DIAG_FORCE_LISTEN_ONLY)), 12, 50)
    assert v.action == "deny" and v.rule == "VP-1001"
    v = fw.inspect(EWS, PLC, _req(mb.engineering(mb.ENG_STOP_CPU)), 9, 50)
    assert v.action == "deny" and v.rule == "VP-1004"


def test_monitor_mode_forwards_but_records_would_deny():
    fw = build_cell_firewalls()["CFW-BIW"]
    fw.mode = "monitor"
    v = fw.inspect(HMI, PLC, _req(mb.write_register(0, 1950)), 12, 50)
    assert v.action == "would-deny" and fw.counters["would_deny"] == 1
    assert not fw.policy_is_approved()


def test_program_download_only_under_a_live_jit_rule():
    fw = build_cell_firewalls()["CFW-BIW"]
    download = _req(mb.engineering(mb.ENG_PROGRAM_DOWNLOAD, b"release"))
    assert fw.inspect(EWS, PLC, download, 20, 50).action == "deny"
    fw.add_dynamic(DynamicRule("JIT-G-9999", EWS, PLC, FunctionSpec({mb.ENGINEERING: {mb.ENG_PROGRAM_DOWNLOAD}}),
                               time.time() + 60, "G-9999", "WO-TEST", "controls.engineer01"))
    assert fw.inspect(EWS, PLC, download, 20, 50).action == "allow"
    fw.remove_dynamic("G-9999")
    assert fw.inspect(EWS, PLC, download, 20, 50).action == "deny"


def test_rate_limit_per_source():
    fw = build_cell_firewalls()["CFW-BIW"]
    verdicts = [fw.inspect(SCADA, PLC, _req(mb.read_holding(0, 1)), 12, 5).action for _ in range(8)]
    assert verdicts.count("deny") >= 3 and fw.counters["rate_drops"] >= 3
