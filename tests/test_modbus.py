"""Modbus/TCP codec: frames are built and parsed byte by byte (no simulation shortcuts)."""
import struct

from cyberrange import modbus as mb


def _req(pdu: bytes, unit: int = 1) -> mb.Request:
    frame = mb.mbap(7, unit, pdu)
    tid, pid, length, uid = mb.parse_header(frame[:7])
    return mb.Request(tid, pid, length, uid, frame[7:])


def test_mbap_header_layout():
    frame = mb.mbap(0x1234, 3, mb.read_holding(10, 2))
    assert frame[:7] == bytes.fromhex("1234 0000 0006 03".replace(" ", ""))
    assert frame[7:] == bytes([0x03, 0x00, 0x0A, 0x00, 0x02])


def test_request_properties_for_write_single_register():
    r = _req(mb.write_register(0, 1950))
    assert r.function == mb.WRITE_SINGLE_REGISTER
    assert r.address == 0 and r.quantity == 1 and r.write_value == 1950
    assert "0x06" in r.describe()


def test_engineering_and_diagnostic_sub_functions():
    assert _req(mb.engineering(mb.ENG_STOP_CPU)).sub_function == mb.ENG_STOP_CPU
    assert _req(mb.diagnostics(mb.DIAG_FORCE_LISTEN_ONLY)).sub_function == mb.DIAG_FORCE_LISTEN_ONLY


def test_decode_registers_and_exception_detection():
    pdu = bytes([0x03, 0x04]) + struct.pack(">HH", 950, 85)
    assert mb.decode_registers(pdu) == [950, 85]
    exc = mb.exception_pdu(mb.WRITE_SINGLE_REGISTER, mb.EX_GATEWAY_PATH_UNAVAILABLE)
    assert exc == bytes([0x86, 0x0A]) and mb.is_exception(exc)
