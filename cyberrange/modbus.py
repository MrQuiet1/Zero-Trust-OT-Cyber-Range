"""Modbus/TCP framing (MBAP header + PDU), byte-accurate.

Function codes follow the Modbus Application Protocol Specification v1.1b3.
Function code 0x5A (90) is used, as on several vendor platforms, to carry the
engineering service (program upload/download, CPU stop/start, firmware); here
it is modelled as an "engineering session over Modbus" so that program download
can be inspected and controlled by the cell firewall exactly as section 3.2.2
requires (deny program download except from Z3-ENG under a JIT rule).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

READ_COILS = 0x01
READ_DISCRETE_INPUTS = 0x02
READ_HOLDING_REGISTERS = 0x03
READ_INPUT_REGISTERS = 0x04
WRITE_SINGLE_COIL = 0x05
WRITE_SINGLE_REGISTER = 0x06
DIAGNOSTICS = 0x08
WRITE_MULTIPLE_COILS = 0x0F
WRITE_MULTIPLE_REGISTERS = 0x10
ENCAPSULATED_INTERFACE = 0x2B   # MEI 0x0E = Read Device Identification
ENGINEERING = 0x5A               # vendor engineering service (UMAS-style)

# Sub-functions of the engineering service
ENG_READ_PROGRAM = 0x01
ENG_PROGRAM_DOWNLOAD = 0x02
ENG_STOP_CPU = 0x03
ENG_START_CPU = 0x04
ENG_READ_INFO = 0x05
ENG_FIRMWARE_UPDATE = 0x06

# Diagnostics sub-functions
DIAG_RETURN_QUERY = 0x0000
DIAG_FORCE_LISTEN_ONLY = 0x0004

# Exception codes
EX_ILLEGAL_FUNCTION = 0x01
EX_ILLEGAL_ADDRESS = 0x02
EX_ILLEGAL_VALUE = 0x03
EX_DEVICE_FAILURE = 0x04
EX_GATEWAY_PATH_UNAVAILABLE = 0x0A   # returned by the cell firewall on a policy deny
EX_GATEWAY_TARGET_NO_RESPONSE = 0x0B

FUNCTION_NAMES = {
    READ_COILS: "Read Coils", READ_DISCRETE_INPUTS: "Read Discrete Inputs",
    READ_HOLDING_REGISTERS: "Read Holding Registers", READ_INPUT_REGISTERS: "Read Input Registers",
    WRITE_SINGLE_COIL: "Write Single Coil", WRITE_SINGLE_REGISTER: "Write Single Register",
    DIAGNOSTICS: "Diagnostics", WRITE_MULTIPLE_COILS: "Write Multiple Coils",
    WRITE_MULTIPLE_REGISTERS: "Write Multiple Registers",
    ENCAPSULATED_INTERFACE: "Read Device Identification", ENGINEERING: "Engineering service",
}
ENG_NAMES = {
    ENG_READ_PROGRAM: "Program upload", ENG_PROGRAM_DOWNLOAD: "Program download",
    ENG_STOP_CPU: "CPU stop", ENG_START_CPU: "CPU start", ENG_READ_INFO: "Read controller info",
    ENG_FIRMWARE_UPDATE: "Firmware update",
}
READ_FUNCTIONS = {READ_COILS, READ_DISCRETE_INPUTS, READ_HOLDING_REGISTERS, READ_INPUT_REGISTERS}
WRITE_FUNCTIONS = {WRITE_SINGLE_COIL, WRITE_SINGLE_REGISTER, WRITE_MULTIPLE_COILS, WRITE_MULTIPLE_REGISTERS}
MAX_PDU = 253


@dataclass
class Request:
    transaction_id: int
    protocol_id: int
    length: int
    unit_id: int
    pdu: bytes

    @property
    def function(self) -> int:
        return self.pdu[0] if self.pdu else -1

    @property
    def sub_function(self) -> Optional[int]:
        if self.function == ENGINEERING and len(self.pdu) >= 2:
            return self.pdu[1]
        if self.function == DIAGNOSTICS and len(self.pdu) >= 3:
            return struct.unpack(">H", self.pdu[1:3])[0]
        if self.function == ENCAPSULATED_INTERFACE and len(self.pdu) >= 2:
            return self.pdu[1]
        return None

    @property
    def address(self) -> Optional[int]:
        if self.function in READ_FUNCTIONS | WRITE_FUNCTIONS and len(self.pdu) >= 3:
            return struct.unpack(">H", self.pdu[1:3])[0]
        return None

    @property
    def quantity(self) -> Optional[int]:
        f = self.function
        if f in READ_FUNCTIONS | {WRITE_MULTIPLE_COILS, WRITE_MULTIPLE_REGISTERS} and len(self.pdu) >= 5:
            return struct.unpack(">H", self.pdu[3:5])[0]
        if f in {WRITE_SINGLE_COIL, WRITE_SINGLE_REGISTER}:
            return 1
        return None

    @property
    def write_value(self) -> Optional[int]:
        if self.function in {WRITE_SINGLE_COIL, WRITE_SINGLE_REGISTER} and len(self.pdu) >= 5:
            return struct.unpack(">H", self.pdu[3:5])[0]
        return None

    def describe(self) -> str:
        f = self.function
        name = FUNCTION_NAMES.get(f, f"Function 0x{f:02X}")
        if f == ENGINEERING and self.sub_function is not None:
            return f"FC 0x5A {ENG_NAMES.get(self.sub_function, hex(self.sub_function))}"
        if f == DIAGNOSTICS:
            return f"FC 0x08 Diagnostics sub 0x{(self.sub_function or 0):04X}"
        if self.address is not None:
            return f"FC 0x{f:02X} {name} @ {self.address} x{self.quantity}"
        return f"FC 0x{f:02X} {name}"


def mbap(transaction_id: int, unit_id: int, pdu: bytes, protocol_id: int = 0, length: Optional[int] = None) -> bytes:
    ln = len(pdu) + 1 if length is None else length
    return struct.pack(">HHHB", transaction_id & 0xFFFF, protocol_id, ln, unit_id) + pdu


def parse_header(header: bytes) -> tuple[int, int, int, int]:
    return struct.unpack(">HHHB", header)


def exception_pdu(function: int, code: int) -> bytes:
    return bytes([(function | 0x80) & 0xFF, code])


# ---- request builders (used by SCADA, scenarios and tools) ----

def read_holding(address: int, count: int) -> bytes:
    return struct.pack(">BHH", READ_HOLDING_REGISTERS, address, count)


def read_input(address: int, count: int) -> bytes:
    return struct.pack(">BHH", READ_INPUT_REGISTERS, address, count)


def read_coils(address: int, count: int) -> bytes:
    return struct.pack(">BHH", READ_COILS, address, count)


def write_register(address: int, value: int) -> bytes:
    return struct.pack(">BHH", WRITE_SINGLE_REGISTER, address, value & 0xFFFF)


def write_coil(address: int, on: bool) -> bytes:
    return struct.pack(">BHH", WRITE_SINGLE_COIL, address, 0xFF00 if on else 0x0000)


def write_registers(address: int, values: list[int]) -> bytes:
    body = b"".join(struct.pack(">H", v & 0xFFFF) for v in values)
    return struct.pack(">BHHB", WRITE_MULTIPLE_REGISTERS, address, len(values), len(body)) + body


def diagnostics(sub: int, data: int = 0) -> bytes:
    return struct.pack(">BHH", DIAGNOSTICS, sub, data)


def read_device_id() -> bytes:
    return bytes([ENCAPSULATED_INTERFACE, 0x0E, 0x01, 0x00])


def engineering(sub: int, payload: bytes = b"") -> bytes:
    return bytes([ENGINEERING, sub]) + payload


def decode_registers(pdu: bytes) -> list[int]:
    """Decode a read-registers response PDU (function, byte count, values)."""
    if not pdu or pdu[0] & 0x80:
        return []
    count = pdu[1]
    return [struct.unpack(">H", pdu[2 + i:4 + i])[0] for i in range(0, count, 2)]


def is_exception(pdu: bytes) -> bool:
    return bool(pdu) and bool(pdu[0] & 0x80)


async def transact(reader, writer, transaction_id: int, unit_id: int, pdu: bytes, raw: Optional[bytes] = None,
                   timeout: float = 3.0) -> bytes:
    """Send one request over an open asyncio stream and return the response PDU."""
    import asyncio
    writer.write(raw if raw is not None else mbap(transaction_id, unit_id, pdu))
    await writer.drain()
    header = await asyncio.wait_for(reader.readexactly(7), timeout)
    _tid, _pid, length, _uid = parse_header(header)
    return await asyncio.wait_for(reader.readexactly(length - 1), timeout)
