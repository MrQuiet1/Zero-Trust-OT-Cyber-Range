"""Stand-alone Modbus/TCP probe (Python standard library only).

Use it from a second terminal while the cyber range runs, to show that the cell
firewall inspects *real* Modbus frames sent by an external tool. Each local TCP
port is one NAC-bound switch port (see the dashboard tab "Network attachment
points"): 15020 SCADA BIW, 15021 operator HMI BIW, 15022 engineering jump host,
15023 corporate LAN (no route), 15024 unknown device on a cell switch port.

Examples
  python tools/modbus_probe.py --port 15020 --unit 1 --read-holding 0 3
  python tools/modbus_probe.py --port 15021 --unit 1 --write-register 0 1950     # blocked (NIDS-03)
  python tools/modbus_probe.py --port 15021 --unit 1 --force-listen-only          # virtual patch VP-1001
  python tools/modbus_probe.py --port 15023 --unit 1 --read-holding 0 1           # corporate LAN: no route (AD-9)
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys

EXCEPTIONS = {1: "illegal function", 2: "illegal data address", 3: "illegal data value", 4: "device failure / refused",
              10: "gateway path unavailable (cell firewall DENY)", 11: "gateway target did not respond"}


def frame(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by the network (no route / NAC quarantine)")
        buf += chunk
    return buf


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--unit", type=int, default=1, help="1 PLC-BIW-01, 2 PLC-BIW-02, 3 PLC-PAINT-01, 4 PLC-ASSY-07")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--read-holding", nargs=2, type=int, metavar=("ADDR", "COUNT"))
    g.add_argument("--read-input", nargs=2, type=int, metavar=("ADDR", "COUNT"))
    g.add_argument("--write-register", nargs=2, type=int, metavar=("ADDR", "VALUE"))
    g.add_argument("--write-coil", nargs=2, type=int, metavar=("ADDR", "ON"))
    g.add_argument("--force-listen-only", action="store_true")
    g.add_argument("--stop-cpu", action="store_true")
    g.add_argument("--device-id", action="store_true")
    a = ap.parse_args()

    if a.read_holding:
        pdu = struct.pack(">BHH", 3, *a.read_holding)
    elif a.read_input:
        pdu = struct.pack(">BHH", 4, *a.read_input)
    elif a.write_register:
        pdu = struct.pack(">BHH", 6, a.write_register[0], a.write_register[1] & 0xFFFF)
    elif a.write_coil:
        pdu = struct.pack(">BHH", 5, a.write_coil[0], 0xFF00 if a.write_coil[1] else 0)
    elif a.force_listen_only:
        pdu = struct.pack(">BHH", 8, 4, 0)
    elif a.stop_cpu:
        pdu = bytes([0x5A, 0x03])
    else:
        pdu = bytes([0x2B, 0x0E, 0x01, 0x00])

    req = frame(1, a.unit, pdu)
    print(f"-> {req.hex(' ')}")
    try:
        with socket.create_connection((a.host, a.port), timeout=3) as s:
            s.sendall(req)
            header = recv_exact(s, 7)
            _tid, _pid, length, _uid = struct.unpack(">HHHB", header)
            body = recv_exact(s, length - 1)
    except (ConnectionError, socket.timeout, OSError) as exc:
        print(f"<- no response: {exc}")
        return 2
    print(f"<- {(header + body).hex(' ')}")
    if body[0] & 0x80:
        print(f"   exception 0x{body[1]:02X}: {EXCEPTIONS.get(body[1], 'unknown')}")
        return 1
    if body[0] in (3, 4):
        vals = [struct.unpack('>H', body[2 + i:4 + i])[0] for i in range(0, body[1], 2)]
        print(f"   registers: {vals}")
    else:
        print("   accepted by the controller")
    return 0


if __name__ == "__main__":
    sys.exit(main())
