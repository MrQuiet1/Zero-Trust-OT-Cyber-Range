"""Runtime configuration. Every value can be overridden with an environment variable."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "static"
EVIDENCE_DIR = Path(os.environ.get("CR_EVIDENCE_DIR", ROOT / "evidence"))

# Dashboard / API
HTTP_HOST = os.environ.get("CR_HOST", "127.0.0.1")
HTTP_PORT = int(os.environ.get("CR_PORT", "8000"))

# Real TCP attachment points of the cell firewalls (Modbus/TCP).
# Each port represents one switch port bound by NAC to one device, so the
# firewall knows the source identity of every connection (proxy identity).
# Set CR_ATTACH_BASE=0 to let the operating system choose free ports (tests).
ATTACH_BASE = int(os.environ.get("CR_ATTACH_BASE", "15020"))

# Simulation timing (seconds)
TICK = float(os.environ.get("CR_TICK", "0.5"))            # process model and broadcast
SCADA_POLL = float(os.environ.get("CR_SCADA_POLL", "1.0"))  # real Modbus polling by SCADA
IIOT_PERIOD = float(os.environ.get("CR_IIOT_PERIOD", "1.0"))  # signed telemetry batches
COMPLIANCE_PERIOD = float(os.environ.get("CR_COMPLIANCE_PERIOD", "1.0"))

# Demo-scale durations (the architecture's real values are noted beside them)
JIT_WINDOW_SECONDS = int(os.environ.get("CR_JIT_WINDOW", "90"))      # real: work-order window (hours)
SENSOR_SILENCE_SECONDS = int(os.environ.get("CR_SENSOR_SILENCE", "15"))  # real: 24 h (KRI-13, CM-12)
EVENT_TIME_TOLERANCE = 120  # seconds, IDMZ broker rule (section 2.8.5)
BROKER_MAX_RATE = 50        # messages per second per client (section 3.8.2)
BROKER_MAX_PACKET = 64 * 1024
CELL_FW_MAX_RATE = 50       # Modbus requests per second per source (SR 7.1)

SITE = "plant1"
