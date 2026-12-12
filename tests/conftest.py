"""Test configuration: isolated evidence directory, ephemeral TCP ports, fast scenario pace."""
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("CR_EVIDENCE_DIR", tempfile.mkdtemp(prefix="cr_test_evidence_"))
os.environ.setdefault("CR_ATTACH_BASE", "0")          # 0 = let the OS pick free ports
os.environ.setdefault("CR_SCENARIO_PACE", "0.02")     # seconds between scenario steps

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
