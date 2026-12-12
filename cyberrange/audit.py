"""Tamper-evident evidence log (SHA-256 hash chain).

Every security-relevant decision is written here with the common control
(XW-nn), the continuous-compliance rule (CM-nn) and the evidence class (EV-nn)
it supports, so that an auditor can sample evidence instead of asking for
screenshots (section 4.8.1). Any edit to a stored entry breaks the chain and
is reported by verify().
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Optional

GENESIS = "0" * 64

# Default evidence class per event category (section 4.8.6)
EVIDENCE_CLASS = {
    "flow": "EV-04", "alert": "EV-01", "soar": "EV-09", "zt": "EV-02", "pam": "EV-02",
    "pki": "EV-03", "integrity": "EV-05", "change": "EV-06", "data": "EV-07",
    "assessment": "EV-08", "resilience": "EV-10", "governance": "EV-11", "supplier": "EV-12",
    "compliance": "EV-11", "cloud": "EV-01", "broker": "EV-05",
}


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class AuditLog:
    def __init__(self, path: Optional[Path] = None):
        self.entries: list[dict] = []
        self.path = path
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            # Each run starts a fresh evidence file; earlier runs are kept with a timestamp.
            if path.exists() and path.stat().st_size > 0:
                path.rename(path.with_name(f"{path.stem}_{int(time.time())}{path.suffix}"))

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, category: str, action: str, actor: str = "system", *, outcome: str = "",
               controls: Optional[list] = None, cm_rules: Optional[list] = None,
               evidence: Optional[str] = None, details: Optional[dict] = None) -> dict:
        body = {
            "seq": len(self.entries) + 1,
            "ts": round(time.time(), 3),
            "category": category,
            "action": action,
            "actor": actor,
            "outcome": outcome,
            "controls": controls or [],
            "cm_rules": cm_rules or [],
            "evidence_class": evidence or EVIDENCE_CLASS.get(category, "EV-01"),
            "details": details or {},
            "prev_hash": self.head,
        }
        body["hash"] = hashlib.sha256(_canonical(body).encode()).hexdigest()
        self.entries.append(body)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical(body) + "\n")
        return body

    def verify(self) -> dict:
        prev = GENESIS
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body["prev_hash"] != prev:
                return {"valid": False, "broken_at": e["seq"], "reason": "prev_hash does not match"}
            if hashlib.sha256(_canonical(body).encode()).hexdigest() != e["hash"]:
                return {"valid": False, "broken_at": e["seq"], "reason": "entry content was modified"}
            prev = e["hash"]
        return {"valid": True, "entries": len(self.entries), "head": prev}

    def tail(self, n: int = 50) -> list[dict]:
        return self.entries[-n:]
