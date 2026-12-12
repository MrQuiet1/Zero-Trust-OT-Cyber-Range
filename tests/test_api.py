"""REST and WebSocket contract used by the dashboard."""
from fastapi.testclient import TestClient

from cyberrange.server import app


def test_rest_and_websocket_contract():
    with TestClient(app) as c:
        h = c.get("/api/health").json()
        assert h["status"] == "ok" and len(h["ports"]) == 7
        topo = c.get("/api/topology").json()
        ids = {z["id"] for z in topo["zones"]}
        assert {"Z3.5-RA", "Z3.5-DATA", "Z3.5-XFER", "Z1-BIW-01", "ZS-BIW", "Z5-GCP-IP"} <= ids
        assert len(c.get("/api/scenarios").json()) == 14
        assert c.post("/api/controls/threat-level", json={"level": "elevated"}).status_code == 200
        assert c.get("/api/state").json()["zt"]["threat_level"] == "elevated"
        assert c.get("/api/audit/verify").json()["valid"]
        with c.websocket_connect("/ws") as ws:
            first = ws.receive_json()
            assert first["kind"] == "hello" and "zones" in first["topology"]
