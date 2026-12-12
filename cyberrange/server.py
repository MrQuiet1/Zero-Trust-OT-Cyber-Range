"""FastAPI application: dashboard, REST API and the real-time WebSocket stream."""
from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__, config, scenarios
from .engine import Engine

engine = Engine()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await engine.start()
    yield
    await engine.stop()


app = FastAPI(title="AutoMation Inc. Zero Trust IT/OT Cyber Range", version=__version__, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")
_running: dict[str, asyncio.Task] = {}


class ModeBody(BaseModel):
    firewall: str
    mode: str
    reference: Optional[str] = ""


class IslandBody(BaseModel):
    enabled: bool


class ThreatBody(BaseModel):
    level: str


class DecisionBody(BaseModel):
    decision: str
    actor: Optional[str] = "dashboard operator"


@app.get("/")
async def index():
    return FileResponse(config.STATIC_DIR / "index.html")


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": __version__, "uptime_s": round(time.time() - engine.started),
            "ports": engine.attach_ports}


@app.get("/api/topology")
async def topology():
    return engine.topology()


@app.get("/api/state")
async def state():
    return JSONResponse(engine.snapshot())


@app.get("/api/scenarios")
async def list_scenarios():
    return [{**s, "status": engine.scenario_status.get(s["id"], {}).get("status", "not run")}
            for s in scenarios.SCENARIOS]


@app.post("/api/scenarios/{sid}/run")
async def run_scenario(sid: str):
    sid = sid.upper()
    if sid not in scenarios.BY_ID:
        raise HTTPException(404, "unknown scenario")
    if engine.current_scenario is not None:
        raise HTTPException(409, f"scenario {engine.current_scenario} is running")
    _running[sid] = asyncio.create_task(scenarios.run(engine, sid))
    return {"started": sid}


@app.get("/api/scenarios/{sid}")
async def scenario_status(sid: str):
    return engine.scenario_status.get(sid.upper(), {"status": "not run"})


@app.post("/api/controls/cell-firewall-mode")
async def cell_mode(body: ModeBody):
    fw = engine.cell_fws.get(body.firewall)
    if fw is None or body.mode not in ("enforce", "monitor"):
        raise HTTPException(400, "unknown firewall or mode")
    fw.mode = body.mode
    engine.audit.append("change", f"{fw.id} mode -> {body.mode}", "dashboard operator",
                        outcome="architecturally significant change" + (f" ({body.reference})" if body.reference else
                                                                        " without ARB reference"),
                        controls=["XW-03"], cm_rules=["CM-11", "CM-14", "CM-15"])
    engine.bus.emit("system", f"{fw.id} set to {body.mode} mode", "medium" if body.mode == "monitor" else "info")
    return fw.to_dict()


@app.post("/api/controls/island-mode")
async def island(body: IslandBody):
    if body.enabled:
        engine.soar.run("PB-3", {"reason": "declared from the dashboard by the incident commander"})
    else:
        engine.set_island_mode(False, "reconnected from the dashboard after ARB-defined checks")
    return {"island_mode": engine.island_mode}


@app.post("/api/controls/threat-level")
async def threat(body: ThreatBody):
    if body.level not in ("normal", "elevated"):
        raise HTTPException(400, "level must be normal or elevated")
    engine.policy.threat_level = body.level
    engine.audit.append("governance", f"Threat level -> {body.level}", "SOC Manager", controls=["XW-28"])
    engine.bus.emit("system", f"Threat level set to {body.level}", "medium" if body.level == "elevated" else "info")
    return {"threat_level": body.level}


@app.post("/api/controls/baseline")
async def baseline():
    engine.restore_baseline("restored from the dashboard")
    return {"ok": True}


@app.post("/api/demo/reset")
async def reset():
    if engine.current_scenario:
        raise HTTPException(409, "wait for the running scenario to finish")
    await engine.reset()
    return {"ok": True, "ports": engine.attach_ports}


@app.post("/api/decisions/{task_id}")
async def decide(task_id: str, body: DecisionBody):
    return engine.soar.decide(task_id, body.decision, body.actor or "dashboard operator")


@app.get("/api/audit")
async def audit(limit: int = 200):
    return {"verify": engine.audit.verify(), "entries": engine.audit.tail(limit)}


@app.get("/api/audit/verify")
async def audit_verify():
    return engine.audit.verify()


@app.get("/api/evidence/export")
async def export():
    snap = engine.snapshot()
    bundle = {"generated": time.time(), "chain": engine.audit.verify(), "audit": engine.audit.entries,
              "compliance": snap["compliance"], "scenarios": engine.scenario_status,
              "firewalls": snap["firewalls"], "zero_trust": snap["zt"]}
    return PlainTextResponse(json.dumps(bundle, indent=1, default=str), media_type="application/json",
                             headers={"Content-Disposition": "attachment; filename=automation_evidence_bundle.json"})


@app.websocket("/ws")
async def ws(socket: WebSocket):
    await socket.accept()
    q = engine.bus.subscribe()
    try:
        await socket.send_text(json.dumps({"kind": "hello", "topology": engine.topology(),
                                           "state": engine.snapshot()}, default=str))
        last_state = 0.0
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=1.0)
                await socket.send_text(json.dumps(msg, default=str))
            except asyncio.TimeoutError:
                pass
            if time.time() - last_state > 1.0:
                last_state = time.time()
                await socket.send_text(json.dumps({"kind": "state", "state": engine.snapshot()}, default=str))
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        engine.bus.unsubscribe(q)
