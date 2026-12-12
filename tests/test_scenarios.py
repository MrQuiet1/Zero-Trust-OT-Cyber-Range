"""End-to-end: every attack and defence scenario runs against the live engine (real TCP
Modbus listeners on ephemeral ports) and every control must hold."""
import asyncio

from cyberrange import scenarios
from cyberrange.engine import Engine


async def _run_all(ids):
    e = Engine()
    await e.start()
    try:
        results = {}
        for sid in ids:
            results[sid] = await scenarios.run(e, sid)
        return e, results
    finally:
        await e.stop()


def test_all_scenarios_hold():
    ids = [s["id"] for s in scenarios.SCENARIOS]
    e, results = asyncio.run(_run_all(ids))
    failed = {sid: [s for s in r["steps"] if s["status"] != "held"] for sid, r in results.items()
              if r["status"] != "completed - all controls held"}
    assert not failed, failed
    assert e.audit.verify()["valid"]
