"""In-process event bus. Every component publishes here; the WebSocket hub,
the compliance engine and the evidence log subscribe."""
from __future__ import annotations

import asyncio
import itertools
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from typing import Any, Callable

_ids = itertools.count(1)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Event:
    type: str                       # flow | alert | soar | zt | compliance | scenario | audit | system | cloud | broker
    title: str
    severity: str = "info"
    details: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: int = field(default_factory=lambda: next(_ids))

    def to_dict(self) -> dict:
        return asdict(self)


class EventBus:
    """Fan-out bus with bounded history per event type."""

    def __init__(self, history: int = 400):
        self._history: dict[str, deque] = {}
        self._history_len = history
        self._subscribers: list[asyncio.Queue] = []
        self._sync_handlers: list[Callable[[Event], None]] = []

    def publish(self, ev: Event) -> Event:
        self._history.setdefault(ev.type, deque(maxlen=self._history_len)).append(ev)
        for h in list(self._sync_handlers):
            h(ev)
        for q in list(self._subscribers):
            try:
                q.put_nowait({"kind": "event", "event": ev.to_dict()})
            except asyncio.QueueFull:
                pass  # slow dashboard client; it will catch up from the next snapshot
        return ev

    def emit(self, type_: str, title: str, severity: str = "info", **details: Any) -> Event:
        return self.publish(Event(type=type_, title=title, severity=severity, details=details))

    def on(self, handler: Callable[[Event], None]) -> None:
        self._sync_handlers.append(handler)

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        if q in self._subscribers:
            self._subscribers.remove(q)

    def broadcast(self, message: dict) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                pass

    def recent(self, type_: str, n: int = 100) -> list[dict]:
        return [e.to_dict() for e in list(self._history.get(type_, []))[-n:]]

    def count(self, type_: str, predicate: Callable[[Event], bool] | None = None) -> int:
        items = self._history.get(type_, [])
        if predicate is None:
            return len(items)
        return sum(1 for e in items if predicate(e))

    def clear(self) -> None:
        self._history.clear()
