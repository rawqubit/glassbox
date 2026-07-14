from __future__ import annotations

import asyncio
import threading
from collections import deque
from typing import Any, Callable

from privacychecker.config import EVENT_BUFFER_SIZE
from privacychecker.models import LiveEvent


class EventBus:
    """Thread-safe event fan-out for CLI and WebSocket subscribers."""

    def __init__(self, maxlen: int = EVENT_BUFFER_SIZE) -> None:
        self._buffer: deque[LiveEvent] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._subs: list[Callable[[LiveEvent], None]] = []
        self._async_queues: list[asyncio.Queue[LiveEvent | None]] = []
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def history(self, limit: int = 200) -> list[LiveEvent]:
        with self._lock:
            items = list(self._buffer)
        return items[-limit:]

    def subscribe_sync(self, cb: Callable[[LiveEvent], None]) -> Callable[[], None]:
        with self._lock:
            self._subs.append(cb)

        def unsub() -> None:
            with self._lock:
                if cb in self._subs:
                    self._subs.remove(cb)

        return unsub

    def subscribe_async(self) -> asyncio.Queue[LiveEvent | None]:
        q: asyncio.Queue[LiveEvent | None] = asyncio.Queue(maxsize=500)
        with self._lock:
            self._async_queues.append(q)
        return q

    def unsubscribe_async(self, q: asyncio.Queue[LiveEvent | None]) -> None:
        with self._lock:
            if q in self._async_queues:
                self._async_queues.remove(q)

    def publish(self, event: LiveEvent) -> None:
        with self._lock:
            self._buffer.append(event)
            subs = list(self._subs)
            queues = list(self._async_queues)
        for cb in subs:
            try:
                cb(event)
            except Exception:
                pass
        loop = self._loop
        for q in queues:
            if loop and loop.is_running():
                loop.call_soon_threadsafe(self._put_nowait, q, event)
            else:
                self._put_nowait(q, event)

    @staticmethod
    def _put_nowait(q: asyncio.Queue[LiveEvent | None], event: LiveEvent) -> None:
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except Exception:
                pass
            try:
                q.put_nowait(event)
            except Exception:
                pass

    def publish_dict(self, kind: str, source: str, summary: str, data: dict[str, Any] | None = None, session_id: str | None = None) -> LiveEvent:
        ev = LiveEvent(kind=kind, source=source, summary=summary, data=data or {}, session_id=session_id)
        self.publish(ev)
        return ev
