from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from privacychecker.models import LiveEvent


class _Handler(FileSystemEventHandler):
    def __init__(self, on_event: Callable[[LiveEvent], None]) -> None:
        super().__init__()
        self.on_event = on_event

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory and event.event_type == "modified":
            return
        path = event.src_path
        if isinstance(path, bytes):
            path = path.decode("utf-8", errors="replace")
        dest = getattr(event, "dest_path", None)
        if isinstance(dest, bytes):
            dest = dest.decode("utf-8", errors="replace")
        data = {
            "event_type": event.event_type,
            "is_directory": event.is_directory,
            "src_path": path,
            "dest_path": dest,
        }
        try:
            p = Path(str(path))
            if p.is_file():
                st = p.stat()
                data["size_bytes"] = st.st_size
                data["mtime"] = st.st_mtime
        except OSError:
            pass
        self.on_event(
            LiveEvent(
                kind="fs_change",
                source="watchdog",
                summary=f"{event.event_type}: {path}",
                data=data,
            )
        )


class GrokFSWatcher:
    def __init__(self, paths: list[Path], on_event: Callable[[LiveEvent], None]) -> None:
        self.paths = paths
        self.on_event = on_event
        self._observer: Observer | None = None

    def start(self) -> None:
        if self._observer:
            return
        handler = _Handler(self.on_event)
        obs = Observer()
        for p in self.paths:
            if p.exists():
                obs.schedule(handler, str(p), recursive=True)
        obs.daemon = True
        obs.start()
        self._observer = obs
        self.on_event(
            LiveEvent(
                kind="system",
                source="fs_watch",
                summary=f"watching {len(self.paths)} path(s)",
                data={"paths": [str(p) for p in self.paths]},
            )
        )

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=3)
            self._observer = None
