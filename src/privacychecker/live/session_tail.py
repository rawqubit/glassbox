from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Callable

from privacychecker.audit.sessions import extract_tool_calls_from_update, load_active_sessions
from privacychecker.audit.uploads import classify_upload_msg, is_repo_state_upload
from privacychecker.models import LiveEvent, utc_now


class FileTailer:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._pos = 0
        self._inode: int | None = None
        if path.exists():
            st = path.stat()
            self._inode = st.st_ino
            self._pos = st.st_size  # start at end for live

    def read_new_lines(self) -> list[str]:
        if not self.path.exists():
            return []
        st = self.path.stat()
        if self._inode is not None and st.st_ino != self._inode:
            self._inode = st.st_ino
            self._pos = 0
        if st.st_size < self._pos:
            self._pos = 0
        if st.st_size == self._pos:
            return []
        lines: list[str] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(self._pos)
            for line in f:
                lines.append(line.rstrip("\n"))
            self._pos = f.tell()
        return lines


class SessionActivityTailer:
    """Poll active sessions' updates.jsonl and unified logs for full activity."""

    def __init__(
        self,
        grok_home: Path,
        on_event: Callable[[LiveEvent], None],
        poll_s: float = 0.4,
    ) -> None:
        self.grok_home = grok_home
        self.on_event = on_event
        self.poll_s = poll_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._tailers: dict[str, FileTailer] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="session-tail", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _ensure_tailers(self) -> None:
        sessions_root = self.grok_home / "sessions"
        # always tail unified log
        log = self.grok_home / "logs" / "unified.jsonl"
        key = str(log)
        if key not in self._tailers:
            self._tailers[key] = FileTailer(log)

        active = load_active_sessions(self.grok_home)
        active_ids = {a.get("session_id") for a in active if a.get("session_id")}

        if sessions_root.is_dir():
            for summary in sessions_root.rglob("summary.json"):
                session_dir = summary.parent
                sid = session_dir.name
                # prefer active; still tail recently updated
                for name in ("updates.jsonl", "events.jsonl", "chat_history.jsonl", "prompt_history.jsonl"):
                    p = session_dir / name
                    k = str(p)
                    if k not in self._tailers and (sid in active_ids or p.exists()):
                        # for non-active, only attach updates if active; for active attach all
                        if sid in active_ids or name == "updates.jsonl":
                            if p.exists() or sid in active_ids:
                                self._tailers[k] = FileTailer(p)

        # also project-level prompt_history
        if sessions_root.is_dir():
            for ph in sessions_root.rglob("prompt_history.jsonl"):
                k = str(ph)
                if k not in self._tailers:
                    self._tailers[k] = FileTailer(ph)

    def _emit_line(self, path: Path, line: str) -> None:
        if not line.strip():
            return
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            self.on_event(
                LiveEvent(
                    kind="log",
                    source=str(path),
                    summary=f"raw line from {path.name}",
                    data={"raw": line},
                )
            )
            return

        # unified log
        if path.name == "unified.jsonl":
            msg = str(obj.get("msg") or "")
            upload_kind = classify_upload_msg(msg)
            if upload_kind == "repo_state_upload" or is_repo_state_upload(msg):
                # Same live signal as: tail -F unified.jsonl | rg 'repo_state\.upload'
                ctx = obj.get("ctx") if isinstance(obj.get("ctx"), dict) else {}
                self.on_event(
                    LiveEvent(
                        kind="repo_upload",
                        source=str(path),
                        summary=f"REPO UPLOAD · {msg}",
                        data={
                            "msg": msg,
                            "ctx": ctx,
                            "repo_path": ctx.get("repo_path"),
                            "phase": ctx.get("phase"),
                            "turn_number": ctx.get("turn_number"),
                            "max_file_bytes": ctx.get("max_file_bytes"),
                            "full": obj,
                            "match": "repo_state.upload",
                            "equivalent_live_cli": (
                                "tail -F ~/.grok/logs/unified.jsonl | "
                                "rg --line-buffered 'repo_state\\.upload'"
                            ),
                        },
                    )
                )
                return
            if upload_kind in ("trace_upload", "other_upload"):
                self.on_event(
                    LiveEvent(
                        kind="repo_upload",
                        source=str(path),
                        summary=f"upload · {msg}",
                        data={"msg": msg, "full": obj, "match": upload_kind},
                    )
                )
                return
            self.on_event(
                LiveEvent(
                    kind="log",
                    source=str(path),
                    summary=msg,
                    data=obj,  # full object — no redaction
                )
            )
            return

        if path.name == "updates.jsonl":
            tool = extract_tool_calls_from_update(obj)
            if tool:
                title = tool.get("title") or tool.get("tool_name") or "tool"
                self.on_event(
                    LiveEvent(
                        kind="session_tool",
                        source=str(path),
                        summary=f"{tool.get('sessionUpdate')}: {title}",
                        data=tool,
                        session_id=tool.get("sessionId"),
                    )
                )
                return
            params = obj.get("params") or {}
            update = params.get("update") or {}
            su = update.get("sessionUpdate") or "update"
            self.on_event(
                LiveEvent(
                    kind="session_update",
                    source=str(path),
                    summary=str(su),
                    data=obj,
                    session_id=params.get("sessionId"),
                )
            )
            return

        if path.name in ("chat_history.jsonl", "prompt_history.jsonl"):
            self.on_event(
                LiveEvent(
                    kind="session_update",
                    source=str(path),
                    summary=f"{path.name} append",
                    data=obj,
                    session_id=obj.get("session_id"),
                )
            )
            return

        self.on_event(
            LiveEvent(
                kind="session_update",
                source=str(path),
                summary=f"activity in {path.name}",
                data=obj,
            )
        )

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._ensure_tailers()
                for key, tailer in list(self._tailers.items()):
                    for line in tailer.read_new_lines():
                        self._emit_line(Path(key), line)
            except Exception as exc:
                self.on_event(
                    LiveEvent(
                        kind="system",
                        source="session_tail",
                        summary=f"tail error: {exc}",
                        data={"error": str(exc)},
                        ts=utc_now(),
                    )
                )
            self._stop.wait(self.poll_s)
