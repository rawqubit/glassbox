from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from privacychecker.models import SessionInfo


def _dir_size(path: Path) -> int:
    total = 0
    try:
        for p in path.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
    except OSError:
        pass
    return total


def load_active_sessions(grok_home: Path) -> list[dict[str, Any]]:
    path = grok_home / "active_sessions.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    return data if isinstance(data, list) else []


def discover_session_dirs(grok_home: Path) -> list[Path]:
    sessions_root = grok_home / "sessions"
    if not sessions_root.is_dir():
        return []
    found: list[Path] = []
    for child in sessions_root.iterdir():
        if not child.is_dir():
            continue
        # workspace-encoded dir containing session UUID dirs
        for sub in child.iterdir():
            if sub.is_dir() and (sub / "summary.json").exists():
                found.append(sub)
            elif sub.is_dir() and (sub / "updates.jsonl").exists():
                found.append(sub)
    return found


def parse_summary(session_dir: Path) -> SessionInfo:
    summary_path = session_dir / "summary.json"
    data: dict[str, Any] = {}
    if summary_path.exists():
        try:
            data = json.loads(summary_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = {}
    info = data.get("info") or {}
    session_id = info.get("id") or session_dir.name
    cwd = info.get("cwd")
    parent = session_dir.parent.name
    if not cwd and parent.startswith("%"):
        cwd = unquote(parent)
    return SessionInfo(
        session_id=session_id,
        cwd=cwd,
        summary=data.get("session_summary"),
        num_messages=data.get("num_messages"),
        path=str(session_dir),
        opened_at=data.get("created_at"),
        updated_at=data.get("updated_at"),
        size_bytes=_dir_size(session_dir),
    )


def list_sessions(grok_home: Path) -> list[SessionInfo]:
    active_by_id = {a.get("session_id"): a for a in load_active_sessions(grok_home) if a.get("session_id")}
    sessions: list[SessionInfo] = []
    for d in discover_session_dirs(grok_home):
        s = parse_summary(d)
        act = active_by_id.get(s.session_id)
        if act:
            s.pid = act.get("pid")
            s.opened_at = act.get("opened_at") or s.opened_at
            if act.get("cwd"):
                s.cwd = act.get("cwd")
        sessions.append(s)
    # include active sessions with no disk summary yet
    known = {s.session_id for s in sessions}
    for act in active_by_id.values():
        sid = act.get("session_id")
        if sid and sid not in known:
            sessions.append(
                SessionInfo(
                    session_id=sid,
                    cwd=act.get("cwd"),
                    pid=act.get("pid"),
                    opened_at=act.get("opened_at"),
                )
            )
    sessions.sort(key=lambda s: s.updated_at or s.opened_at or "", reverse=True)
    return sessions


def iter_jsonl(path: Path, max_lines: int | None = None):
    if not path.exists():
        return
    count = 0
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                yield {"_raw": line, "_parse_error": True}
            count += 1
            if max_lines is not None and count >= max_lines:
                break


def extract_tool_calls_from_update(obj: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a session update line into a tool event if applicable."""
    params = obj.get("params") or {}
    update = params.get("update") or obj.get("update") or {}
    su = update.get("sessionUpdate") or update.get("session_update")
    if su not in ("tool_call", "tool_call_update"):
        return None
    meta = update.get("_meta") or {}
    tool_meta = meta.get("x.ai/tool") or meta.get("tool") or {}
    return {
        "sessionUpdate": su,
        "toolCallId": update.get("toolCallId") or update.get("tool_call_id"),
        "title": update.get("title") or tool_meta.get("name") or tool_meta.get("label"),
        "tool_name": tool_meta.get("name") or update.get("title"),
        "kind": tool_meta.get("kind"),
        "read_only": tool_meta.get("read_only"),
        "rawInput": update.get("rawInput") or update.get("raw_input") or update.get("input"),
        "content": update.get("content"),
        "status": update.get("status"),
        "full_update": update,
        "timestamp": obj.get("timestamp"),
        "sessionId": params.get("sessionId") or obj.get("sessionId"),
    }
