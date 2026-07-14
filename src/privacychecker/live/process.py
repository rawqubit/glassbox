from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import psutil

from privacychecker.audit.sessions import load_active_sessions
from privacychecker.models import ProcessInfo


def grok_pids(grok_home: Path) -> list[int]:
    pids: set[int] = set()
    for a in load_active_sessions(grok_home):
        pid = a.get("pid")
        if isinstance(pid, int):
            pids.add(pid)
    # also match process names
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if "grok" in name or "grok" in cmd:
                pids.add(proc.info["pid"])
        except (psutil.Error, TypeError):
            continue
    return sorted(pids)


def snapshot_processes(grok_home: Path) -> list[ProcessInfo]:
    out: list[ProcessInfo] = []
    for pid in grok_pids(grok_home):
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                out.append(
                    ProcessInfo(
                        pid=pid,
                        name=p.name(),
                        cmdline=p.cmdline(),
                        cwd=p.cwd() if p.is_running() else None,
                        cpu_percent=p.cpu_percent(interval=None),
                        memory_rss=p.memory_info().rss,
                        create_time=p.create_time(),
                        status=p.status(),
                    )
                )
        except (psutil.Error, OSError):
            continue
    return out


def snapshot_active_file(grok_home: Path) -> list[dict[str, Any]]:
    path = grok_home / "active_sessions.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, list) else []
    except Exception:
        return []
