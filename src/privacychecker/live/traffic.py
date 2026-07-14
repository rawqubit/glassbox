from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import psutil

from privacychecker.live.net_stats import ProcNetSample, sample_process_net
from privacychecker.live.process import grok_pids, snapshot_active_file


def default_ledger_path() -> Path:
    return Path.home() / ".privacychecker" / "traffic_ledger.json"


@dataclass
class ProjectTraffic:
    project: str  # usually absolute cwd
    session_ids: list[str] = field(default_factory=list)
    bytes_down: int = 0  # received (download)
    bytes_up: int = 0  # sent (upload)
    last_delta_down: int = 0
    last_delta_up: int = 0
    sample_count: int = 0
    updated_at: float = 0.0


@dataclass
class ProcessTraffic:
    pid: int
    name: str = ""
    project: str | None = None
    session_id: str | None = None
    # cumulative from OS at last sample
    os_bytes_down: int = 0
    os_bytes_up: int = 0
    # observed during Glassbox runtime (sum of positive deltas)
    observed_down: int = 0
    observed_up: int = 0
    rate_down_bps: float = 0.0
    rate_up_bps: float = 0.0
    updated_at: float = 0.0


class TrafficLedger:
    """
    Sample per-process network counters and attribute deltas to projects (session cwd).

    Notes:
    - Counters start accumulating from first sample after monitor start (plus any persisted totals).
    - OS cumulative values are process-lifetime; we only add positive deltas between samples.
    - Not full packet capture — estimated from OS process accounting (nettop on macOS).
    """

    def __init__(self, grok_home: Path, persist_path: Path | None = None) -> None:
        self.grok_home = grok_home
        self.persist_path = persist_path or default_ledger_path()
        self._lock = threading.Lock()
        self._prev: dict[int, tuple[int, int, float]] = {}  # pid -> (down, up, t)
        self.processes: dict[int, ProcessTraffic] = {}
        self.projects: dict[str, ProjectTraffic] = {}
        self.totals_down = 0
        self.totals_up = 0
        self.last_sample_at: float | None = None
        self.source = "none"
        self._load()

    def _load(self) -> None:
        if not self.persist_path.exists():
            return
        try:
            data = json.loads(self.persist_path.read_text(encoding="utf-8"))
        except Exception:
            return
        self.totals_down = int(data.get("totals_down") or 0)
        self.totals_up = int(data.get("totals_up") or 0)
        for key, val in (data.get("projects") or {}).items():
            self.projects[key] = ProjectTraffic(
                project=key,
                session_ids=list(val.get("session_ids") or []),
                bytes_down=int(val.get("bytes_down") or 0),
                bytes_up=int(val.get("bytes_up") or 0),
                last_delta_down=int(val.get("last_delta_down") or 0),
                last_delta_up=int(val.get("last_delta_up") or 0),
                sample_count=int(val.get("sample_count") or 0),
                updated_at=float(val.get("updated_at") or 0),
            )

    def save(self) -> None:
        with self._lock:
            payload = {
                "totals_down": self.totals_down,
                "totals_up": self.totals_up,
                "projects": {
                    k: asdict(v) for k, v in self.projects.items()
                },
                "saved_at": time.time(),
            }
        try:
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            self.persist_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _pid_project_map(self) -> dict[int, tuple[str | None, str | None]]:
        """pid -> (project cwd, session_id)."""
        mapping: dict[int, tuple[str | None, str | None]] = {}
        for a in snapshot_active_file(self.grok_home):
            pid = a.get("pid")
            cwd = a.get("cwd")
            sid = a.get("session_id")
            if isinstance(pid, int):
                mapping[pid] = (cwd, sid)
                # also map children of session process
                try:
                    parent = psutil.Process(pid)
                    for child in parent.children(recursive=True):
                        mapping.setdefault(child.pid, (cwd, sid))
                except (psutil.Error, OSError):
                    pass
        # fill grok pids without session via process cwd
        for pid in grok_pids(self.grok_home):
            if pid in mapping:
                continue
            try:
                p = psutil.Process(pid)
                mapping[pid] = (p.cwd(), None)
            except (psutil.Error, OSError):
                mapping[pid] = (None, None)
        return mapping

    def sample(self) -> dict[str, Any]:
        pid_map = self._pid_project_map()
        target_pids = set(pid_map.keys()) | set(grok_pids(self.grok_home))
        samples = sample_process_net(target_pids if target_pids else None)
        # if nettop returned all processes and we filtered empty, re-sample all then filter
        if not samples and target_pids:
            all_samples = sample_process_net(None)
            samples = {pid: s for pid, s in all_samples.items() if pid in target_pids}
            # also keep any grok-named processes
            for pid, s in all_samples.items():
                if "grok" in s.name.lower() or s.name.lower() in ("node",):
                    if pid in target_pids:
                        samples[pid] = s

        if samples:
            self.source = "nettop" if __import__("platform").system() == "Darwin" else "os"
        else:
            self.source = "unavailable"

        now = time.time()
        deltas: list[dict[str, Any]] = []

        with self._lock:
            for pid, s in samples.items():
                project, session_id = pid_map.get(pid, (None, None))
                # refine project from cwd if missing
                if not project:
                    try:
                        project = psutil.Process(pid).cwd()
                    except (psutil.Error, OSError):
                        project = "unknown"

                prev = self._prev.get(pid)
                d_down = 0
                d_up = 0
                rate_down = 0.0
                rate_up = 0.0
                if prev is not None:
                    p_down, p_up, p_t = prev
                    # only positive deltas (handle wrap/restart)
                    if s.bytes_in >= p_down:
                        d_down = s.bytes_in - p_down
                    if s.bytes_out >= p_up:
                        d_up = s.bytes_out - p_up
                    dt = max(0.001, now - p_t)
                    rate_down = d_down / dt
                    rate_up = d_up / dt

                self._prev[pid] = (s.bytes_in, s.bytes_out, now)

                pt = self.processes.get(pid) or ProcessTraffic(pid=pid)
                pt.name = s.name
                pt.project = project
                pt.session_id = session_id
                pt.os_bytes_down = s.bytes_in
                pt.os_bytes_up = s.bytes_out
                pt.observed_down += d_down
                pt.observed_up += d_up
                pt.rate_down_bps = rate_down
                pt.rate_up_bps = rate_up
                pt.updated_at = now
                self.processes[pid] = pt

                if d_down or d_up:
                    self.totals_down += d_down
                    self.totals_up += d_up
                    key = project or "unknown"
                    proj = self.projects.get(key) or ProjectTraffic(project=key)
                    proj.bytes_down += d_down
                    proj.bytes_up += d_up
                    proj.last_delta_down = d_down
                    proj.last_delta_up = d_up
                    proj.sample_count += 1
                    proj.updated_at = now
                    if session_id and session_id not in proj.session_ids:
                        proj.session_ids.append(session_id)
                    self.projects[key] = proj
                    deltas.append(
                        {
                            "pid": pid,
                            "name": s.name,
                            "project": key,
                            "session_id": session_id,
                            "delta_down": d_down,
                            "delta_up": d_up,
                            "rate_down_bps": rate_down,
                            "rate_up_bps": rate_up,
                        }
                    )

            self.last_sample_at = now
            snapshot = self._snapshot_unlocked(deltas)

        # persist occasionally
        if deltas:
            self.save()
        return snapshot

    def _snapshot_unlocked(self, deltas: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        projects = sorted(
            (asdict(p) for p in self.projects.values()),
            key=lambda x: x["bytes_up"] + x["bytes_down"],
            reverse=True,
        )
        processes = sorted(
            (asdict(p) for p in self.processes.values()),
            key=lambda x: x["observed_up"] + x["observed_down"],
            reverse=True,
        )
        return {
            "source": self.source,
            "note": (
                "Estimated from OS per-process counters (nettop on macOS). "
                "Not full packet capture. Totals are observed while Glassbox runs "
                "(plus any persisted ledger). Upload=bytes_out, Download=bytes_in."
            ),
            "totals": {
                "bytes_down": self.totals_down,
                "bytes_up": self.totals_up,
                "bytes_down_human": _human(self.totals_down),
                "bytes_up_human": _human(self.totals_up),
            },
            "projects": projects,
            "processes": processes,
            "deltas": deltas or [],
            "last_sample_at": self.last_sample_at,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._snapshot_unlocked()


def _human(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    f = float(n)
    for u in units:
        if f < 1024 or u == units[-1]:
            return f"{f:.1f} {u}" if u != "B" else f"{int(f)} B"
        f /= 1024
    return f"{n} B"
