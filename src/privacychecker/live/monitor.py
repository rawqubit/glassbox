from __future__ import annotations

import threading
import time
from pathlib import Path

from privacychecker.config import DEFAULT_SOCKET_POLL_S
from privacychecker.live.bus import EventBus
from privacychecker.live.fs_watch import GrokFSWatcher
from privacychecker.live.process import snapshot_active_file, snapshot_processes
from privacychecker.live.session_tail import SessionActivityTailer
from privacychecker.live.sockets import snapshot_sockets
from privacychecker.live.traffic import TrafficLedger
from privacychecker.models import LiveEvent


class LiveMonitor:
    def __init__(
        self,
        grok_home: Path,
        bus: EventBus,
        include_workspace: bool = False,
        socket_poll_s: float = DEFAULT_SOCKET_POLL_S,
    ) -> None:
        self.grok_home = grok_home
        self.bus = bus
        self.include_workspace = include_workspace
        self.socket_poll_s = socket_poll_s
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._tailer: SessionActivityTailer | None = None
        self._fsw: GrokFSWatcher | None = None
        self._last_socks: str = ""
        self._last_procs: str = ""
        self.traffic = TrafficLedger(grok_home)

    def _emit(self, event: LiveEvent) -> None:
        self.bus.publish(event)

    def start(self) -> None:
        self._stop.clear()
        self._tailer = SessionActivityTailer(self.grok_home, self._emit)
        self._tailer.start()

        paths = [self.grok_home]
        if self.include_workspace:
            for a in snapshot_active_file(self.grok_home):
                cwd = a.get("cwd")
                if cwd:
                    p = Path(cwd)
                    if p.exists() and p not in paths:
                        paths.append(p)
        self._fsw = GrokFSWatcher(paths, self._emit)
        self._fsw.start()

        t = threading.Thread(target=self._poll_proc_socks, name="proc-socks", daemon=True)
        t.start()
        self._threads.append(t)

        t2 = threading.Thread(target=self._poll_traffic, name="traffic", daemon=True)
        t2.start()
        self._threads.append(t2)

        self.bus.publish_dict(
            "system",
            "monitor",
            "Glassbox live monitor started (full visibility + traffic counters)",
            {
                "grok_home": str(self.grok_home),
                "include_workspace": self.include_workspace,
                "redaction": "off",
                "traffic": True,
            },
        )

    def stop(self) -> None:
        self._stop.set()
        if self._tailer:
            self._tailer.stop()
        if self._fsw:
            self._fsw.stop()
        for t in self._threads:
            t.join(timeout=2)
        self._threads.clear()
        self.traffic.save()

    def _poll_proc_socks(self) -> None:
        try:
            snapshot_processes(self.grok_home)
        except Exception:
            pass
        time.sleep(0.2)
        while not self._stop.is_set():
            try:
                procs = [p.model_dump() for p in snapshot_processes(self.grok_home)]
                socks = [s.model_dump() for s in snapshot_sockets(self.grok_home)]
                active = snapshot_active_file(self.grok_home)
                proc_key = str(procs)
                sock_key = str(socks)
                if proc_key != self._last_procs:
                    self._last_procs = proc_key
                    self.bus.publish(
                        LiveEvent(
                            kind="process",
                            source="psutil",
                            summary=f"{len(procs)} grok-related process(es)",
                            data={"processes": procs, "active_sessions": active},
                        )
                    )
                if sock_key != self._last_socks:
                    self._last_socks = sock_key
                    remotes = [s.get("raddr") for s in socks if s.get("raddr")]
                    self.bus.publish(
                        LiveEvent(
                            kind="socket",
                            source="psutil",
                            summary=f"{len(socks)} socket(s), {len(remotes)} remote",
                            data={"sockets": socks, "remotes": remotes},
                        )
                    )
            except Exception as exc:
                self.bus.publish_dict("system", "proc-socks", f"poll error: {exc}", {"error": str(exc)})
            self._stop.wait(self.socket_poll_s)

    def _poll_traffic(self) -> None:
        # first sample establishes baseline (no delta)
        try:
            snap = self.traffic.sample()
            self.bus.publish(
                LiveEvent(
                    kind="traffic",
                    source=snap.get("source") or "traffic",
                    summary="traffic baseline sampled",
                    data=snap,
                )
            )
        except Exception as exc:
            self.bus.publish_dict("system", "traffic", f"baseline error: {exc}", {"error": str(exc)})

        while not self._stop.is_set():
            self._stop.wait(max(2.0, self.socket_poll_s))
            if self._stop.is_set():
                break
            try:
                snap = self.traffic.sample()
                totals = snap.get("totals") or {}
                deltas = snap.get("deltas") or []
                summary = (
                    f"up {totals.get('bytes_up_human', '?')} / "
                    f"down {totals.get('bytes_down_human', '?')}"
                )
                if deltas:
                    du = sum(d.get("delta_up", 0) for d in deltas)
                    dd = sum(d.get("delta_down", 0) for d in deltas)
                    summary = f"Δ up {_fmt(du)} down {_fmt(dd)} · total {summary}"
                self.bus.publish(
                    LiveEvent(
                        kind="traffic",
                        source=snap.get("source") or "traffic",
                        summary=summary,
                        data=snap,
                    )
                )
            except Exception as exc:
                self.bus.publish_dict("system", "traffic", f"sample error: {exc}", {"error": str(exc)})

    def snapshot(self) -> dict:
        return {
            "processes": [p.model_dump() for p in snapshot_processes(self.grok_home)],
            "sockets": [s.model_dump() for s in snapshot_sockets(self.grok_home)],
            "active_sessions": snapshot_active_file(self.grok_home),
            "traffic": self.traffic.snapshot(),
            "history": [e.model_dump(mode="json") for e in self.bus.history(100)],
        }


def _fmt(n: int) -> str:
    if n < 1024:
        return f"{n}B"
    if n < 1024**2:
        return f"{n/1024:.1f}KB"
    if n < 1024**3:
        return f"{n/1024**2:.1f}MB"
    return f"{n/1024**3:.2f}GB"
