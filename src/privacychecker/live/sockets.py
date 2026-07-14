from __future__ import annotations

from pathlib import Path

import psutil

from privacychecker.live.process import grok_pids
from privacychecker.models import SocketInfo


def snapshot_sockets(grok_home: Path) -> list[SocketInfo]:
    results: list[SocketInfo] = []
    for pid in grok_pids(grok_home):
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            for c in proc.net_connections(kind="inet"):
                laddr = None
                raddr = None
                if c.laddr:
                    laddr = f"{c.laddr.ip}:{c.laddr.port}"
                if c.raddr:
                    raddr = f"{c.raddr.ip}:{c.raddr.port}"
                results.append(
                    SocketInfo(
                        pid=pid,
                        process=name,
                        family=str(c.family).replace("AddressFamily.", ""),
                        type=str(c.type).replace("SocketKind.", ""),
                        laddr=laddr,
                        raddr=raddr,
                        status=c.status,
                    )
                )
        except (psutil.Error, OSError, AttributeError):
            # fall back to connections() on older psutil
            try:
                proc = psutil.Process(pid)
                name = proc.name()
                for c in proc.connections(kind="inet"):
                    laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None
                    raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None
                    results.append(
                        SocketInfo(
                            pid=pid,
                            process=name,
                            family=str(c.family),
                            type=str(c.type),
                            laddr=laddr,
                            raddr=raddr,
                            status=c.status,
                        )
                    )
            except Exception:
                continue
    return results
