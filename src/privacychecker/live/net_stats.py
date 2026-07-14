from __future__ import annotations

import csv
import io
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable


@dataclass
class ProcNetSample:
    pid: int
    name: str
    bytes_in: int  # cumulative download (process lifetime, from OS)
    bytes_out: int  # cumulative upload


_PROC_RE = re.compile(r"^(?P<name>.+)\.(?P<pid>\d+)$")


def sample_process_net(pids: Iterable[int] | None = None) -> dict[int, ProcNetSample]:
    """
    Best-effort per-process cumulative network counters.

    macOS: nettop CSV logging mode (no root).
    Other: empty dict (extend later with Linux alternatives).
    """
    system = platform.system()
    if system == "Darwin":
        return _sample_nettop(set(pids) if pids is not None else None)
    return {}


def _sample_nettop(only_pids: set[int] | None) -> dict[int, ProcNetSample]:
    if not shutil.which("nettop"):
        return {}
    cmd = [
        "nettop",
        "-x",  # raw numbers
        "-P",  # per-process only
        "-L",
        "1",  # one CSV sample
        "-s",
        "1",
        "-n",  # no DNS
        "-J",
        "bytes_in,bytes_out",
    ]
    # -p can filter; if many pids, sampling all and filtering is simpler/faster for few
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return {}
    if proc.returncode not in (0, None) and not proc.stdout:
        return {}
    return _parse_nettop_csv(proc.stdout, only_pids)


def _parse_nettop_csv(text: str, only_pids: set[int] | None) -> dict[int, ProcNetSample]:
    """
    Format example:
      ,bytes_in,bytes_out,
      node.84840,22817,43098,
    or with time column depending on flags.
    """
    out: dict[int, ProcNetSample] = {}
    if not text.strip():
        return out
    # nettop sometimes emits a leading blank column name
    reader = csv.reader(io.StringIO(text))
    header: list[str] | None = None
    for row in reader:
        if not row or all(not c.strip() for c in row):
            continue
        cells = [c.strip() for c in row]
        # detect header
        lower = [c.lower() for c in cells]
        if "bytes_in" in lower and "bytes_out" in lower and header is None:
            header = lower
            continue
        if header is None:
            # fallback fixed layout: name.pid, bytes_in, bytes_out
            if len(cells) >= 3 and _PROC_RE.match(cells[0]):
                name_pid, bi, bo = cells[0], cells[1], cells[2]
            else:
                continue
        else:
            # find process name column — often first non-empty or index 0
            # Build dict from header when lengths match
            if len(cells) < len(header):
                # pad
                cells = cells + [""] * (len(header) - len(cells))
            rowd = {header[i]: cells[i] for i in range(len(header))}
            # process id is usually first column with empty header name
            name_pid = cells[0] if cells[0] else (cells[1] if len(cells) > 1 else "")
            # sometimes first col is time
            if not _PROC_RE.match(name_pid):
                for c in cells:
                    if _PROC_RE.match(c):
                        name_pid = c
                        break
            bi = rowd.get("bytes_in", "0")
            bo = rowd.get("bytes_out", "0")
        m = _PROC_RE.match(name_pid)
        if not m:
            continue
        try:
            pid = int(m.group("pid"))
            bytes_in = int(float(bi or 0))
            bytes_out = int(float(bo or 0))
        except ValueError:
            continue
        if only_pids is not None and pid not in only_pids:
            continue
        out[pid] = ProcNetSample(
            pid=pid,
            name=m.group("name"),
            bytes_in=bytes_in,
            bytes_out=bytes_out,
        )
    return out
