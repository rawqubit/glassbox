from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

# Same signal as: rg 'repo_state\.upload' ~/.grok/logs/unified.jsonl
REPO_STATE_UPLOAD_RE = re.compile(r"repo_state\.upload", re.IGNORECASE)
# Related (tracked separately, not the Twitter one-liner)
TRACE_UPLOAD_RE = re.compile(r"trace\.upload", re.IGNORECASE)
GENERIC_UPLOAD_RE = re.compile(r"\bupload\b", re.IGNORECASE)


def unified_log_path(grok_home: Path) -> Path:
    return grok_home / "logs" / "unified.jsonl"


def is_repo_state_upload(msg: str) -> bool:
    return bool(REPO_STATE_UPLOAD_RE.search(msg or ""))


def is_trace_upload(msg: str) -> bool:
    return bool(TRACE_UPLOAD_RE.search(msg or ""))


def classify_upload_msg(msg: str) -> str | None:
    """Return kind: repo_state_upload | trace_upload | other_upload | None."""
    m = msg or ""
    if is_repo_state_upload(m):
        return "repo_state_upload"
    if is_trace_upload(m):
        return "trace_upload"
    if GENERIC_UPLOAD_RE.search(m) and "upload" in m.lower():
        return "other_upload"
    return None


def iter_jsonl_objects(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield obj


def scan_repo_state_uploads(
    grok_home: Path,
    *,
    include_related: bool = True,
    max_events: int | None = None,
) -> dict[str, Any]:
    """
    Full-file scan of unified.jsonl for repo_state.upload* (Twitter check).

    Equivalent coverage to:
      rg 'repo_state\\.upload' ~/.grok/logs/unified.jsonl
    """
    log = unified_log_path(grok_home)
    events: list[dict[str, Any]] = []
    by_msg: Counter[str] = Counter()
    by_repo: Counter[str] = Counter()
    by_phase: Counter[str] = Counter()
    related: list[dict[str, Any]] = []
    related_by_msg: Counter[str] = Counter()
    first_ts: str | None = None
    last_ts: str | None = None
    total_lines_scanned = 0
    repo_state_hits = 0

    if not log.exists():
        return {
            "log_path": str(log),
            "exists": False,
            "equivalent_cli": f"rg 'repo_state\\.upload' {log}",
            "live_cli": f"tail -F {log} | rg --line-buffered 'repo_state\\.upload'",
            "repo_state_upload_count": 0,
            "by_msg": {},
            "by_repo_path": {},
            "by_phase": {},
            "events": [],
            "related_upload_count": 0,
            "related_by_msg": {},
            "related_events": [],
            "first_ts": None,
            "last_ts": None,
            "lines_scanned": 0,
            "verdict": "no_log",
            "verdict_summary": "No unified.jsonl found — cannot check uploads.",
        }

    for obj in iter_jsonl_objects(log):
        total_lines_scanned += 1
        msg = str(obj.get("msg") or "")
        kind = classify_upload_msg(msg)
        if kind is None:
            continue

        ts = obj.get("ts") or obj.get("timestamp")
        ctx = obj.get("ctx") if isinstance(obj.get("ctx"), dict) else {}
        entry = {
            "kind": kind,
            "ts": ts,
            "msg": msg,
            "pid": obj.get("pid"),
            "src": obj.get("src"),
            "lvl": obj.get("lvl"),
            "ctx": ctx,
            "repo_path": ctx.get("repo_path"),
            "phase": ctx.get("phase"),
            "turn_number": ctx.get("turn_number"),
            "max_file_bytes": ctx.get("max_file_bytes"),
            "full": obj,
        }

        if kind == "repo_state_upload":
            repo_state_hits += 1
            by_msg[msg] += 1
            if ctx.get("repo_path"):
                by_repo[str(ctx["repo_path"])] += 1
            if ctx.get("phase"):
                by_phase[str(ctx["phase"])] += 1
            if ts:
                if first_ts is None:
                    first_ts = str(ts)
                last_ts = str(ts)
            events.append(entry)
            if max_events is not None and len(events) > max_events * 2:
                # trim mid-scan to bound memory; final slice keeps newest
                events = events[-max_events:]
        elif include_related:
            related_by_msg[msg] += 1
            if len(related) < 200:
                related.append(entry)

    if max_events is not None and len(events) > max_events:
        events = events[-max_events:]

    if repo_state_hits == 0:
        verdict = "clean"
        verdict_summary = (
            "No repo_state.upload events in unified.jsonl "
            "(same check as: rg 'repo_state\\.upload' ~/.grok/logs/unified.jsonl)."
        )
    else:
        verdict = "uploads_detected"
        repos = ", ".join(list(by_repo.keys())[:5]) or "unknown paths"
        verdict_summary = (
            f"Found {repo_state_hits} repo_state.upload event(s) in full log. "
            f"Repos: {repos}."
        )

    return {
        "log_path": str(log),
        "exists": True,
        "equivalent_cli": f"rg 'repo_state\\.upload' {log}",
        "live_cli": f"tail -F {log} | rg --line-buffered 'repo_state\\.upload'",
        "repo_state_upload_count": repo_state_hits,
        "by_msg": dict(by_msg.most_common()),
        "by_repo_path": dict(by_repo.most_common()),
        "by_phase": dict(by_phase.most_common()),
        "events": events,
        "related_upload_count": sum(related_by_msg.values()),
        "related_by_msg": dict(related_by_msg.most_common()),
        "related_events": related,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "lines_scanned": total_lines_scanned,
        "log_size_bytes": log.stat().st_size if log.exists() else 0,
        "verdict": verdict,
        "verdict_summary": verdict_summary,
    }


def findings_from_upload_scan(scan: dict[str, Any]) -> list[dict[str, Any]]:
    """Lightweight finding dicts for audit integration (converted by scanner)."""
    return [scan]
