from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from privacychecker.audit.scorer import apply_score, default_recommendations
from privacychecker.audit.secrets import extract_auth_secrets, redact_value, scan_path_for_secrets
from privacychecker.audit.sessions import list_sessions
from privacychecker.audit.uploads import scan_repo_state_uploads
from privacychecker.models import AuditReport, Finding, InventoryItem, RiskLevel


INTERESTING_NAMES = {
    "auth.json",
    "config.toml",
    "active_sessions.json",
    "session_search.sqlite",
    "models_cache.json",
    "prompt_history.jsonl",
    "chat_history.jsonl",
    "updates.jsonl",
    "events.jsonl",
    "unified.jsonl",
    "system_prompt.txt",
    "prompt_context.json",
}


def _fid(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:8]}"


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal TOML-ish parser for config display (no external dep)."""
    root: dict[str, Any] = {}
    section: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            section = [p for p in name.replace('"', "").split(".") if p]
            cur = root
            for p in section:
                cur = cur.setdefault(p, {})
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if val.startswith('"') and val.endswith('"'):
            parsed: Any = val[1:-1]
        elif val.lower() in ("true", "false"):
            parsed = val.lower() == "true"
        else:
            try:
                parsed = int(val)
            except ValueError:
                try:
                    parsed = float(val)
                except ValueError:
                    parsed = val
        cur = root
        for p in section:
            if not isinstance(cur.get(p), dict):
                cur[p] = {}
            cur = cur[p]
        cur[key] = parsed
    return root


def inventory_grok_home(grok_home: Path, max_items: int = 500) -> list[InventoryItem]:
    items: list[InventoryItem] = []
    if not grok_home.exists():
        return items
    for path in sorted(grok_home.rglob("*")):
        if not path.is_file():
            continue
        # skip huge binary noise partially — still list if interesting
        name = path.name
        try:
            st = path.stat()
        except OSError:
            continue
        rel = str(path.relative_to(grok_home))
        interesting = name in INTERESTING_NAMES or any(
            x in rel for x in ("sessions/", "logs/", "auth", "terminal/", "upload")
        )
        if not interesting and st.st_size < 1024:
            continue
        items.append(
            InventoryItem(
                path=str(path),
                kind="file",
                size_bytes=st.st_size,
                mtime=st.st_mtime,
                note="interesting" if interesting else None,
            )
        )
        if len(items) >= max_items:
            break
    items.sort(key=lambda i: i.size_bytes, reverse=True)
    return items


def _scan_logs_for_upload_signals(grok_home: Path) -> list[Finding]:
    """Full-log repo_state.upload check (Twitter one-liner coverage) + light auth/inference stats."""
    findings: list[Finding] = []
    log = grok_home / "logs" / "unified.jsonl"

    # --- Full file: repo_state.upload (same as rg 'repo_state\.upload' ...) ---
    scan = scan_repo_state_uploads(grok_home, include_related=True, max_events=100)
    count = int(scan.get("repo_state_upload_count") or 0)
    if count > 0:
        findings.append(
            Finding(
                id=_fid("repo-upload"),
                category="uploads",
                severity=RiskLevel.critical,
                title=f"repo_state.upload detected ({count} event(s))",
                summary=str(scan.get("verdict_summary")),
                path=str(log),
                evidence={
                    "check": "full_log_repo_state_upload",
                    "equivalent_cli": scan.get("equivalent_cli"),
                    "live_cli": scan.get("live_cli"),
                    "count": count,
                    "by_msg": scan.get("by_msg"),
                    "by_repo_path": scan.get("by_repo_path"),
                    "by_phase": scan.get("by_phase"),
                    "first_ts": scan.get("first_ts"),
                    "last_ts": scan.get("last_ts"),
                    "lines_scanned": scan.get("lines_scanned"),
                    "events_sample": (scan.get("events") or [])[-25:],
                    "related_upload_count": scan.get("related_upload_count"),
                    "related_by_msg": scan.get("related_by_msg"),
                },
                recommendation=(
                    "Grok logged codebase/repo_state upload activity. "
                    "Review by_repo_path and events_sample; disable repo upload in Grok settings if unwanted."
                ),
            )
        )
    elif scan.get("exists"):
        findings.append(
            Finding(
                id=_fid("repo-upload-clean"),
                category="uploads",
                severity=RiskLevel.info,
                title="No repo_state.upload events in full log",
                summary=str(scan.get("verdict_summary")),
                path=str(log),
                evidence={
                    "check": "full_log_repo_state_upload",
                    "equivalent_cli": scan.get("equivalent_cli"),
                    "lines_scanned": scan.get("lines_scanned"),
                    "related_upload_count": scan.get("related_upload_count"),
                    "related_by_msg": scan.get("related_by_msg"),
                },
            )
        )

    # --- Recent window: auth + inference (unchanged intent) ---
    auth_msgs = 0
    inference = 0
    if log.exists():
        try:
            with log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 1_500_000))
                if size > 1_500_000:
                    f.readline()
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    msg = str(obj.get("msg") or "")
                    low = msg.lower()
                    if "auth" in low:
                        auth_msgs += 1
                    if "inference" in low:
                        inference += 1
        except OSError:
            pass

    if inference:
        findings.append(
            Finding(
                id=_fid("infer"),
                category="network",
                severity=RiskLevel.medium,
                title="Inference activity logged",
                summary=f"{inference} inference-related log lines in recent unified.jsonl window.",
                path=str(log),
                evidence={"inference_lines": inference},
            )
        )
    if auth_msgs:
        findings.append(
            Finding(
                id=_fid("authlog"),
                category="auth",
                severity=RiskLevel.low,
                title="Auth activity in logs",
                summary=f"{auth_msgs} auth-related log lines in recent window.",
                path=str(log),
            )
        )
    return findings


def run_audit(grok_home: Path, redacted: bool = False) -> AuditReport:
    grok_home = grok_home.resolve()
    findings: list[Finding] = []
    secrets = extract_auth_secrets(grok_home)

    if not grok_home.exists():
        findings.append(
            Finding(
                id=_fid("missing"),
                category="system",
                severity=RiskLevel.critical,
                title="Grok home not found",
                summary=f"No directory at {grok_home}",
                path=str(grok_home),
            )
        )
        report = AuditReport(grok_home=str(grok_home), findings=findings, redacted=redacted)
        return apply_score(report)

    # Auth
    auth = grok_home / "auth.json"
    if auth.exists():
        mode = auth.stat().st_mode & 0o777
        sev = RiskLevel.critical if mode & 0o077 else RiskLevel.high
        findings.append(
            Finding(
                id=_fid("auth"),
                category="auth",
                severity=sev,
                title="Local auth credentials present",
                summary=f"auth.json exists ({auth.stat().st_size} bytes), mode {oct(mode)}. Full value included in secrets panel.",
                path=str(auth),
                evidence=secrets[0] if secrets else None,
                recommendation="Keep permissions 600; never commit or sync this file.",
            )
        )
        if mode & 0o077:
            findings.append(
                Finding(
                    id=_fid("authperm"),
                    category="auth",
                    severity=RiskLevel.critical,
                    title="auth.json is group/world readable",
                    summary=f"File mode {oct(mode)} allows other users to read tokens.",
                    path=str(auth),
                    recommendation="chmod 600 ~/.grok/auth.json",
                )
            )

    # Config
    config_snapshot: dict[str, Any] = {}
    cfg = grok_home / "config.toml"
    if cfg.exists():
        text = cfg.read_text(encoding="utf-8", errors="replace")
        config_snapshot = _parse_simple_toml(text)
        findings.append(
            Finding(
                id=_fid("cfg"),
                category="config",
                severity=RiskLevel.info,
                title="config.toml present",
                summary="Full config snapshot captured.",
                path=str(cfg),
                evidence=config_snapshot,
            )
        )
        ui = config_snapshot.get("ui") or {}
        if ui.get("yolo") is True:
            findings.append(
                Finding(
                    id=_fid("yolo"),
                    category="permissions",
                    severity=RiskLevel.high,
                    title="YOLO mode enabled",
                    summary="ui.yolo = true — Grok may skip confirmations.",
                    path=str(cfg),
                    evidence={"ui": ui},
                )
            )
        perm = ui.get("permission_mode")
        if perm in ("auto", "yolo", "full_auto"):
            findings.append(
                Finding(
                    id=_fid("perm"),
                    category="permissions",
                    severity=RiskLevel.medium,
                    title=f"Permission mode: {perm}",
                    summary=f"permission_mode is '{perm}' — broader autonomous tool use.",
                    path=str(cfg),
                    evidence={"permission_mode": perm},
                )
            )

    sessions = list_sessions(grok_home)
    total_session_bytes = sum(s.size_bytes or 0 for s in sessions)
    if sessions:
        findings.append(
            Finding(
                id=_fid("sess"),
                category="sessions",
                severity=RiskLevel.medium if total_session_bytes > 5_000_000 else RiskLevel.low,
                title=f"{len(sessions)} session(s) on disk",
                summary=f"Sessions store prompts, tool I/O, terminal logs. Total ~{total_session_bytes:,} bytes.",
                evidence={
                    "count": len(sessions),
                    "total_bytes": total_session_bytes,
                    "sessions": [s.model_dump() for s in sessions[:50]],
                },
            )
        )
    active = [s for s in sessions if s.pid]
    if active:
        findings.append(
            Finding(
                id=_fid("active"),
                category="sessions",
                severity=RiskLevel.info,
                title=f"{len(active)} active session(s)",
                summary="Grok currently has open sessions (see PIDs).",
                evidence=[s.model_dump() for s in active],
            )
        )

    # Secrets in session files (sample largest interesting files)
    inv = inventory_grok_home(grok_home)
    secret_hits: list[dict[str, Any]] = list(secrets)
    scanned = 0
    for item in inv:
        p = Path(item.path)
        if p.suffix in {".json", ".jsonl", ".txt", ".toml", ".log", ".md"} or p.name in INTERESTING_NAMES:
            if p.name == "auth.json":
                continue  # already full-dumped
            hits = scan_path_for_secrets(p, max_bytes=500_000)
            secret_hits.extend(hits)
            scanned += 1
            if scanned >= 80:
                break
    if secret_hits:
        findings.append(
            Finding(
                id=_fid("sec"),
                category="secrets",
                severity=RiskLevel.high,
                title=f"{len(secret_hits)} secret/credential surface hit(s)",
                summary="Token-like material found in local Grok files (full matches included).",
                evidence={"count": len(secret_hits), "hits": secret_hits[:100]},
            )
        )

    # Terminal logs = command output retention
    term_logs = list((grok_home / "sessions").rglob("terminal/*.log")) if (grok_home / "sessions").exists() else []
    # rglob pattern may not work that way - use filter
    term_logs = []
    sessions_root = grok_home / "sessions"
    if sessions_root.exists():
        for p in sessions_root.rglob("*.log"):
            if "terminal" in p.parts:
                term_logs.append(p)
    if term_logs:
        findings.append(
            Finding(
                id=_fid("term"),
                category="sessions",
                severity=RiskLevel.medium,
                title=f"{len(term_logs)} terminal capture log(s)",
                summary="Shell tool output is persisted under session terminal/ dirs.",
                evidence={"paths": [str(p) for p in term_logs[:40]], "count": len(term_logs)},
            )
        )

    findings.extend(_scan_logs_for_upload_signals(grok_home))

    # Search index
    sqlite = grok_home / "sessions" / "session_search.sqlite"
    if sqlite.exists():
        findings.append(
            Finding(
                id=_fid("idx"),
                category="sessions",
                severity=RiskLevel.low,
                title="Session search index present",
                summary=f"session_search.sqlite is {sqlite.stat().st_size:,} bytes — conversation content is indexed locally.",
                path=str(sqlite),
                evidence={"size_bytes": sqlite.stat().st_size},
            )
        )

    totals = {
        "sessions": len(sessions),
        "active_sessions": len(active),
        "inventory_files": len(inv),
        "secret_hits": len(secret_hits),
        "terminal_logs": len(term_logs),
        "session_bytes": total_session_bytes,
        "grok_home_exists": True,
    }

    report = AuditReport(
        grok_home=str(grok_home),
        findings=findings,
        sessions=sessions,
        inventory=inv,
        secrets=secret_hits,
        config_snapshot=config_snapshot,
        totals=totals,
        redacted=redacted,
    )
    report.recommendations = default_recommendations(report)
    apply_score(report)

    if redacted:
        report = AuditReport.model_validate(redact_value(report.model_dump(mode="json")))
        report.redacted = True
    return report
