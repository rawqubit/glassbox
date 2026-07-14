from __future__ import annotations

import json
from pathlib import Path

from privacychecker.audit.scanner import run_audit
from privacychecker.audit.sessions import extract_tool_calls_from_update
from privacychecker.report.builder import build_markdown_report


def test_extract_tool_call():
    obj = {
        "params": {
            "sessionId": "abc",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "call-1",
                "title": "read_file",
                "rawInput": {"target_file": "/tmp/x"},
                "_meta": {"x.ai/tool": {"name": "read_file", "kind": "read"}},
            },
        }
    }
    tool = extract_tool_calls_from_update(obj)
    assert tool is not None
    assert tool["title"] == "read_file"
    assert tool["rawInput"]["target_file"] == "/tmp/x"


def test_audit_missing_home(tmp_path: Path):
    missing = tmp_path / "nope"
    report = run_audit(missing)
    assert report.score >= 0
    assert any(f.category == "system" for f in report.findings)


def test_audit_fixture(tmp_path: Path):
    home = tmp_path / ".grok"
    (home / "logs").mkdir(parents=True)
    (home / "sessions" / "%2Ftmp%2Fproj" / "sess1").mkdir(parents=True)
    (home / "auth.json").write_text(
        json.dumps({"https://auth.x.ai::test": {"access_token": "secret-token-value-12345"}}),
        encoding="utf-8",
    )
    (home / "config.toml").write_text(
        '[ui]\nyolo = true\npermission_mode = "auto"\n',
        encoding="utf-8",
    )
    (home / "active_sessions.json").write_text("[]", encoding="utf-8")
    summary = {
        "info": {"id": "sess1", "cwd": "/tmp/proj"},
        "session_summary": "test",
        "num_messages": 3,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T01:00:00Z",
    }
    (home / "sessions" / "%2Ftmp%2Fproj" / "sess1" / "summary.json").write_text(
        json.dumps(summary), encoding="utf-8"
    )
    (home / "logs" / "unified.jsonl").write_text(
        json.dumps({"msg": "repo_state.upload.start", "ctx": {"x": 1}}) + "\n",
        encoding="utf-8",
    )

    report = run_audit(home, redacted=False)
    assert report.totals["sessions"] == 1
    assert any(f.category == "auth" for f in report.findings)
    assert any(f.category == "permissions" for f in report.findings)
    assert report.secrets  # full auth dump
    # secrets should contain the actual token value in aggressive mode
    blob = json.dumps(report.secrets)
    assert "secret-token-value-12345" in blob

    md = build_markdown_report(report)
    assert "Glassbox" in md
    assert "secret-token-value-12345" in md
