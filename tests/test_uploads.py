from __future__ import annotations

import json
from pathlib import Path

from privacychecker.audit.uploads import is_repo_state_upload, scan_repo_state_uploads
from privacychecker.audit.scanner import run_audit


def test_is_repo_state_upload():
    assert is_repo_state_upload("repo_state.upload.start")
    assert is_repo_state_upload("repo_state.upload.enqueued")
    assert not is_repo_state_upload("billing: fetched credits")
    assert not is_repo_state_upload("trace.upload.decision")


def test_full_scan_fixture(tmp_path: Path):
    home = tmp_path / ".grok"
    logdir = home / "logs"
    logdir.mkdir(parents=True)
    lines = [
        {"ts": "2026-01-01T00:00:00Z", "msg": "hello"},
        {
            "ts": "2026-01-01T00:01:00Z",
            "msg": "repo_state.upload.start",
            "ctx": {"repo_path": "/tmp/proj", "phase": "before_codebase", "turn_number": 0},
        },
        {
            "ts": "2026-01-01T00:02:00Z",
            "msg": "repo_state.upload.enqueued",
            "ctx": {"repo_path": "/tmp/proj", "phase": "after_codebase"},
        },
        {"ts": "2026-01-01T00:03:00Z", "msg": "trace.upload.decision", "ctx": {}},
    ]
    (logdir / "unified.jsonl").write_text(
        "\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8"
    )

    scan = scan_repo_state_uploads(home)
    assert scan["repo_state_upload_count"] == 2
    assert scan["verdict"] == "uploads_detected"
    assert "/tmp/proj" in scan["by_repo_path"]
    assert scan["by_msg"]["repo_state.upload.start"] == 1
    assert "rg" in scan["equivalent_cli"]

    report = run_audit(home)
    titles = [f.title for f in report.findings]
    assert any("repo_state.upload" in t for t in titles)


def test_clean_log(tmp_path: Path):
    home = tmp_path / ".grok"
    (home / "logs").mkdir(parents=True)
    (home / "logs" / "unified.jsonl").write_text(
        json.dumps({"msg": "shell.turn.inference_start"}) + "\n", encoding="utf-8"
    )
    scan = scan_repo_state_uploads(home)
    assert scan["repo_state_upload_count"] == 0
    assert scan["verdict"] == "clean"
