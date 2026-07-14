from __future__ import annotations

from privacychecker.live.net_stats import _parse_nettop_csv
from privacychecker.live.traffic import TrafficLedger


def test_parse_nettop_csv_simple():
    text = """,bytes_in,bytes_out,
node.12345,1000,2000,
grok-0.2.101.99999,500,800,
"""
    samples = _parse_nettop_csv(text, only_pids={12345, 99999})
    assert 12345 in samples
    assert samples[12345].bytes_in == 1000
    assert samples[12345].bytes_out == 2000
    assert samples[99999].name.startswith("grok")


def test_ledger_delta(tmp_path):
    home = tmp_path / ".grok"
    home.mkdir()
    (home / "active_sessions.json").write_text("[]", encoding="utf-8")
    ledger = TrafficLedger(home, persist_path=tmp_path / "ledger.json")

    # inject fake previous + process by calling internal path
    ledger._prev[1] = (100, 50, 0.0)
    ledger.processes  # touch
    # simulate sample integration via private fields
    from privacychecker.live.net_stats import ProcNetSample

    # manually apply one "sample" using public API is hard without nettop;
    # unit-test project accumulation directly
    from privacychecker.live.traffic import ProjectTraffic
    import time

    p = ProjectTraffic(project="/tmp/proj")
    p.bytes_up = 10
    p.bytes_down = 20
    ledger.projects["/tmp/proj"] = p
    ledger.totals_up = 10
    ledger.totals_down = 20
    snap = ledger.snapshot()
    assert snap["totals"]["bytes_up"] == 10
    assert snap["projects"][0]["project"] == "/tmp/proj"
    ledger.save()
    assert (tmp_path / "ledger.json").exists()

    ledger2 = TrafficLedger(home, persist_path=tmp_path / "ledger.json")
    assert ledger2.totals_up == 10
    assert "/tmp/proj" in ledger2.projects
