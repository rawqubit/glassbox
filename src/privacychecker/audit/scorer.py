from __future__ import annotations

from privacychecker.models import AuditReport, Finding, RiskLevel


def _score_from_findings(findings: list[Finding]) -> tuple[int, str]:
    weights = {
        RiskLevel.info: 1,
        RiskLevel.low: 4,
        RiskLevel.medium: 10,
        RiskLevel.high: 20,
        RiskLevel.critical: 35,
    }
    raw = sum(weights.get(f.severity, 5) for f in findings)
    # map to 0-100 exposure surface
    score = min(100, raw)
    if score >= 80:
        label = "critical exposure surface"
    elif score >= 55:
        label = "high activity / sensitive local store"
    elif score >= 30:
        label = "moderate privacy surface"
    elif score >= 10:
        label = "low-moderate surface"
    else:
        label = "minimal surface"
    return score, label


def apply_score(report: AuditReport) -> AuditReport:
    score, label = _score_from_findings(report.findings)
    report.score = score
    report.score_label = label
    return report


def default_recommendations(report: AuditReport) -> list[str]:
    recs: list[str] = []
    if any(f.category == "auth" for f in report.findings):
        recs.append("auth.json holds live credentials — treat ~/.grok like a password store; never sync it to cloud drives.")
    if any(f.category == "sessions" for f in report.findings):
        recs.append("Session transcripts store prompts, tool args, and terminal output — delete old sessions you no longer need.")
    if any(f.category == "uploads" for f in report.findings):
        recs.append("Logs show upload/trace activity — review what repo_state and traces send to xAI.")
    if any(f.category == "permissions" for f in report.findings):
        recs.append("Permission mode is permissive (auto/yolo) — tighten config.toml if you want fewer autonomous actions.")
    if not recs:
        recs.append("Continue monitoring with `glassbox serve` while using Grok.")
    recs.append("Glassbox runs fully offline and never phones home.")
    return recs
