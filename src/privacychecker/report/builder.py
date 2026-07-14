from __future__ import annotations

import json

from privacychecker.brand import NAME, TAGLINE
from privacychecker.models import AuditReport


def build_markdown_report(report: AuditReport) -> str:
    lines: list[str] = []
    lines.append(f"# {NAME}")
    lines.append("")
    lines.append(f"**{TAGLINE}**")
    lines.append("")
    lines.append(f"- **Generated:** {report.generated_at.isoformat()}")
    lines.append(f"- **Grok home:** `{report.grok_home}`")
    lines.append(f"- **Exposure score:** {report.score}/100 ({report.score_label})")
    lines.append(f"- **Visibility:** {'redacted' if report.redacted else 'full'}")
    lines.append("")
    lines.append("## Totals")
    lines.append("```json")
    lines.append(json.dumps(report.totals, indent=2, default=str))
    lines.append("```")
    lines.append("")
    lines.append("## Findings")
    for f in report.findings:
        lines.append(f"### [{f.severity.value.upper()}] {f.title}")
        lines.append("")
        lines.append(f"- **Category:** {f.category}")
        lines.append(f"- **ID:** `{f.id}`")
        if f.path:
            lines.append(f"- **Path:** `{f.path}`")
        lines.append(f"- **Summary:** {f.summary}")
        if f.recommendation:
            lines.append(f"- **Recommendation:** {f.recommendation}")
        if f.evidence is not None:
            lines.append("")
            lines.append("<details><summary>Evidence (full)</summary>")
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(f.evidence, indent=2, default=str)[:200_000])
            lines.append("```")
            lines.append("")
            lines.append("</details>")
        lines.append("")
    lines.append("## Sessions")
    for s in report.sessions:
        lines.append(
            f"- `{s.session_id}` cwd=`{s.cwd}` pid={s.pid} msgs={s.num_messages} "
            f"size={s.size_bytes} summary={s.summary!r}"
        )
    lines.append("")
    lines.append("## Secrets / credentials (complete)")
    lines.append("```json")
    lines.append(json.dumps(report.secrets, indent=2, default=str)[:300_000])
    lines.append("```")
    lines.append("")
    lines.append("## Config snapshot")
    lines.append("```json")
    lines.append(json.dumps(report.config_snapshot, indent=2, default=str))
    lines.append("```")
    lines.append("")
    lines.append("## Inventory (largest / interesting files)")
    for item in report.inventory[:80]:
        lines.append(f"- `{item.path}` ({item.size_bytes:,} bytes)")
    lines.append("")
    lines.append("## Recommendations")
    for r in report.recommendations:
        lines.append(f"- {r}")
    lines.append("")
    lines.append("---")
    lines.append(f"*{NAME} · offline · full visibility by default · never phones home*")
    lines.append("")
    return "\n".join(lines)
