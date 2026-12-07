"""Export ThreatBrief collections into Markdown CTI reports."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sentinel_brief.models import ThreatBrief


def render_markdown_report(briefs: list[ThreatBrief]) -> str:
    """Format a list of ThreatBriefs into an executive-ready Markdown CTI brief."""
    timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# SentinelBrief — Daily Cyber Threat Intelligence Report",
        "",
        f"**Generated:** {timestamp}  ",
        f"**Total Briefs Analyzed:** {len(briefs)}",
        "",
        "---",
        "",
    ]

    if not briefs:
        lines.append("_No threat intelligence briefs available._")
        return "\n".join(lines)

    for idx, b in enumerate(briefs, start=1):
        also = (
            f" (also reported by: {', '.join(b.also_reported_by)})"
            if b.also_reported_by
            else ""
        )
        lines.extend(
            [
                f"## {idx}. [{b.severity.value.upper()} | {b.risk_score}/100] {b.title}",
                "",
                f"- **Source:** {b.source}{also} ({b.category}) | **Published:** {b.published_at or 'N/A'}",
                f"- **URL:** {b.url}",
                f"- **Threat Actor / Malware:** {b.threat_actor_or_malware}",
                f"- **Matched Stack:** {', '.join(b.matched_watchlist) or 'None'}",
                f"- **Analysis Engine:** `{b.analysis_mode}`",
                "",
                f"**Executive Summary:** {b.summary}",
                "",
            ]
        )

        if b.mitre_techniques:
            mitre_str = ", ".join(
                f"`{t.technique_id}` {t.name} ({t.tactic})" for t in b.mitre_techniques
            )
            lines.append(f"**MITRE ATT&CK:** {mitre_str}")
            lines.append("")

        if b.iocs.total_count > 0:
            lines.append("**Extracted IOCs:**")
            if b.iocs.cves:
                lines.append(f"- CVEs: `{', '.join(b.iocs.cves)}`")
            if b.iocs.ipv4:
                lines.append(f"- IPv4: `{', '.join(b.iocs.ipv4)}`")
            if b.iocs.domains:
                lines.append(f"- Domains: `{', '.join(b.iocs.domains)}`")
            if b.iocs.sha256:
                lines.append(f"- SHA256: `{', '.join(b.iocs.sha256)}`")
            if b.iocs.md5:
                lines.append(f"- MD5: `{', '.join(b.iocs.md5)}`")
            lines.append("")

        if b.recommendations:
            lines.append("**Recommended Actions:**")
            for rec in b.recommendations:
                lines.append(f"- {rec}")
            lines.append("")

        if b.sigma_rule:
            lines.extend(
                [
                    "**Starter Sigma Detection Rule:**",
                    "```yaml",
                    b.sigma_rule,
                    "```",
                    "",
                ]
            )

        lines.extend(["---", ""])

    return "\n".join(lines)


def write_markdown_report(briefs: list[ThreatBrief], reports_dir: Path) -> Path:
    """Write a dated Markdown CTI report to disk and return its path."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    filename = f"cti_brief_{datetime.now(UTC).strftime('%Y-%m-%d')}.md"
    out_path = reports_dir / filename
    out_path.write_text(render_markdown_report(briefs), encoding="utf-8")
    return out_path
