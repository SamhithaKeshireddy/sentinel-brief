"""Universal SMTP email alerting for Critical threat intelligence briefs."""

from __future__ import annotations

import html
import logging
import smtplib
from email.message import EmailMessage

from sentinel_brief.config import Settings
from sentinel_brief.models import Severity, ThreatBrief

logger = logging.getLogger(__name__)


def filter_critical_briefs(briefs: list[ThreatBrief]) -> list[ThreatBrief]:
    """Return only Critical-severity briefs sorted by descending risk score."""
    critical = [b for b in briefs if b.severity == Severity.CRITICAL]
    return sorted(critical, key=lambda b: b.risk_score, reverse=True)


def build_critical_email(
    briefs: list[ThreatBrief],
    sender: str,
    recipients: list[str],
) -> EmailMessage:
    """Build a multipart plain-text and HTML email for Critical threats."""
    msg = EmailMessage()
    top_title = briefs[0].title[:65] if briefs else "Threat Alert"
    msg["Subject"] = (
        f"[SentinelBrief CRITICAL] {len(briefs)} Critical Threat(s) — {top_title}"
    )
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)

    text_lines = [
        f"SentinelBrief detected {len(briefs)} Critical threat(s):",
        "",
    ]
    html_cards: list[str] = []

    for idx, b in enumerate(briefs, start=1):
        cat = b.threat_category.value if b.threat_category else "General Advisory"
        cves = ", ".join(b.iocs.cves[:5]) or "None"
        recs = "; ".join(b.recommendations[:3]) or "Review advisory."
        text_lines.extend(
            [
                f"{idx}. [{b.risk_score}/100 | {cat}] {b.title}",
                f"   Source: {b.source} | CVEs: {cves}",
                f"   Summary: {b.summary}",
                f"   Action: {recs}",
                f"   URL: {b.url}",
                "",
            ]
        )

        html_cards.append(
            f"""
            <div style="border:1px solid #e2e8f0;border-left:4px solid #dc2626;border-radius:8px;padding:12px 14px;margin-bottom:12px;background:#ffffff;">
              <div style="font-size:12px;color:#b91c1c;font-weight:700;text-transform:uppercase;margin-bottom:4px;">
                CRITICAL &middot; {b.risk_score}/100 &middot; {html.escape(cat)}
              </div>
              <div style="font-size:15px;font-weight:700;color:#0f172a;margin-bottom:6px;">
                {html.escape(b.title)}
              </div>
              <div style="font-size:12px;color:#475569;margin-bottom:6px;">
                <strong>Source:</strong> {html.escape(b.source)} &nbsp;|&nbsp;
                <strong>CVEs:</strong> {html.escape(cves)}
              </div>
              <p style="font-size:13px;color:#1e293b;margin:0 0 8px 0;">{html.escape(b.summary)}</p>
              <div style="font-size:12px;color:#334155;margin-bottom:8px;">
                <strong>Recommended Action:</strong> {html.escape(recs)}
              </div>
              <a href="{html.escape(b.url)}" style="font-size:12px;color:#0284c7;font-weight:600;text-decoration:none;">
                Open Source Advisory &rarr;
              </a>
            </div>
            """
        )

    msg.set_content("\n".join(text_lines))
    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;padding:16px;color:#0f172a;">
  <h2 style="margin:0 0 6px 0;color:#0f172a;">SentinelBrief Critical Threat Alert</h2>
  <p style="margin:0 0 14px 0;font-size:13px;color:#475569;">
    {len(briefs)} Critical-severity threat(s) matched your intelligence rules.
  </p>
  {"".join(html_cards)}
</body>
</html>
"""
    msg.add_alternative(html_body, subtype="html")
    return msg


def is_smtp_configured(settings: Settings) -> bool:
    """Return True when minimum SMTP host and recipient settings are present."""
    return bool(settings.smtp_host and settings.alert_email_to)


def send_critical_alert(
    briefs: list[ThreatBrief],
    settings: Settings,
) -> tuple[int, str]:
    """Send an SMTP email alert for Critical briefs using Gmail, Outlook, or custom SMTP."""
    critical = filter_critical_briefs(briefs)
    if not critical:
        return 0, "No Critical threats to notify."

    if not is_smtp_configured(settings):
        return (
            0,
            "SMTP not configured. Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and ALERT_EMAIL_TO in .env.",
        )

    recipients = [r.strip() for r in settings.alert_email_to.split(",") if r.strip()]
    sender = settings.alert_email_from or settings.smtp_user or recipients[0]
    msg = build_critical_email(critical, sender=sender, recipients=recipients)

    use_ssl = settings.smtp_use_ssl or settings.smtp_port == 465
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20) as server:
                if settings.smtp_user and settings.smtp_password:
                    server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                if settings.smtp_user and settings.smtp_password:
                    server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        return len(critical), f"Sent Critical alert ({len(critical)} item(s)) to {', '.join(recipients)}."
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning("Failed to send Critical email alert: %s", exc)
        return 0, f"Email alert failed: {exc}"
