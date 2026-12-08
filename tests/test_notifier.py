"""Unit tests for universal SMTP Critical threat email alerting."""

from pathlib import Path

from sentinel_brief.config import load_settings
from sentinel_brief.models import ExtractedIOCs, RawArticle, Severity, ThreatBrief, ThreatCategory
from sentinel_brief.notifier import (
    build_critical_email,
    filter_critical_briefs,
    send_critical_alert,
)
from sentinel_brief.pipeline import run_pipeline


def _sample_brief(article_id: str, severity: Severity, score: int) -> ThreatBrief:
    return ThreatBrief(
        article_id=article_id,
        title=f"Critical Advisory {article_id} <script>alert(1)</script>",
        url="https://example.com/advisory",
        source="CISA KEV",
        category="kev",
        threat_category=ThreatCategory.BYPASS,
        published_at="2026-12-08",
        severity=severity,
        risk_score=score,
        summary="Active exploitation detected.",
        recommendations=["Patch immediately."],
        iocs=ExtractedIOCs(cves=["CVE-2026-12924"]),
    )


def test_filter_and_build_critical_email_escapes_html():
    briefs = [
        _sample_brief("low-1", Severity.LOW, 25),
        _sample_brief("crit-1", Severity.CRITICAL, 92),
    ]
    critical = filter_critical_briefs(briefs)
    assert [b.article_id for b in critical] == ["crit-1"]

    msg = build_critical_email(critical, sender="bot@example.com", recipients=["sec@example.com"])
    assert "[SentinelBrief CRITICAL]" in msg["Subject"]
    html_part = msg.get_body(preferencelist=("html",)).get_content()
    assert "<script>" not in html_part
    assert "&lt;script&gt;" in html_part
    assert "CVE-2026-12924" in html_part


def test_send_critical_alert_starttls_and_ssl(monkeypatch, tmp_path):
    settings = load_settings(Path(__file__).resolve().parents[1])
    settings.smtp_host = "smtp.office365.com"
    settings.smtp_port = 587
    settings.smtp_user = "analyst@outlook.com"
    settings.smtp_password = "app-password"
    settings.alert_email_to = "soc@example.com"

    events = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=20):
            events.append(("init", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            events.append(("ehlo",))

        def starttls(self):
            events.append(("starttls",))

        def login(self, user, pwd):
            events.append(("login", user))

        def send_message(self, msg):
            events.append(("send", msg["To"]))

    monkeypatch.setattr("sentinel_brief.notifier.smtplib.SMTP", FakeSMTP)
    sent, status = send_critical_alert([_sample_brief("c1", Severity.CRITICAL, 88)], settings)
    assert sent == 1
    assert "Sent Critical alert" in status
    assert ("starttls",) in events
    assert ("login", "analyst@outlook.com") in events
    assert ("send", "soc@example.com") in events

    # Test SSL mode (port 465)
    ssl_events = []

    class FakeSMTPSSL(FakeSMTP):
        def __init__(self, host, port, timeout=20):
            ssl_events.append(("ssl_init", host, port))

        def login(self, user, pwd):
            ssl_events.append(("ssl_login", user))

        def send_message(self, msg):
            ssl_events.append(("ssl_send", msg["To"]))

    monkeypatch.setattr("sentinel_brief.notifier.smtplib.SMTP_SSL", FakeSMTPSSL)
    settings.smtp_host = "smtp.gmail.com"
    settings.smtp_port = 465
    sent_ssl, _ = send_critical_alert([_sample_brief("c2", Severity.CRITICAL, 91)], settings)
    assert sent_ssl == 1
    assert ("ssl_init", "smtp.gmail.com", 465) in ssl_events


def test_pipeline_notify_only_emails_newly_analyzed_criticals(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    settings = load_settings(root)
    settings.db_path = tmp_path / "notify.db"
    settings.reports_dir = tmp_path / "reports"
    settings.gemini_api_key = ""
    settings.smtp_host = "smtp.gmail.com"
    settings.smtp_port = 587
    settings.smtp_user = "user@gmail.com"
    settings.smtp_password = "pw"
    settings.alert_email_to = "user@gmail.com"

    sent_batches = []
    monkeypatch.setattr(
        "sentinel_brief.pipeline.send_critical_alert",
        lambda briefs, s: (sent_batches.append(len(briefs)) or len(briefs), "mocked"),
    )

    articles = [
        RawArticle(
            article_id="kev-crit-1",
            title="[CISA KEV] CVE-2026-99999: Fortinet FortiOS Zero-Day RCE",
            url="https://nvd.nist.gov/vuln/detail/CVE-2026-99999",
            source="CISA KEV",
            category="kev",
            content="Actively exploited remote code execution on Fortinet.",
        )
    ]
    monkeypatch.setattr(
        "sentinel_brief.pipeline.ingest_sources",
        lambda settings, per_feed_limit, use_demo: (articles, []),
    )

    res1 = run_pipeline(settings=settings, prefer_ai=False, notify=True)
    assert res1.newly_analyzed == 1
    assert sent_batches == [1]

    # Second run skips existing article, so new_briefs is empty
    res2 = run_pipeline(settings=settings, prefer_ai=False, notify=True)
    assert res2.newly_analyzed == 0
    assert sent_batches == [1, 0]
