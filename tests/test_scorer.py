"""Unit tests for risk scoring and watchlist matching."""

from pathlib import Path

from sentinel_brief.config import load_settings
from sentinel_brief.models import ExtractedIOCs, RawArticle, Severity, ThreatCategory
from sentinel_brief.scorer import classify_threat_category, score_article


def test_kev_and_watchlist_match_produces_critical_score():
    settings = load_settings(Path(__file__).resolve().parents[1])
    article = RawArticle(
        article_id="kev-1",
        title="[CISA KEV] CVE-2025-24472: Fortinet FortiOS Authentication Bypass",
        url="https://nvd.nist.gov/vuln/detail/CVE-2025-24472",
        source="CISA KEV",
        category="kev",
        content="Actively exploited remote code execution and authentication bypass on Fortinet.",
    )
    iocs = ExtractedIOCs(cves=["CVE-2025-24472"], ipv4=["198.51.100.44"])
    score, severity, matched = score_article(article, iocs, settings)

    assert score >= 80
    assert severity == Severity.CRITICAL
    assert "fortinet" in matched


def test_low_signal_news_scores_low_or_medium():
    settings = load_settings(Path(__file__).resolve().parents[1])
    article = RawArticle(
        article_id="news-1",
        title="Security Conference Announces Annual Call for Papers",
        url="https://example.com/cfp",
        source="Blog",
        category="news",
        content="Submissions are open for next spring's cybersecurity community summit.",
    )
    score, severity, matched = score_article(article, ExtractedIOCs(), settings)

    assert score < 40
    assert severity == Severity.LOW
    assert matched == []


def test_classify_threat_category_separates_ransomware_bypass_and_exposure():
    assert (
        classify_threat_category("LockBit ransomware targets Active Directory")
        == ThreatCategory.RANSOMWARE
    )
    assert (
        classify_threat_category(
            "Fortinet FortiOS Incorrect Authorization and Authentication Bypass. Known ransomware campaign use: Unknown."
        )
        == ThreatCategory.BYPASS
    )
    assert (
        classify_threat_category(
            "Info-stealer campaign exfiltrates cloud credentials and causes data exposure"
        )
        == ThreatCategory.DATA_EXPOSURE
    )
    assert (
        classify_threat_category(
            "OpenSSL Remote Code Execution buffer overflow flaw"
        )
        == ThreatCategory.RCE_EXPLOIT
    )
    assert (
        classify_threat_category(
            "Spearphishing campaign uses fake Microsoft 365 login lures"
        )
        == ThreatCategory.PHISHING
    )
    assert (
        classify_threat_category(
            "Prompt injection vulnerability discovered in enterprise LLM AI agent"
        )
        == ThreatCategory.AI_SECURITY
    )
