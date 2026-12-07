"""Unit tests for URL normalization and cross-source story deduplication."""

from pathlib import Path

from sentinel_brief.config import load_settings
from sentinel_brief.dedup import find_duplicate_brief, normalize_url
from sentinel_brief.models import ExtractedIOCs, RawArticle, Severity, ThreatBrief
from sentinel_brief.pipeline import run_pipeline


def test_normalize_url_strips_tracking_params_and_trailing_slash():
    u1 = "https://Example.COM/news/fortinet/?utm_source=rss&utm_medium=feed&fbclid=123#top"
    u2 = "https://example.com/news/fortinet"
    assert normalize_url(u1) == normalize_url(u2)


def test_find_duplicate_brief_matches_same_cve_across_outlets():
    existing = ThreatBrief(
        article_id="id-1",
        title="Fortinet Patches Critical FortiOS Auth Bypass (CVE-2025-24472)",
        url="https://thehackernews.com/fortinet",
        source="The Hacker News",
        category="news",
        published_at="2026-12-07T08:00:00Z",
        severity=Severity.HIGH,
        risk_score=75,
        summary="FortiOS auth bypass.",
        iocs=ExtractedIOCs(cves=["CVE-2025-24472"]),
    )
    incoming = RawArticle(
        article_id="id-2",
        title="CISA Warns of Active CVE-2025-24472 Exploitation on FortiGate",
        url="https://bleepingcomputer.com/fortigate",
        source="BleepingComputer",
        category="news",
        content="Attackers exploit CVE-2025-24472 in the wild.",
    )
    dup = find_duplicate_brief(incoming, [existing])
    assert dup is not None
    assert dup.article_id == "id-1"


def test_find_duplicate_brief_matches_similar_headlines_without_cve():
    existing = ThreatBrief(
        article_id="id-10",
        title="PyPI Supply Chain Campaign Drops Info-Stealer via Typosquatted Packages",
        url="https://krebsonsecurity.com/pypi",
        source="Krebs on Security",
        category="research",
        published_at="2026-12-06T14:00:00Z",
        severity=Severity.MEDIUM,
        risk_score=55,
        summary="Malicious PyPI packages steal cloud keys.",
    )
    incoming = RawArticle(
        article_id="id-11",
        title="Malicious PyPI Typosquatted Packages Drop Info-Stealer in Supply Chain Campaign",
        url="https://bleepingcomputer.com/pypi-stealer",
        source="BleepingComputer",
        category="news",
        content="Fourteen malicious Python packages uncovered.",
    )
    dup = find_duplicate_brief(incoming, [existing])
    assert dup is not None
    assert dup.article_id == "id-10"


def test_pipeline_merges_cross_source_duplicates(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    settings = load_settings(root)
    settings.db_path = tmp_path / "dedup.db"
    settings.reports_dir = tmp_path / "reports"
    settings.gemini_api_key = ""

    articles = [
        RawArticle(
            article_id="a1",
            title="Critical Fortinet FortiOS Bypass CVE-2025-24472 Exploited",
            url="https://source-a.example/forti",
            source="Source A",
            category="news",
            content="Fortinet CVE-2025-24472 active exploitation.",
        ),
        RawArticle(
            article_id="a2",
            title="Active Exploitation Observed for CVE-2025-24472 in FortiOS",
            url="https://source-b.example/forti",
            source="Source B",
            category="news",
            content="Defenders must patch Fortinet CVE-2025-24472.",
        ),
    ]
    monkeypatch.setattr(
        "sentinel_brief.pipeline.ingest_sources",
        lambda settings, per_feed_limit, use_demo: (articles, []),
    )

    res = run_pipeline(settings=settings, prefer_ai=False)
    assert res.fetched == 2
    assert res.newly_analyzed == 1
    assert res.merged_duplicates == 1
    assert len(res.briefs) == 1
    assert res.briefs[0].also_reported_by == ["Source B"]
