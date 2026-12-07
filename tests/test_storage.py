"""Unit tests for SQLite ThreatStorage persistence and search."""

from sentinel_brief.models import ExtractedIOCs, Severity, ThreatBrief
from sentinel_brief.storage import ThreatStorage


def test_storage_roundtrip_search_and_stats(tmp_path):
    db_file = tmp_path / "test_sentinel.db"
    storage = ThreatStorage(db_file)

    brief = ThreatBrief(
        article_id="abc123",
        title="Fortinet Critical Advisory",
        url="https://example.com/forti",
        source="CISA KEV",
        category="kev",
        published_at="2026-12-07T08:00:00Z",
        severity=Severity.CRITICAL,
        risk_score=92,
        matched_watchlist=["fortinet"],
        summary="Critical auth bypass affecting FortiOS.",
        iocs=ExtractedIOCs(cves=["CVE-2025-24472"], ipv4=["198.51.100.44"]),
    )

    assert not storage.has_article("abc123")
    storage.save_brief(brief)
    assert storage.has_article("abc123")

    matches = storage.search("CVE-2025-24472")
    assert len(matches) == 1
    assert matches[0].title == "Fortinet Critical Advisory"

    stats = storage.stats()
    assert stats["total"] == 1
    assert stats["Critical"] == 1
    assert stats["cves"] == 1
    assert stats["iocs"] == 2
