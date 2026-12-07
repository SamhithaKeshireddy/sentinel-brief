"""Unit tests for deterministic CTI analysis and Q&A fallback."""

from pathlib import Path

from sentinel_brief.analyst import analyze_article, answer_threat_question
from sentinel_brief.config import load_settings
from sentinel_brief.models import RawArticle


def test_analyze_article_deterministic_populates_mitre_sigma_and_iocs():
    settings = load_settings(Path(__file__).resolve().parents[1])
    article = RawArticle(
        article_id="demo-1",
        title="LockBit Ransomware Targets Windows Active Directory via Phishing",
        url="https://example.com/lockbit",
        source="BleepingComputer",
        category="news",
        content=(
            "Spearphishing emails deliver PowerShell loaders that dump LSASS credentials "
            "and communicate with 203.0.113.77 and hxxp://drop[.]evil-test[.]org/a.bin."
        ),
    )
    brief = analyze_article(article, settings=settings, prefer_ai=False)

    assert brief.analysis_mode == "deterministic"
    assert brief.threat_actor_or_malware == "LockBit"
    technique_ids = {t.technique_id for t in brief.mitre_techniques}
    assert "T1566" in technique_ids
    assert "T1486" in technique_ids
    assert brief.sigma_rule is not None
    assert "drop.evil-test.org" in brief.sigma_rule

    answer = answer_threat_question("What ransomware targets Active Directory?", [brief], settings)
    assert "LockBit" in answer
