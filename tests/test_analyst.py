"""Unit tests for Gemini Interactions API and deterministic CTI analysis."""

import json
from pathlib import Path
from types import SimpleNamespace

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


def test_analyze_article_gemini_interactions_api(monkeypatch):
    settings = load_settings(Path(__file__).resolve().parents[1])
    settings.gemini_api_key = "test-api-key"
    settings.gemini_model = "gemini-4-hydrogen"

    calls = []

    class FakeInteractions:
        def create(self, **kwargs):
            calls.append(kwargs)
            if "response_format" in kwargs:
                payload = {
                    "summary": "Critical FortiOS auth bypass actively exploited.",
                    "threat_actor_or_malware": "Unattributed",
                    "affected_products": ["Fortinet FortiOS"],
                    "mitre_techniques": [
                        {
                            "technique_id": "T1190",
                            "name": "Exploit Public-Facing Application",
                            "tactic": "Initial Access",
                        }
                    ],
                    "recommendations": ["Patch FortiOS immediately."],
                    "sigma_rule": None,
                }
                return SimpleNamespace(output_text=json.dumps(payload))
            return SimpleNamespace(output_text="Prioritize patching CVE-2025-24472 on FortiOS.")

    class FakeClient:
        def __init__(self, api_key: str):
            assert api_key == "test-api-key"
            self.interactions = FakeInteractions()

    import google.genai as genai_module

    monkeypatch.setattr(genai_module, "Client", FakeClient)

    article = RawArticle(
        article_id="ai-1",
        title="Fortinet FortiOS Auth Bypass CVE-2025-24472",
        url="https://example.com/forti",
        source="CISA Advisories",
        category="advisory",
        content="Active exploitation observed against FortiGate 198.51.100.44.",
    )

    brief = analyze_article(article, settings=settings, prefer_ai=True)
    assert brief.analysis_mode == "gemini:gemini-4-hydrogen"
    assert brief.mitre_techniques[0].technique_id == "T1190"
    assert calls[0]["model"] == "gemini-4-hydrogen"
    assert calls[0]["response_format"]["mime_type"] == "application/json"

    answer = answer_threat_question("What should we patch first?", [brief], settings)
    assert "CVE-2025-24472" in answer
    assert calls[1]["model"] == "gemini-4-hydrogen"
