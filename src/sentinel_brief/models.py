"""Typed data models for SentinelBrief threat intelligence pipeline."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized threat severity levels."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ThreatCategory(str, Enum):
    """Operational threat category for sectioned triage views."""

    RANSOMWARE = "Ransomware"
    BYPASS = "Auth Bypass & PrivEsc"
    DATA_EXPOSURE = "Data Exposure"
    PHISHING = "Phishing & Social Engineering"
    AI_SECURITY = "AI Security & LLM Threats"
    RCE_EXPLOIT = "RCE & Exploits"
    MALWARE_SUPPLY_CHAIN = "Malware & Supply Chain"
    GENERAL = "General Advisory"


class ExtractedIOCs(BaseModel):
    """Structured Indicators of Compromise extracted from threat text."""

    cves: list[str] = Field(default_factory=list)
    ipv4: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    md5: list[str] = Field(default_factory=list)
    sha1: list[str] = Field(default_factory=list)
    sha256: list[str] = Field(default_factory=list)

    @property
    def total_count(self) -> int:
        return (
            len(self.cves)
            + len(self.ipv4)
            + len(self.domains)
            + len(self.urls)
            + len(self.md5)
            + len(self.sha1)
            + len(self.sha256)
        )


class MitreTechnique(BaseModel):
    """MITRE ATT&CK technique reference."""

    technique_id: str
    name: str
    tactic: str


class RawArticle(BaseModel):
    """Normalized article or advisory ingested from a feed."""

    article_id: str
    title: str
    url: str
    source: str
    also_reported_by: list[str] = Field(default_factory=list)
    category: str = "news"
    published_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    content: str


class ThreatBrief(BaseModel):
    """Enriched, AI-analyzed Threat Intelligence Brief."""

    article_id: str
    title: str
    url: str
    source: str
    also_reported_by: list[str] = Field(default_factory=list)
    category: str
    threat_category: ThreatCategory | None = None
    published_at: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    matched_watchlist: list[str] = Field(default_factory=list)
    summary: str
    threat_actor_or_malware: str = "Unknown / Unattributed"
    affected_products: list[str] = Field(default_factory=list)
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    sigma_rule: str | None = None
    iocs: ExtractedIOCs = Field(default_factory=ExtractedIOCs)
    analysis_mode: str = "deterministic"
    analyzed_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
