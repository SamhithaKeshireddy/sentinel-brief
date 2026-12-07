"""AI-powered Threat Intelligence Analyst (Gemini API + deterministic fallback)."""

from __future__ import annotations

import logging
import re

import httpx
from google.genai._gaos.errors.genaierror import GenAiError
from google.genai.errors import APIError
from pydantic import BaseModel, Field

from sentinel_brief.config import Settings
from sentinel_brief.ioc_extractor import extract_iocs
from sentinel_brief.models import (
    ExtractedIOCs,
    MitreTechnique,
    RawArticle,
    Severity,
    ThreatBrief,
)
from sentinel_brief.scorer import classify_threat_category, score_article

logger = logging.getLogger(__name__)

# Heuristic MITRE ATT&CK mapping used in deterministic mode and as fallback
MITRE_HEURISTICS = [
    (
        ("phish", "spearphish", "attachment", "lnk"),
        MitreTechnique(
            technique_id="T1566",
            name="Phishing",
            tactic="Initial Access",
        ),
    ),
    (
        ("exploit", "cve-", "rce", "remote code execution", "authentication bypass", "fortios", "openssl"),
        MitreTechnique(
            technique_id="T1190",
            name="Exploit Public-Facing Application",
            tactic="Initial Access",
        ),
    ),
    (
        ("supply chain", "pypi", "npm", "typosquat", "package"),
        MitreTechnique(
            technique_id="T1195.002",
            name="Compromise Software Supply Chain",
            tactic="Initial Access",
        ),
    ),
    (
        ("powershell", "script", "loader", "command"),
        MitreTechnique(
            technique_id="T1059",
            name="Command and Scripting Interpreter",
            tactic="Execution",
        ),
    ),
    (
        ("lsass", "credential", "ssh key", "password"),
        MitreTechnique(
            technique_id="T1003",
            name="OS Credential Dumping",
            tactic="Credential Access",
        ),
    ),
    (
        ("smb", "lateral", "active directory"),
        MitreTechnique(
            technique_id="T1021.002",
            name="SMB/Windows Admin Shares",
            tactic="Lateral Movement",
        ),
    ),
    (
        ("ransomware", "encrypt", "lockbit"),
        MitreTechnique(
            technique_id="T1486",
            name="Data Encrypted for Impact",
            tactic="Impact",
        ),
    ),
    (
        ("exfiltrat", "c2", "command and control", "outbound"),
        MitreTechnique(
            technique_id="T1041",
            name="Exfiltration Over C2 Channel",
            tactic="Exfiltration",
        ),
    ),
]


class _GeminiMitre(BaseModel):
    technique_id: str
    name: str
    tactic: str


class _GeminiBriefPayload(BaseModel):
    summary: str = Field(description="Concise 2-3 sentence CTI executive summary.")
    threat_actor_or_malware: str = Field(
        description="Attributed threat group, malware family, or 'Unattributed'."
    )
    affected_products: list[str] = Field(default_factory=list)
    mitre_techniques: list[_GeminiMitre] = Field(default_factory=list)
    recommendations: list[str] = Field(
        description="3-4 prioritized defensive or patching actions."
    )
    sigma_rule: str | None = Field(
        default=None,
        description="Starter YAML Sigma detection rule if IOCs or behaviors permit, else null.",
    )


def _infer_mitre_techniques(text_lower: str) -> list[MitreTechnique]:
    matched: list[MitreTechnique] = []
    seen = set()
    for keywords, technique in MITRE_HEURISTICS:
        if any(kw in text_lower for kw in keywords) and technique.technique_id not in seen:
            matched.append(technique)
            seen.add(technique.technique_id)
    if not matched:
        matched.append(
            MitreTechnique(
                technique_id="T1595",
                name="Active Scanning",
                tactic="Reconnaissance",
            )
        )
    return matched[:6]


def _build_sigma_rule(article: RawArticle, iocs: ExtractedIOCs) -> str | None:
    if not (iocs.domains or iocs.ipv4 or iocs.sha256 or iocs.md5):
        return None
    slug = re.sub(r"[^a-z0-9]+", "_", article.title.lower()).strip("_")[:48]
    indicators = iocs.domains[:3] + iocs.ipv4[:3]
    if indicators:
        formatted = "\n".join(f"      - '{item}'" for item in indicators)
        return (
            f"title: SentinelBrief Hunt - {article.title[:60]}\n"
            f"id: sentinel-{slug}\n"
            "status: experimental\n"
            f"description: Auto-generated network hunt rule from {article.source}\n"
            "logsource:\n"
            "  category: network_connection\n"
            "detection:\n"
            "  selection:\n"
            "    DestinationHostname|contains:\n"
            f"{formatted}\n"
            "  condition: selection\n"
            "level: high"
        )
    hashes = iocs.sha256[:2] + iocs.md5[:2]
    formatted_hashes = "\n".join(f"      - '{h}'" for h in hashes)
    return (
        f"title: SentinelBrief File Hash Hunt - {article.title[:50]}\n"
        f"id: sentinel-{slug}\n"
        "status: experimental\n"
        "logsource:\n"
        "  category: file_event\n"
        "detection:\n"
        "  selection:\n"
        "    Hashes|contains:\n"
        f"{formatted_hashes}\n"
        "  condition: selection\n"
        "level: high"
    )


def _deterministic_recommendations(
    article: RawArticle,
    iocs: ExtractedIOCs,
    matched_watchlist: list[str],
) -> list[str]:
    recs: list[str] = []
    if iocs.cves:
        recs.append(
            f"Verify exposure and prioritize patching for {', '.join(iocs.cves[:5])}."
        )
    if matched_watchlist:
        recs.append(
            f"Audit asset inventory for watched technologies: {', '.join(matched_watchlist)}."
        )
    if iocs.ipv4 or iocs.domains or iocs.urls:
        recs.append(
            "Block and hunt for extracted network IOCs (IPs/domains) across firewall, DNS, and proxy logs."
        )
    if iocs.sha256 or iocs.md5 or iocs.sha1:
        recs.append(
            "Add extracted file hashes to EDR/AV blocklists and sweep endpoints."
        )
    if not recs:
        recs.append(
            f"Review full advisory from {article.source} and assess relevance to internal controls."
        )
    return recs


def _deterministic_summary(article: RawArticle, iocs: ExtractedIOCs) -> str:
    sentences = re.split(r"(?<=[.!?])\s+", article.content.strip())
    lead = " ".join(sentences[:2]).strip() or article.title
    if iocs.cves:
        return f"{lead} Tracked identifiers: {', '.join(iocs.cves[:4])}."
    return lead


def _analyze_with_gemini(
    article: RawArticle,
    iocs: ExtractedIOCs,
    severity: Severity,
    matched_watchlist: list[str],
    settings: Settings,
) -> _GeminiBriefPayload:
    from google import genai

    client = genai.Client(api_key=settings.gemini_api_key)
    prompt = f"""You are a Senior Cyber Threat Intelligence (CTI) Analyst.
Analyze the following cybersecurity news/advisory and produce a concise, factual CTI brief.
Do not invent CVEs, IPs, or threat actors not supported by the source text.

Title: {article.title}
Source: {article.source}
Category: {article.category}
Published: {article.published_at}
Computed Severity: {severity.value}
Matched Internal Tech Stack: {', '.join(matched_watchlist) or 'None'}
Extracted IOCs: {iocs.model_dump()}

Article Content:
{article.content[:6000]}
"""
    interaction = client.interactions.create(
        model=settings.gemini_model,
        input=prompt,
        response_format={
            "type": "text",
            "mime_type": "application/json",
            "schema": _GeminiBriefPayload.model_json_schema(),
        },
        store=False,
    )
    return _GeminiBriefPayload.model_validate_json(interaction.output_text or "{}")


def analyze_article(
    article: RawArticle,
    settings: Settings,
    prefer_ai: bool = True,
) -> ThreatBrief:
    """Enrich a raw article with IOCs, risk score, MITRE mapping, and AI analysis."""
    combined_text = f"{article.title}\n{article.content}"
    iocs = extract_iocs(combined_text, source_url=article.url)
    risk_score, severity, matched_watchlist = score_article(article, iocs, settings)
    threat_category = classify_threat_category(combined_text)

    if prefer_ai and settings.gemini_api_key:
        try:
            ai_payload = _analyze_with_gemini(
                article=article,
                iocs=iocs,
                severity=severity,
                matched_watchlist=matched_watchlist,
                settings=settings,
            )
            return ThreatBrief(
                article_id=article.article_id,
                title=article.title,
                url=article.url,
                source=article.source,
                category=article.category,
                threat_category=threat_category,
                published_at=article.published_at,
                severity=severity,
                risk_score=risk_score,
                matched_watchlist=matched_watchlist,
                summary=ai_payload.summary,
                threat_actor_or_malware=ai_payload.threat_actor_or_malware,
                affected_products=ai_payload.affected_products or matched_watchlist,
                mitre_techniques=[
                    MitreTechnique(**t.model_dump()) for t in ai_payload.mitre_techniques
                ],
                recommendations=ai_payload.recommendations,
                sigma_rule=ai_payload.sigma_rule or _build_sigma_rule(article, iocs),
                iocs=iocs,
                analysis_mode=f"gemini:{settings.gemini_model}",
            )
        except (APIError, GenAiError, httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
            logger.warning("Gemini analysis unavailable, falling back to deterministic mode: %s", exc)

    text_lower = combined_text.lower()
    actor = "Unattributed"
    for candidate in ("LockBit", "Lazarus", "APT28", "APT29", "Scattered Spider", "Volt Typhoon"):
        if candidate.lower() in text_lower:
            actor = candidate
            break

    return ThreatBrief(
        article_id=article.article_id,
        title=article.title,
        url=article.url,
        source=article.source,
        category=article.category,
        threat_category=threat_category,
        published_at=article.published_at,
        severity=severity,
        risk_score=risk_score,
        matched_watchlist=matched_watchlist,
        summary=_deterministic_summary(article, iocs),
        threat_actor_or_malware=actor,
        affected_products=matched_watchlist,
        mitre_techniques=_infer_mitre_techniques(text_lower),
        recommendations=_deterministic_recommendations(article, iocs, matched_watchlist),
        sigma_rule=_build_sigma_rule(article, iocs),
        iocs=iocs,
        analysis_mode="deterministic",
    )


def answer_threat_question(
    question: str,
    briefs: list[ThreatBrief],
    settings: Settings,
) -> str:
    """Answer an analyst question grounded in the collected threat briefs."""
    if not briefs:
        return "No threat briefs are currently stored. Run ingestion first."

    # Rank relevant briefs by keyword overlap so prompt stays focused
    terms = [t for t in re.findall(r"[a-zA-Z0-9_-]{3,}", question.lower())]

    def _relevance(b: ThreatBrief) -> int:
        blob = (
            f"{b.title} {b.summary} {' '.join(b.iocs.cves)} "
            f"{' '.join(b.matched_watchlist)} {' '.join(b.iocs.domains)}"
        ).lower()
        return sum(blob.count(t) for t in terms) + (b.risk_score // 25)

    top_briefs = sorted(briefs, key=_relevance, reverse=True)[:8]

    if settings.gemini_api_key:
        try:
            from google import genai

            client = genai.Client(api_key=settings.gemini_api_key)
            context_blocks = []
            for idx, b in enumerate(top_briefs, start=1):
                context_blocks.append(
                    f"[{idx}] {b.title} ({b.severity.value}, score={b.risk_score})\n"
                    f"Source: {b.source} | CVEs: {', '.join(b.iocs.cves) or 'None'}\n"
                    f"IPs: {', '.join(b.iocs.ipv4) or 'None'} | Domains: {', '.join(b.iocs.domains) or 'None'}\n"
                    f"Summary: {b.summary}\n"
                    f"Recommendations: {'; '.join(b.recommendations)}"
                )
            prompt = (
                "You are SentinelBrief, a Cyber Threat Intelligence assistant. "
                "Answer the user's question using ONLY the collected threat intelligence briefs below. "
                "Cite brief titles or CVE IDs where relevant.\n\n"
                f"Question: {question}\n\n"
                "Collected Briefs:\n" + "\n\n".join(context_blocks)
            )
            interaction = client.interactions.create(
                model=settings.gemini_model,
                input=prompt,
                store=False,
            )
            if interaction.output_text:
                return interaction.output_text.strip()
        except (APIError, GenAiError, httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
            logger.warning("Gemini Q&A unavailable, using offline fallback: %s", exc)

    # Deterministic grounded fallback
    lines = ["**Offline Analyst Match (configure `GEMINI_API_KEY` for full LLM synthesis):**\n"]
    for b in top_briefs[:4]:
        cves = f" | CVEs: {', '.join(b.iocs.cves)}" if b.iocs.cves else ""
        lines.append(
            f"- **[{b.severity.value} | {b.risk_score}/100] {b.title}** ({b.source}{cves})\n"
            f"  {b.summary}"
        )
    return "\n".join(lines)
