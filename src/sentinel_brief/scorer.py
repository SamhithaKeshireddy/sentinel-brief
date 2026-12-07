"""Deterministic threat severity and tech-stack watchlist scoring."""

from __future__ import annotations

import re

from sentinel_brief.config import Settings
from sentinel_brief.models import ExtractedIOCs, RawArticle, Severity, ThreatCategory


def classify_threat_category(text: str) -> ThreatCategory:
    """Classify a threat advisory into an operational triage category."""
    # Ignore CISA KEV's boilerplate when ransomware use is Unknown
    cleaned = re.sub(
        r"known ransomware campaign use:\s*unknown",
        "",
        text.lower(),
    )

    if "known ransomware campaign use: known" in cleaned or any(
        kw in cleaned
        for kw in ("ransomware", "lockbit", "blackcat", "akira", "clop", "extortion")
    ):
        return ThreatCategory.RANSOMWARE

    if any(
        kw in cleaned
        for kw in (
            "authentication bypass",
            "auth bypass",
            "incorrect authorization",
            "improper preservation of permissions",
            "incorrect permission",
            "privilege escalation",
            "privesc",
            "bypass",
        )
    ):
        return ThreatCategory.BYPASS

    if any(
        kw in cleaned
        for kw in (
            "data exposure",
            "data breach",
            "data leak",
            "info-stealer",
            "stealer",
            "exfiltrat",
            "information disclosure",
            "xml injection",
            "sql injection",
            "harvests cloud credentials",
        )
    ):
        return ThreatCategory.DATA_EXPOSURE

    if any(
        kw in cleaned
        for kw in (
            "phishing",
            "spearphish",
            "smishing",
            "vishing",
            "business email compromise",
            "bec",
            "social engineering",
            "clickfix",
            "fake login",
            "spoofing",
        )
    ):
        return ThreatCategory.PHISHING

    if any(
        kw in cleaned
        for kw in (
            "prompt injection",
            "llm",
            "large language model",
            "ai agent",
            "ai-powered",
            "ai model",
            "ai security",
            "ai vulnerability",
            "agentic",
            "artificial intelligence",
            "generative ai",
            "shadow ai",
            "model poisoning",
            "jailbreak",
            "copilot",
            "chatgpt",
            "openai",
            "anthropic",
            "claude",
            "gemini",
            "deepseek",
            "deepfake",
            "mcp server",
        )
    ):
        return ThreatCategory.AI_SECURITY

    if any(
        kw in cleaned
        for kw in (
            "remote code execution",
            " rce",
            "rce ",
            "code execution",
            "buffer overflow",
            "type-confusion",
            "zero-day",
            "0-day",
            "command injection",
            "arbitrary code",
        )
    ):
        return ThreatCategory.RCE_EXPLOIT

    if any(
        kw in cleaned
        for kw in (
            "supply chain",
            "typosquat",
            "pypi",
            "npm",
            "trojan",
            "backdoor",
            "botnet",
            "malware",
        )
    ):
        return ThreatCategory.MALWARE_SUPPLY_CHAIN

    return ThreatCategory.GENERAL


def _contains_term(text_lower: str, term: str) -> bool:
    escaped = re.escape(term.lower())
    return bool(re.search(rf"\b{escaped}\b", text_lower))


def score_article(
    article: RawArticle,
    iocs: ExtractedIOCs,
    settings: Settings,
) -> tuple[int, Severity, list[str]]:
    """Compute a 0-100 risk score, severity label, and matched watchlist items."""
    text_lower = f"{article.title} {article.content}".lower()
    score = 20  # baseline for any security advisory/news item

    if article.category == "kev" or "cisa kev" in text_lower:
        score += 35
    elif article.category == "advisory":
        score += 15

    matched_tech = [
        tech for tech in settings.watched_technologies if _contains_term(text_lower, tech)
    ]
    score += min(len(matched_tech) * 10, 25)

    matched_priority = [
        kw for kw in settings.high_priority_keywords if _contains_term(text_lower, kw)
    ]
    score += min(len(matched_priority) * 8, 24)

    if iocs.cves:
        score += 8
    if iocs.ipv4 or iocs.domains or iocs.sha256 or iocs.md5:
        score += 7

    score = max(0, min(100, score))

    if score >= 80:
        severity = Severity.CRITICAL
    elif score >= 60:
        severity = Severity.HIGH
    elif score >= 40:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    return score, severity, sorted(set(matched_tech))
