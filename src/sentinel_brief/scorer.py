"""Deterministic threat severity and tech-stack watchlist scoring."""

from __future__ import annotations

import re

from sentinel_brief.config import Settings
from sentinel_brief.models import ExtractedIOCs, RawArticle, Severity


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
