"""URL normalization and cross-source story deduplication helpers."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sentinel_brief.models import RawArticle, ThreatBrief

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TOKEN_PATTERN = re.compile(r"[a-z0-9]{3,}")

STOP_WORDS = {
    "about",
    "after",
    "affecting",
    "affects",
    "and",
    "are",
    "critical",
    "cve",
    "details",
    "flaw",
    "for",
    "from",
    "high",
    "how",
    "into",
    "new",
    "now",
    "over",
    "patch",
    "patches",
    "report",
    "security",
    "severity",
    "that",
    "the",
    "this",
    "threat",
    "users",
    "via",
    "vulnerability",
    "warn",
    "warns",
    "with",
}

TRACKING_QUERY_PARAMS = {
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "ref",
    "source",
}


def normalize_url(url: str) -> str:
    """Strip tracking parameters, fragments, and trailing slashes from a URL."""
    raw = url.strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    clean_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_QUERY_PARAMS
    ]
    path = parsed.path.rstrip("/") or "/"
    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            path,
            "",
            urlencode(sorted(clean_query)),
            "",
        )
    )


def _title_tokens(title: str) -> set[str]:
    return {
        tok
        for tok in TOKEN_PATTERN.findall(title.lower())
        if tok not in STOP_WORDS and not tok.isdigit()
    }


def _extract_title_cves(title: str) -> set[str]:
    return {m.upper() for m in CVE_PATTERN.findall(title)}


def find_duplicate_brief(
    article: RawArticle,
    existing_briefs: list[ThreatBrief],
    similarity_threshold: float = 0.55,
) -> ThreatBrief | None:
    """Return an existing ThreatBrief if the incoming article covers the same story."""
    incoming_cves = _extract_title_cves(article.title)
    incoming_tokens = _title_tokens(article.title)

    for brief in existing_briefs:
        if brief.article_id == article.article_id:
            return brief

        existing_cves = _extract_title_cves(brief.title) | set(brief.iocs.cves)
        if incoming_cves and (incoming_cves & existing_cves):
            # Same CVE featured in the headline across two outlets -> same story
            return brief

        existing_tokens = _title_tokens(brief.title)
        if not incoming_tokens or not existing_tokens:
            continue
        union = incoming_tokens | existing_tokens
        if not union:
            continue
        jaccard = len(incoming_tokens & existing_tokens) / len(union)
        if jaccard >= similarity_threshold:
            return brief

    return None
