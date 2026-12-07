"""Threat intelligence ingestion from RSS feeds, CISA KEV, and offline samples."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import feedparser
import httpx
from bs4 import BeautifulSoup

from sentinel_brief.config import FeedSource, Settings
from sentinel_brief.dedup import normalize_url
from sentinel_brief.models import RawArticle


def make_article_id(url: str, title: str) -> str:
    """Create a stable deterministic ID for deduplicating articles."""
    norm = normalize_url(url)
    key = (norm or title.strip().lower()).encode("utf-8")
    return hashlib.sha256(key).hexdigest()[:16]


def strip_html(raw_html: str) -> str:
    """Remove HTML tags and collapse excessive whitespace."""
    if not raw_html:
        return ""
    soup = BeautifulSoup(raw_html, "html.parser")
    text = soup.get_text(separator=" ", strip=True)
    return " ".join(text.split())


def load_sample_articles(path: Path) -> list[RawArticle]:
    """Load built-in offline CTI sample articles."""
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        records = json.load(fh)
    articles: list[RawArticle] = []
    for item in records:
        title = item["title"]
        url = item["url"]
        articles.append(
            RawArticle(
                article_id=make_article_id(url, title),
                title=title,
                url=url,
                source=item.get("source", "Sample Feed"),
                category=item.get("category", "news"),
                published_at=item.get("published_at", ""),
                content=item.get("content", ""),
            )
        )
    return articles


def fetch_rss_feed(
    feed: FeedSource,
    limit: int = 8,
    timeout: float = 15.0,
) -> tuple[list[RawArticle], str | None]:
    """Fetch and parse a single RSS/Atom feed."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(
                feed.url,
                headers={"User-Agent": "SentinelBrief-CTI/0.1 (+https://github.com)"},
            )
            resp.raise_for_status()
        parsed = feedparser.parse(resp.text)
    except (httpx.HTTPError, ValueError) as exc:
        return [], f"{feed.name}: {exc}"

    articles: list[RawArticle] = []
    for entry in parsed.entries[:limit]:
        title = strip_html(entry.get("title", "Untitled Advisory"))
        url = str(entry.get("link", "")).strip()
        summary = entry.get("summary") or entry.get("description") or ""
        if not summary and entry.get("content"):
            summary = entry["content"][0].get("value", "")
        content = strip_html(summary) or title
        published = str(entry.get("published") or entry.get("updated") or "")
        articles.append(
            RawArticle(
                article_id=make_article_id(url, title),
                title=title,
                url=url,
                source=feed.name,
                category=feed.category,
                published_at=published,
                content=content,
            )
        )
    return articles, None


def fetch_cisa_kev(
    url: str,
    limit: int = 10,
    timeout: float = 15.0,
) -> tuple[list[RawArticle], str | None]:
    """Fetch recent entries from CISA's Known Exploited Vulnerabilities catalog."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url)
            resp.raise_for_status()
        payload = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        return [], f"CISA KEV: {exc}"

    vulns = payload.get("vulnerabilities", [])
    vulns_sorted = sorted(
        vulns,
        key=lambda v: v.get("dateAdded", ""),
        reverse=True,
    )[:limit]

    articles: list[RawArticle] = []
    for item in vulns_sorted:
        cve = item.get("cveID", "CVE-UNKNOWN")
        vendor = item.get("vendorProject", "Unknown Vendor")
        product = item.get("product", "Unknown Product")
        name = item.get("vulnerabilityName", cve)
        title = f"[CISA KEV] {cve}: {vendor} {product} - {name}"
        adv_url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        content = (
            f"{item.get('shortDescription', '')} "
            f"Vendor: {vendor}. Product: {product}. "
            f"Required action: {item.get('requiredAction', 'Apply vendor mitigations.')} "
            f"Due date: {item.get('dueDate', 'N/A')}. "
            f"Known ransomware campaign use: {item.get('knownRansomwareCampaignUse', 'Unknown')}."
        ).strip()
        articles.append(
            RawArticle(
                article_id=make_article_id(adv_url, title),
                title=title,
                url=adv_url,
                source="CISA KEV",
                category="kev",
                published_at=item.get("dateAdded", ""),
                content=content,
            )
        )
    return articles, None


def ingest_sources(
    settings: Settings,
    per_feed_limit: int = 6,
    use_demo: bool = False,
) -> tuple[list[RawArticle], list[str]]:
    """Ingest articles from configured feeds or built-in offline samples."""
    if use_demo:
        return load_sample_articles(settings.sample_data_path), []

    all_articles: list[RawArticle] = []
    errors: list[str] = []

    for feed in settings.rss_feeds:
        items, err = fetch_rss_feed(feed, limit=per_feed_limit)
        if err:
            errors.append(err)
        all_articles.extend(items)

    if settings.cisa_kev_enabled:
        kev_items, err = fetch_cisa_kev(
            settings.cisa_kev_url,
            limit=settings.cisa_kev_limit,
        )
        if err:
            errors.append(err)
        all_articles.extend(kev_items)

    # Deduplicate in-memory by article_id while preserving order
    seen = set()
    unique_articles: list[RawArticle] = []
    for art in all_articles:
        if art.article_id not in seen:
            seen.add(art.article_id)
            unique_articles.append(art)

    return unique_articles, errors
