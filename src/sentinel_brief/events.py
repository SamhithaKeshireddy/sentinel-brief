"""Fetch and parse upcoming cybersecurity webinars from vendor event pages."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

DATE_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}\b"
)


@dataclass
class UpcomingWebinar:
    title: str
    organization: str
    date_str: str
    event_format: str
    url: str
    region: str = "Global / Americas"


def _parse_date(date_text: str) -> date | None:
    cleaned = date_text.replace(",", "").strip()
    for fmt in ("%b %d %Y", "%B %d %Y"):
        try:
            return datetime.strptime(cleaned, fmt).date()
        except ValueError:
            continue
    return None


def parse_snyk_upcoming_webinars(
    html: str,
    base_url: str = "https://snyk.io/events/",
    today: date | None = None,
) -> list[UpcomingWebinar]:
    """Extract upcoming virtual webinars from Snyk's public events HTML."""
    ref_date = today or date.today()
    soup = BeautifulSoup(html, "html.parser")
    results: list[UpcomingWebinar] = []
    seen_titles: set[str] = set()

    for node in soup.find_all(string=DATE_RE):
        parent = node.find_parent(["a", "article", "div", "li"])
        for _ in range(3):
            if parent and parent.parent and len(parent.get_text(" ", strip=True)) < 60:
                parent = parent.parent
        if not parent:
            continue

        parts = [p.strip() for p in parent.get_text("|", strip=True).split("|") if p.strip()]
        if len(parts) < 4:
            continue
        if "Webinar" not in parts:
            continue

        date_match = DATE_RE.search(" ".join(parts))
        if not date_match:
            continue
        parsed_dt = _parse_date(date_match.group(0))
        if parsed_dt is not None and parsed_dt < ref_date:
            continue

        # Typical Snyk card shape: ['Virtual', 'Webinar', '<Title>', '<Date>', '<Region>']
        try:
            kind_idx = parts.index("Webinar")
            title = parts[kind_idx + 1] if kind_idx + 1 < len(parts) else parts[0]
        except ValueError:
            continue

        if not title or title in seen_titles or len(title) > 180:
            continue
        seen_titles.add(title)

        href = ""
        if parent.name == "a" and parent.has_attr("href"):
            href = str(parent["href"])
        else:
            anchor = parent.find("a", href=True)
            if anchor:
                href = str(anchor["href"])
        full_url = urljoin(base_url, href) if href else base_url

        results.append(
            UpcomingWebinar(
                title=title,
                organization="Snyk",
                date_str=date_match.group(0),
                event_format="Virtual Webinar",
                url=full_url,
                region=parts[-1] if parts[-1] != date_match.group(0) else "Americas",
            )
        )

    return results


def fetch_live_webinars(timeout: float = 15.0) -> tuple[list[UpcomingWebinar], str | None]:
    """Fetch live upcoming webinars from supported vendor event pages."""
    url = "https://snyk.io/events/"
    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; SentinelBrief/0.1)"},
        ) as client:
            resp = client.get(url)
            resp.raise_for_status()
        return parse_snyk_upcoming_webinars(resp.text, base_url=url), None
    except (httpx.HTTPError, ValueError) as exc:
        return [], f"Snyk Events: {exc}"
