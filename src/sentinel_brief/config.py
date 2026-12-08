"""Configuration and YAML/environment loading for SentinelBrief."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv


def find_project_root() -> Path:
    """Locate the repository root containing config/ or fallback to CWD."""
    current = Path(__file__).resolve()
    for parent in [current.parent, *current.parents]:
        if (parent / "config").is_dir() and (parent / "pyproject.toml").is_file():
            return parent
    return Path.cwd()


@dataclass
class FeedSource:
    name: str
    url: str
    category: str = "news"


@dataclass
class WebinarHub:
    name: str
    organization: str
    kind: str
    focus: str
    url: str


@dataclass
class FeaturedWebinar:
    title: str
    organization: str
    date_str: str
    focus: str
    url: str


@dataclass
class Settings:
    project_root: Path
    db_path: Path
    reports_dir: Path
    sample_data_path: Path
    rss_feeds: list[FeedSource] = field(default_factory=list)
    cisa_kev_enabled: bool = True
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    cisa_kev_limit: int = 15
    watched_technologies: list[str] = field(default_factory=list)
    high_priority_keywords: list[str] = field(default_factory=list)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-4-hydrogen"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    alert_email_from: str = ""
    alert_email_to: str = ""
    smtp_use_ssl: bool = False
    webinar_hubs: list[WebinarHub] = field(default_factory=list)
    featured_webinars: list[FeaturedWebinar] = field(default_factory=list)


def load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_settings(project_root: Path | None = None) -> Settings:
    """Load settings from .env, config/feeds.yaml, and config/watchlist.yaml."""
    root = project_root or find_project_root()
    load_dotenv(root / ".env", override=False)

    feeds_cfg = load_yaml(root / "config" / "feeds.yaml")
    watchlist_cfg = load_yaml(root / "config" / "watchlist.yaml")
    events_cfg = load_yaml(root / "config" / "events.yaml")

    webinar_hubs = [
        WebinarHub(
            name=item["name"],
            organization=item.get("organization", ""),
            kind=item.get("kind", "Product Company"),
            focus=item.get("focus", ""),
            url=item["url"],
        )
        for item in events_cfg.get("webinar_hubs", [])
        if item.get("name") and item.get("url")
    ]
    featured_webinars = [
        FeaturedWebinar(
            title=item["title"],
            organization=item.get("organization", ""),
            date_str=item.get("date_str", ""),
            focus=item.get("focus", ""),
            url=item["url"],
        )
        for item in events_cfg.get("upcoming_featured", [])
        if item.get("title") and item.get("url")
    ]

    rss_feeds = [
        FeedSource(
            name=item["name"],
            url=item["url"],
            category=item.get("category", "news"),
        )
        for item in feeds_cfg.get("rss_feeds", [])
        if item.get("name") and item.get("url")
    ]

    kev_cfg = feeds_cfg.get("cisa_kev", {})
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key == "your_gemini_api_key_here":
        api_key = ""

    return Settings(
        project_root=root,
        db_path=Path(os.getenv("SENTINEL_DB_PATH", str(root / "data" / "sentinel_brief.db"))),
        reports_dir=Path(os.getenv("SENTINEL_REPORTS_DIR", str(root / "reports"))),
        sample_data_path=root / "data" / "sample_articles.json",
        rss_feeds=rss_feeds,
        cisa_kev_enabled=bool(kev_cfg.get("enabled", True)),
        cisa_kev_url=kev_cfg.get(
            "url",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ),
        cisa_kev_limit=int(kev_cfg.get("limit", 15)),
        watched_technologies=[
            str(x).lower() for x in watchlist_cfg.get("watched_technologies", [])
        ],
        high_priority_keywords=[
            str(x).lower() for x in watchlist_cfg.get("high_priority_keywords", [])
        ],
        gemini_api_key=api_key,
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-4-hydrogen").strip()
        or "gemini-4-hydrogen",
        smtp_host=os.getenv("SMTP_HOST", "").strip(),
        smtp_port=int(os.getenv("SMTP_PORT", "587").strip() or "587"),
        smtp_user=os.getenv("SMTP_USER", "").strip(),
        smtp_password=os.getenv("SMTP_PASSWORD", "").strip(),
        alert_email_from=os.getenv("ALERT_EMAIL_FROM", "").strip(),
        alert_email_to=os.getenv("ALERT_EMAIL_TO", "").strip(),
        smtp_use_ssl=os.getenv("SMTP_USE_SSL", "false").strip().lower() in {"1", "true", "yes"},
        webinar_hubs=webinar_hubs,
        featured_webinars=featured_webinars,
    )
