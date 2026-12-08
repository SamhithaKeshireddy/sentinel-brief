"""End-to-end orchestration pipeline shared by CLI, dashboard, and tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sentinel_brief.analyst import analyze_article
from sentinel_brief.config import Settings
from sentinel_brief.dedup import find_duplicate_brief
from sentinel_brief.exporter import write_markdown_report
from sentinel_brief.ingest import ingest_sources
from sentinel_brief.models import ThreatBrief
from sentinel_brief.notifier import send_critical_alert
from sentinel_brief.storage import ThreatStorage


@dataclass
class PipelineResult:
    fetched: int
    newly_analyzed: int
    skipped_existing: int
    merged_duplicates: int = 0
    briefs: list[ThreatBrief] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    report_path: Path | None = None
    notified_count: int = 0
    notify_status: str = ""


def run_pipeline(
    settings: Settings,
    use_demo: bool = False,
    per_feed_limit: int = 6,
    force_reanalyze: bool = False,
    prefer_ai: bool = True,
    write_report: bool = True,
    notify: bool = False,
) -> PipelineResult:
    """Ingest feeds, deduplicate, analyze new articles, persist, and export report."""
    storage = ThreatStorage(settings.db_path)
    articles, errors = ingest_sources(
        settings=settings,
        per_feed_limit=per_feed_limit,
        use_demo=use_demo,
    )

    existing_briefs = storage.list_briefs(limit=300)
    new_briefs: list[ThreatBrief] = []
    newly_analyzed = 0
    skipped = 0
    merged = 0
    for article in articles:
        if not force_reanalyze and storage.has_article(article.article_id):
            skipped += 1
            continue

        if not force_reanalyze:
            dup = find_duplicate_brief(article, existing_briefs)
            if dup is not None:
                if article.source != dup.source and article.source not in dup.also_reported_by:
                    dup.also_reported_by.append(article.source)
                    storage.save_brief(dup)
                merged += 1
                continue

        brief = analyze_article(article, settings=settings, prefer_ai=prefer_ai)
        storage.save_brief(brief)
        existing_briefs.append(brief)
        new_briefs.append(brief)
        newly_analyzed += 1

    all_briefs = storage.list_briefs(limit=200)
    report_path = (
        write_markdown_report(all_briefs, settings.reports_dir)
        if write_report and all_briefs
        else None
    )

    notified_count = 0
    notify_status = ""
    if notify:
        notified_count, notify_status = send_critical_alert(new_briefs, settings)

    return PipelineResult(
        fetched=len(articles),
        newly_analyzed=newly_analyzed,
        skipped_existing=skipped,
        merged_duplicates=merged,
        briefs=all_briefs,
        errors=errors,
        report_path=report_path,
        notified_count=notified_count,
        notify_status=notify_status,
    )
