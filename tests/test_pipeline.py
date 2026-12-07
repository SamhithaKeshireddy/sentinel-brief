"""End-to-end integration test for the SentinelBrief demo pipeline."""

from pathlib import Path

from sentinel_brief.config import load_settings
from sentinel_brief.pipeline import run_pipeline


def test_demo_pipeline_end_to_end(tmp_path):
    root = Path(__file__).resolve().parents[1]
    settings = load_settings(root)
    settings.db_path = tmp_path / "sentinel.db"
    settings.reports_dir = tmp_path / "reports"
    settings.gemini_api_key = ""

    first_run = run_pipeline(settings=settings, use_demo=True, prefer_ai=False)
    assert first_run.fetched == 5
    assert first_run.newly_analyzed == 5
    assert first_run.skipped_existing == 0
    assert first_run.report_path is not None
    assert first_run.report_path.exists()

    # Second run should deduplicate all already-stored articles
    second_run = run_pipeline(settings=settings, use_demo=True, prefer_ai=False)
    assert second_run.fetched == 5
    assert second_run.newly_analyzed == 0
    assert second_run.skipped_existing == 5
