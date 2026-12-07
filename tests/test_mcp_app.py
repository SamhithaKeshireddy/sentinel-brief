"""Tests for the SentinelBrief MCP App server and self-contained UI."""

from pathlib import Path

from sentinel_brief import mcp_app


def test_render_app_html_is_self_contained():
    html = mcp_app.render_app_html()
    assert "<!DOCTYPE html>" in html
    assert "/*__MCP_EXT_APPS_BUNDLE__*/" not in html
    assert "window.__MCP_EXT_APPS__" in html
    assert len(html.encode("utf-8")) < 10 * 1024 * 1024


def test_mcp_app_tools_and_resource(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("SENTINEL_PROJECT_ROOT", str(root))
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "mcp_test.db"))
    monkeypatch.setenv("SENTINEL_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    # First open auto-seeds demo CTI briefs when DB is empty
    opened = mcp_app.open_threat_intel()
    assert not opened.is_error
    assert opened.structured_content is not None
    assert opened.structured_content["stats"]["total"] == 5

    # Filter by CVE
    filtered = mcp_app.app_query_briefs(search="CVE-2025-24472")
    assert filtered.structured_content["total_matching"] == 1

    # Ask the analyst
    qa = mcp_app.app_ask_analyst(question="Which threats affect Fortinet?")
    assert "Fortinet" in qa.structured_content["answer"]

    # Export Markdown report
    exported = mcp_app.app_export_report()
    assert Path(exported.structured_content["path"]).exists()
    assert "# SentinelBrief" in exported.structured_content["markdown"]
