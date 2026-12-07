"""MCP App server exposing SentinelBrief as an interactive Antigravity plugin UI."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.types import CallToolResult, TextContent

from sentinel_brief.analyst import answer_threat_question
from sentinel_brief.config import Settings, load_settings
from sentinel_brief.exporter import render_markdown_report, write_markdown_report
from sentinel_brief.models import ThreatBrief
from sentinel_brief.pipeline import run_pipeline
from sentinel_brief.storage import ThreatStorage

logger = logging.getLogger(__name__)

APP_URI = "ui://sentinel-brief/app.html"
UI_DIR = Path(__file__).resolve().parent / "ui"

PANE_META: dict[str, Any] = {
    "ui": {"resourceUri": APP_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "SentinelBrief"},
            {"type": "global", "title": "SentinelBrief"},
        ]
    },
}

APP_ONLY_META: dict[str, Any] = {
    "ui": {"visibility": ["app"]},
}

mcp = MCPServer("SentinelBrief")


def _get_settings() -> Settings:
    project_root = os.getenv("SENTINEL_PROJECT_ROOT", "").strip()
    root_path = Path(project_root) if project_root else None
    return load_settings(root_path)


def _engine_label(settings: Settings) -> str:
    if settings.gemini_api_key:
        return f"Gemini ({settings.gemini_model})"
    return "Offline Deterministic"


def _serialize_brief(brief: ThreatBrief) -> dict[str, Any]:
    return brief.model_dump(mode="json")


def _build_payload(
    storage: ThreatStorage,
    settings: Settings,
    briefs: list[ThreatBrief] | None = None,
    query: str = "",
    severity: str = "All",
    source: str = "All",
    threat_category: str = "All",
    status_message: str = "",
    errors: list[str] | None = None,
) -> dict[str, Any]:
    all_briefs = storage.list_briefs(limit=200) if briefs is None else briefs
    sources = sorted({b.source for b in storage.list_briefs(limit=200)})
    categories = sorted(
        {b.threat_category.value for b in storage.list_briefs(limit=200) if b.threat_category}
    )

    filtered = all_briefs
    if severity and severity != "All":
        filtered = [b for b in filtered if b.severity.value == severity]
    if source and source != "All":
        filtered = [b for b in filtered if b.source == source]
    if threat_category and threat_category != "All":
        filtered = [
            b
            for b in filtered
            if (b.threat_category.value if b.threat_category else "General Advisory")
            == threat_category
        ]

    return {
        "briefs": [_serialize_brief(b) for b in filtered[:60]],
        "total_matching": len(filtered),
        "stats": storage.stats(),
        "sources": sources,
        "categories": categories,
        "engine": _engine_label(settings),
        "has_gemini_key": bool(settings.gemini_api_key),
        "query": query,
        "severity": severity,
        "source": source,
        "threat_category": threat_category,
        "status_message": status_message,
        "errors": errors or [],
    }


def _build_ext_apps_shim(vendor_js: str) -> str:
    """Convert the bundled ESM export statement into a window global for inline usage."""
    safe_js = vendor_js.replace("</script>", "<\\/script>")
    match = re.search(r"export\{([^}]+)\};?\s*$", safe_js)
    if not match:
        return safe_js
    pairs: list[str] = []
    for item in match.group(1).split(","):
        part = item.strip()
        if " as " in part:
            internal, exported = [s.strip() for s in part.split(" as ", 1)]
            pairs.append(f"{exported}: {internal}")
        elif part:
            pairs.append(f"{part}: {part}")
    replacement = "window.__MCP_EXT_APPS__ = {" + ", ".join(pairs) + "};"
    return safe_js[: match.start()] + replacement


def render_app_html() -> str:
    """Load the self-contained single-file HTML document for the MCP App."""
    override_path = os.getenv("SENTINEL_APP_HTML", "").strip()
    html_path = Path(override_path) if override_path else (UI_DIR / "app.html")
    template = html_path.read_text(encoding="utf-8")

    vendor_path = UI_DIR / "vendor" / "ext-apps.js"
    if "/*__MCP_EXT_APPS_BUNDLE__*/" in template and vendor_path.exists():
        shimmed = _build_ext_apps_shim(vendor_path.read_text(encoding="utf-8"))
        template = template.replace("/*__MCP_EXT_APPS_BUNDLE__*/", shimmed, 1)
    return template


@mcp.resource(
    APP_URI,
    name="SentinelBrief Threat Intelligence UI",
    description="Interactive cybersecurity news, IOC explorer, Sigma rules, and CTI analyst UI.",
    mime_type="text/html;profile=mcp-app",
    meta={"ui": {"prefersBorder": False}},
)
def sentinel_app_html() -> str:
    return render_app_html()


@mcp.tool(
    name="open_threat_intel",
    title="SentinelBrief",
    description=(
        "Open the interactive SentinelBrief Cybersecurity Threat Intelligence dashboard "
        "to view cybersecurity news, CISA KEV advisories, extracted IOCs, MITRE ATT&CK "
        "mappings, and Sigma detection rules."
    ),
    meta=PANE_META,
    structured_output=False,
)
def open_threat_intel(
    query: str = "",
    refresh: bool = False,
    mode: str = "auto",
) -> CallToolResult:
    """Entrypoint tool for opening SentinelBrief inline, in the side pane, or full-page."""
    settings = _get_settings()
    storage = ThreatStorage(settings.db_path)
    errors: list[str] = []
    status_msg = ""

    if refresh:
        use_demo = mode == "demo"
        res = run_pipeline(
            settings=settings,
            use_demo=use_demo,
            per_feed_limit=6,
            write_report=True,
        )
        errors = res.errors
        status_msg = f"Refreshed feeds: {res.fetched} fetched, {res.newly_analyzed} new."
    elif storage.stats()["total"] == 0:
        res = run_pipeline(
            settings=settings,
            use_demo=True,
            write_report=True,
        )
        status_msg = f"Initialized with {res.newly_analyzed} demo CTI briefs. Click 'Refresh Live Feeds' for real-time news."

    briefs = storage.search(query) if query.strip() else storage.list_briefs(limit=200)
    payload = _build_payload(
        storage=storage,
        settings=settings,
        briefs=briefs,
        query=query,
        status_message=status_msg,
        errors=errors,
    )

    stats = payload["stats"]
    summary_text = (
        f"SentinelBrief loaded {stats['total']} threat brief(s) "
        f"({stats['Critical']} Critical, {stats['High']} High, "
        f"{stats['cves']} unique CVEs, {stats['iocs']} IOCs). "
        f"Engine: {payload['engine']}."
    )
    if status_msg:
        summary_text = f"{status_msg} {summary_text}"

    return CallToolResult(
        content=[TextContent(type="text", text=summary_text)],
        structured_content=payload,
    )


@mcp.tool(
    name="app_refresh_feeds",
    title="Refresh Threat Feeds",
    description="Ingest live RSS/CISA KEV or demo CTI feeds and return updated briefs.",
    meta=APP_ONLY_META,
    structured_output=False,
)
def app_refresh_feeds(mode: str = "live") -> CallToolResult:
    """App-only tool triggered by UI refresh buttons."""
    settings = _get_settings()
    storage = ThreatStorage(settings.db_path)
    use_demo = mode == "demo"
    res = run_pipeline(
        settings=settings,
        use_demo=use_demo,
        per_feed_limit=6,
        write_report=True,
    )
    status = (
        f"{'Demo' if use_demo else 'Live'} ingestion complete: "
        f"{res.fetched} fetched, {res.newly_analyzed} new, "
        f"{res.merged_duplicates} cross-source merged, {res.skipped_existing} existing."
    )
    payload = _build_payload(
        storage=storage,
        settings=settings,
        status_message=status,
        errors=res.errors,
    )
    return CallToolResult(
        content=[TextContent(type="text", text=status)],
        structured_content=payload,
    )


@mcp.tool(
    name="app_query_briefs",
    title="Filter Threat Briefs",
    description="Filter stored threat briefs by keyword, severity, and source.",
    meta=APP_ONLY_META,
    structured_output=False,
)
def app_query_briefs(
    search: str = "",
    severity: str = "All",
    source: str = "All",
    threat_category: str = "All",
) -> CallToolResult:
    """App-only tool for interactive filtering in the UI."""
    settings = _get_settings()
    storage = ThreatStorage(settings.db_path)
    briefs = storage.search(search) if search.strip() else storage.list_briefs(limit=200)
    payload = _build_payload(
        storage=storage,
        settings=settings,
        briefs=briefs,
        query=search,
        severity=severity,
        source=source,
        threat_category=threat_category,
    )
    return CallToolResult(
        content=[TextContent(type="text", text=f"Found {payload['total_matching']} matching brief(s).")],
        structured_content=payload,
    )


@mcp.tool(
    name="app_ask_analyst",
    title="Ask Threat Analyst",
    description="Answer a threat intelligence question grounded in stored briefs.",
    meta=APP_ONLY_META,
    structured_output=False,
)
def app_ask_analyst(question: str = "") -> CallToolResult:
    """App-only tool powering the Ask the Analyst tab inside the plugin UI."""
    settings = _get_settings()
    storage = ThreatStorage(settings.db_path)
    briefs = storage.list_briefs(limit=100)
    clean_q = question.strip()
    if not clean_q:
        answer = "Enter a question about CVEs, threat actors, IOCs, or affected technologies."
    else:
        answer = answer_threat_question(clean_q, briefs, settings)
    return CallToolResult(
        content=[TextContent(type="text", text=answer)],
        structured_content={
            "question": clean_q,
            "answer": answer,
            "engine": _engine_label(settings),
        },
    )


@mcp.tool(
    name="app_export_report",
    title="Export Markdown Brief",
    description="Render and save the current threat briefs as a Markdown CTI report.",
    meta=APP_ONLY_META,
    structured_output=False,
)
def app_export_report() -> CallToolResult:
    """App-only tool to generate and preview the Markdown CTI brief."""
    settings = _get_settings()
    storage = ThreatStorage(settings.db_path)
    briefs = storage.list_briefs(limit=100)
    markdown = render_markdown_report(briefs)
    out_path = write_markdown_report(briefs, settings.reports_dir)
    return CallToolResult(
        content=[TextContent(type="text", text=f"Saved Markdown report to {out_path}")],
        structured_content={
            "markdown": markdown,
            "path": str(out_path),
        },
    )


def main() -> None:
    """Run the SentinelBrief MCP App server over stdio."""
    logging.basicConfig(level=logging.INFO)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
