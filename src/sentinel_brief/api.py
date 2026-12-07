"""Lightweight HTTP API server powering the SentinelBrief browser extension."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from sentinel_brief.analyst import answer_threat_question
from sentinel_brief.config import Settings, load_settings
from sentinel_brief.pipeline import run_pipeline
from sentinel_brief.storage import ThreatStorage


def _engine_label(settings: Settings) -> str:
    return f"Gemini ({settings.gemini_model})" if settings.gemini_api_key else "Offline Deterministic"


def _payload(
    storage: ThreatStorage,
    settings: Settings,
    search: str = "",
    severity: str = "All",
    source: str = "All",
    category: str = "All",
) -> dict[str, Any]:
    briefs = storage.search(search) if search.strip() else storage.list_briefs(limit=200)
    sources = sorted({b.source for b in storage.list_briefs(limit=200)})
    if severity and severity != "All":
        briefs = [b for b in briefs if b.severity.value == severity]
    if source and source != "All":
        briefs = [b for b in briefs if b.source == source]
    if category and category != "All":
        briefs = [
            b
            for b in briefs
            if (b.threat_category.value if b.threat_category else "General Advisory") == category
        ]
    return {
        "briefs": [b.model_dump(mode="json") for b in briefs[:60]],
        "total_matching": len(briefs),
        "stats": storage.stats(),
        "sources": sources,
        "engine": _engine_label(settings),
    }


async def health(request: Request) -> JSONResponse:
    settings = load_settings()
    return JSONResponse({"status": "ok", "engine": _engine_label(settings)})


async def list_briefs(request: Request) -> JSONResponse:
    settings = load_settings()
    storage = ThreatStorage(settings.db_path)
    if storage.stats()["total"] == 0:
        run_pipeline(settings=settings, use_demo=True, write_report=False)

    search = request.query_params.get("search", "")
    severity = request.query_params.get("severity", "All")
    source = request.query_params.get("source", "All")
    category = request.query_params.get("category", "All")
    return JSONResponse(
        _payload(storage, settings, search=search, severity=severity, source=source, category=category)
    )


async def refresh_feeds(request: Request) -> JSONResponse:
    settings = load_settings()
    mode = request.query_params.get("mode", "live")
    use_demo = mode == "demo"
    res = run_pipeline(settings=settings, use_demo=use_demo, per_feed_limit=6, write_report=True)
    storage = ThreatStorage(settings.db_path)
    data = _payload(storage, settings)
    data["fetched"] = res.fetched
    data["newly_analyzed"] = res.newly_analyzed
    data["merged_duplicates"] = res.merged_duplicates
    data["errors"] = res.errors
    return JSONResponse(data)


async def ask_analyst(request: Request) -> JSONResponse:
    settings = load_settings()
    storage = ThreatStorage(settings.db_path)
    try:
        body = await request.json()
    except ValueError:
        body = {}
    question = str(body.get("question", "")).strip()
    if not question:
        return JSONResponse({"error": "Question is required."}, status_code=400)
    briefs = storage.list_briefs(limit=100)
    answer = answer_threat_question(question, briefs, settings)
    return JSONResponse({"question": question, "answer": answer, "engine": _engine_label(settings)})


def create_app() -> Starlette:
    """Create the ASGI Starlette application."""
    routes = [
        Route("/api/health", health, methods=["GET"]),
        Route("/api/briefs", list_briefs, methods=["GET"]),
        Route("/api/refresh", refresh_feeds, methods=["POST"]),
        Route("/api/ask", ask_analyst, methods=["POST"]),
    ]
    app = Starlette(routes=routes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )
    return app


app = create_app()


def main() -> None:
    host = os.getenv("SENTINEL_API_HOST", "127.0.0.1")
    port = int(os.getenv("SENTINEL_API_PORT", "8765"))
    uvicorn.run("sentinel_brief.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
