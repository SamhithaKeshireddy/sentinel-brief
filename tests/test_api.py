"""Tests for the Starlette HTTP API powering the browser extension."""

from pathlib import Path

from starlette.testclient import TestClient

from sentinel_brief.api import create_app


def test_api_health_briefs_and_ask(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("SENTINEL_PROJECT_ROOT", str(root))
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "api_test.db"))
    monkeypatch.setenv("SENTINEL_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    client = TestClient(create_app())

    health_resp = client.get("/api/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    briefs_resp = client.get("/api/briefs")
    assert briefs_resp.status_code == 200
    body = briefs_resp.json()
    assert body["stats"]["total"] == 5
    assert len(body["briefs"]) == 5

    ask_resp = client.post("/api/ask", json={"question": "Which threats affect Fortinet?"})
    assert ask_resp.status_code == 200
    assert "Fortinet" in ask_resp.json()["answer"]

    refresh_resp = client.post("/api/refresh?mode=demo")
    assert refresh_resp.status_code == 200
    assert refresh_resp.json()["fetched"] == 5
