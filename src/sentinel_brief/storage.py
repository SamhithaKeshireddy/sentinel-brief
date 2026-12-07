"""SQLite persistence layer for SentinelBrief."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from sentinel_brief.models import ThreatBrief
from sentinel_brief.scorer import classify_threat_category


class ThreatStorage:
    """Stores analyzed ThreatBrief records and supports IOC/keyword queries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_briefs (
                    article_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    published_at TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    analysis_mode TEXT NOT NULL,
                    analyzed_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_briefs_score
                ON threat_briefs (risk_score DESC, analyzed_at DESC)
                """
            )

    def has_article(self, article_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM threat_briefs WHERE article_id = ?",
                (article_id,),
            ).fetchone()
            return row is not None

    def save_brief(self, brief: ThreatBrief) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_briefs (
                    article_id, title, url, source, category,
                    published_at, severity, risk_score,
                    analysis_mode, analyzed_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    brief.article_id,
                    brief.title,
                    brief.url,
                    brief.source,
                    brief.category,
                    brief.published_at,
                    brief.severity.value,
                    brief.risk_score,
                    brief.analysis_mode,
                    brief.analyzed_at,
                    brief.model_dump_json(),
                ),
            )

    def list_briefs(self, limit: int = 100) -> list[ThreatBrief]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM threat_briefs
                ORDER BY risk_score DESC, analyzed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        briefs: list[ThreatBrief] = []
        for row in rows:
            brief = ThreatBrief.model_validate_json(row["payload_json"])
            if brief.threat_category is None:
                brief.threat_category = classify_threat_category(
                    f"{brief.title}\n{brief.summary}"
                )
            briefs.append(brief)
        return briefs

    def search(self, query: str) -> list[ThreatBrief]:
        """Search briefs across title, summary, CVEs, IOCs, and MITRE tags."""
        q = query.strip().lower()
        if not q:
            return self.list_briefs()
        matches: list[ThreatBrief] = []
        for brief in self.list_briefs(limit=500):
            haystack = json.dumps(brief.model_dump(), default=str).lower()
            if q in haystack:
                matches.append(brief)
        return matches

    def stats(self) -> dict[str, int]:
        briefs = self.list_briefs(limit=1000)
        counts: dict[str, int] = {
            "total": len(briefs),
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "cves": 0,
            "iocs": 0,
        }
        unique_cves = set()
        for b in briefs:
            counts[b.severity.value] = counts.get(b.severity.value, 0) + 1
            unique_cves.update(b.iocs.cves)
            counts["iocs"] += b.iocs.total_count
        counts["cves"] = len(unique_cves)
        return counts
