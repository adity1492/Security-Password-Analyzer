"""Privacy-first SQLite telemetry storage (never persists raw passwords or hashes)."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from passguard.config import Settings
from passguard.schemas import AnalyzeResponse, TelemetryRecord, TelemetrySummary


def mask_password_preview(password: str) -> str:
    """Create a non-reversible masked preview for audit telemetry."""
    length = len(password)
    if length == 0:
        return "(empty)"
    if length < 6:
        return "•" * length
    bullets = "•" * min(8, length - 2)
    return f"{password[0]}{bullets}{password[-1]}"


class TelemetryStore:
    """Stores anonymized password policy check events in SQLite."""

    def __init__(self, settings: Settings) -> None:
        self._db_path: Path = settings.resolve_path(settings.db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    masked_preview TEXT NOT NULL,
                    length INTEGER NOT NULL,
                    score INTEGER NOT NULL,
                    rating TEXT NOT NULL,
                    entropy_bits REAL NOT NULL,
                    breach_status TEXT NOT NULL,
                    breach_count INTEGER NOT NULL,
                    weakness_codes TEXT NOT NULL,
                    policy_compliant INTEGER NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _derive_breach_status(
        analysis: AnalyzeResponse,
    ) -> Literal["clean", "common_list", "breached_range", "both"]:
        common = analysis.breach.is_common_password
        breached = analysis.breach.is_breached
        if common and breached:
            return "both"
        if breached:
            return "breached_range"
        if common:
            return "common_list"
        return "clean"

    def record(
        self,
        password: str,
        analysis: AnalyzeResponse,
        source: str = "web_ui",
    ) -> TelemetryRecord:
        """Persist anonymized metrics for a completed password analysis."""
        created_at = datetime.now(UTC).isoformat(timespec="seconds")
        masked = mask_password_preview(password)
        breach_status = self._derive_breach_status(analysis)
        weakness_codes = [w.code for w in analysis.weaknesses]
        codes_json = json.dumps(weakness_codes)

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO telemetry_events (
                    created_at, source, masked_preview, length, score, rating,
                    entropy_bits, breach_status, breach_count, weakness_codes, policy_compliant
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    source,
                    masked,
                    analysis.character_stats.length,
                    analysis.score,
                    analysis.rating,
                    analysis.effective_entropy_bits,
                    breach_status,
                    analysis.breach.breach_count,
                    codes_json,
                    1 if analysis.nist_compliant else 0,
                ),
            )
            row_id = int(cursor.lastrowid or 0)
            conn.commit()

        return TelemetryRecord(
            id=row_id,
            created_at=created_at,
            source=source,
            masked_preview=masked,
            length=analysis.character_stats.length,
            score=analysis.score,
            rating=analysis.rating,
            entropy_bits=analysis.effective_entropy_bits,
            breach_status=breach_status,
            breach_count=analysis.breach.breach_count,
            weakness_codes=weakness_codes,
            policy_compliant=analysis.nist_compliant,
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> TelemetryRecord:
        return TelemetryRecord(
            id=int(row["id"]),
            created_at=str(row["created_at"]),
            source=str(row["source"]),
            masked_preview=str(row["masked_preview"]),
            length=int(row["length"]),
            score=int(row["score"]),
            rating=row["rating"],
            entropy_bits=float(row["entropy_bits"]),
            breach_status=row["breach_status"],
            breach_count=int(row["breach_count"]),
            weakness_codes=json.loads(str(row["weakness_codes"])),
            policy_compliant=bool(row["policy_compliant"]),
        )

    def list_records(
        self,
        limit: int = 50,
        rating: str | None = None,
        search: str | None = None,
    ) -> list[TelemetryRecord]:
        """Query telemetry records with optional rating and text filters."""
        clauses: list[str] = []
        params: list[object] = []

        if rating and rating in ("Weak", "Medium", "Strong"):
            clauses.append("rating = ?")
            params.append(rating)

        if search and search.strip():
            needle = f"%{search.strip()}%"
            clauses.append("(masked_preview LIKE ? OR weakness_codes LIKE ? OR source LIKE ?)")
            params.extend([needle, needle, needle])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, created_at, source, masked_preview, length, score, rating,
                   entropy_bits, breach_status, breach_count, weakness_codes, policy_compliant
            FROM telemetry_events
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """  # noqa: S608 — clauses built from fixed allowlist, not user input
        params.append(max(1, min(limit, 200)))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_record(row) for row in rows]

    def get_summary(self) -> TelemetrySummary:
        """Compute aggregate KPIs and top weakness distribution."""
        with self._connect() as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_checks,
                    COALESCE(SUM(CASE WHEN rating = 'Weak' THEN 1 ELSE 0 END), 0) AS weak_count,
                    COALESCE(SUM(CASE WHEN rating = 'Medium' THEN 1 ELSE 0 END), 0)
                        AS medium_count,
                    COALESCE(SUM(CASE WHEN rating = 'Strong' THEN 1 ELSE 0 END), 0)
                        AS strong_count,
                    COALESCE(
                        SUM(CASE WHEN breach_status != 'clean' THEN 1 ELSE 0 END), 0
                    ) AS breached_count,
                    COALESCE(
                        SUM(CASE WHEN policy_compliant = 1 THEN 1 ELSE 0 END), 0
                    ) AS compliant_count,
                    COALESCE(AVG(score), 0.0) AS avg_score,
                    COALESCE(AVG(entropy_bits), 0.0) AS avg_entropy
                FROM telemetry_events
                """
            ).fetchone()
            code_rows = conn.execute("SELECT weakness_codes FROM telemetry_events").fetchall()

        counts: dict[str, int] = {}
        for row in code_rows:
            for code in json.loads(str(row["weakness_codes"])):
                counts[code] = counts.get(code, 0) + 1

        top_weaknesses = [
            {"code": code, "count": cnt}
            for code, cnt in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:6]
        ]

        return TelemetrySummary(
            total_checks=int(agg["total_checks"]),
            weak_count=int(agg["weak_count"]),
            medium_count=int(agg["medium_count"]),
            strong_count=int(agg["strong_count"]),
            breached_or_common_count=int(agg["breached_count"]),
            compliant_count=int(agg["compliant_count"]),
            average_score=round(float(agg["avg_score"]), 1),
            average_entropy=round(float(agg["avg_entropy"]), 1),
            top_weaknesses=top_weaknesses,
        )

    def clear(self) -> int:
        """Delete all telemetry records (for clean demo resets)."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM telemetry_events")
            deleted = cursor.rowcount if cursor.rowcount is not None else 0
            conn.commit()
        return deleted
