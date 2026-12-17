"""Security, input validation, privacy, and rate-limit resilience tests."""

import hashlib
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from passguard.config import Settings
from passguard.main import create_app


def test_oversized_password_rejected(tmp_path: Path) -> None:
    settings = Settings(env="test", db_path=str(tmp_path / "sec.db"))
    client = TestClient(create_app(settings))
    resp = client.post("/api/v1/analyze", json={"password": "A" * 300})
    assert resp.status_code == 422


def test_sqlite_never_stores_raw_password_or_hash(tmp_path: Path) -> None:
    db_file = tmp_path / "privacy.db"
    settings = Settings(env="test", hibp_mode="offline", db_path=str(db_file))
    client = TestClient(create_app(settings))

    secret = "SuperSecret#Test99!SQL'--"  # noqa: S105
    sha1_hex = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()

    resp = client.post(
        "/api/v1/analyze",
        json={"password": secret, "record_telemetry": True, "source": "api_batch"},
    )
    assert resp.status_code == 200

    with sqlite3.connect(db_file) as conn:
        rows = conn.execute("SELECT * FROM telemetry_events").fetchall()
    assert len(rows) == 1
    serialized_db = repr(rows)
    assert secret not in serialized_db
    assert sha1_hex not in serialized_db
    assert sha1_hex.lower() not in serialized_db


def test_rate_limiter_enforces_threshold(tmp_path: Path) -> None:
    settings = Settings(
        env="test",
        hibp_mode="offline",
        db_path=str(tmp_path / "rate.db"),
        rate_limit_per_minute=10,
    )
    client = TestClient(create_app(settings))

    statuses = [client.get("/api/v1/config").status_code for _ in range(12)]
    assert 200 in statuses
    assert 429 in statuses
