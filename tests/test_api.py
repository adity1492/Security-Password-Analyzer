"""End-to-end integration tests for the PassGuard FastAPI endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from passguard.config import Settings
from passguard.main import create_app


def _make_client(tmp_path: Path) -> TestClient:
    settings = Settings(
        env="test",
        hibp_mode="offline",
        db_path=str(tmp_path / "test_telemetry.db"),
    )
    return TestClient(create_app(settings))


def test_health_and_web_ui_served(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    index = client.get("/")
    assert index.status_code == 200
    assert "PassGuard" in index.text
    assert index.headers.get("X-Frame-Options") == "DENY"
    assert index.headers.get("X-Content-Type-Options") == "nosniff"


def test_analyze_sets_no_store_and_scores_correctly(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    resp = client.post(
        "/api/v1/analyze",
        json={"password": "password123", "check_breach": True, "record_telemetry": False},
    )
    assert resp.status_code == 200
    assert "no-store" in resp.headers.get("Cache-Control", "")
    data = resp.json()
    assert data["rating"] == "Weak"
    assert data["breach"]["is_breached"] is True


def test_generate_endpoint_and_invalid_options(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ok_resp = client.post("/api/v1/generate", json={"mode": "password", "length": 18})
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert len(body["generated_secret"]) == 18
    assert body["analysis"]["rating"] == "Strong"

    bad_resp = client.post(
        "/api/v1/generate",
        json={
            "mode": "password",
            "length": 16,
            "include_lowercase": False,
            "include_uppercase": False,
            "include_digits": False,
            "include_symbols": False,
        },
    )
    assert bad_resp.status_code == 400


def test_telemetry_demo_replay_filter_and_reset(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    replay = client.post("/api/v1/telemetry/demo-replay")
    assert replay.status_code == 200
    replay_body = replay.json()
    assert replay_body["scenarios_executed"] >= 8
    assert replay_body["weak_detected"] >= 1
    assert replay_body["strong_detected"] >= 1

    filtered = client.get("/api/v1/telemetry?rating=Strong")
    assert filtered.status_code == 200
    records = filtered.json()["records"]
    assert len(records) >= 1
    assert all(rec["rating"] == "Strong" for rec in records)

    cleared = client.delete("/api/v1/telemetry")
    assert cleared.status_code == 200
    after = client.get("/api/v1/telemetry")
    assert after.json()["summary"]["total_checks"] == 0
