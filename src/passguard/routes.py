"""FastAPI route handlers for PassGuard analysis, generation, and telemetry."""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter, HTTPException, Query, Request, Response

from passguard.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    DemoReplayResponse,
    GenerateRequest,
    GenerateResponse,
    PublicConfigResponse,
    TelemetryListResponse,
)

logger = logging.getLogger("passguard.routes")

router = APIRouter(prefix="/api/v1", tags=["passguard"])


@router.get("/config", response_model=PublicConfigResponse)
def get_public_config(request: Request) -> PublicConfigResponse:
    """Return non-sensitive runtime configuration for the web UI."""
    settings = request.app.state.settings
    return PublicConfigResponse(
        app_name=settings.app_name,
        app_version=settings.app_version,
        hibp_mode=settings.hibp_mode,
        min_length=settings.min_length,
        recommended_length=settings.recommended_length,
        strong_length=settings.strong_length,
    )


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze_password(
    payload: AnalyzeRequest,
    request: Request,
    response: Response,
) -> AnalyzeResponse:
    """Evaluate password strength, pattern weaknesses, and breach status."""
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"

    settings = request.app.state.settings
    if len(payload.password) > settings.max_password_input:
        raise HTTPException(
            status_code=422,
            detail=f"Password exceeds maximum supported length ({settings.max_password_input}).",
        )

    analyzer = request.app.state.analyzer
    result = analyzer.analyze(payload)

    if payload.record_telemetry and payload.password:
        store = request.app.state.telemetry_store
        store.record(payload.password, result, source=payload.source)

    return result


@router.post("/generate", response_model=GenerateResponse)
def generate_secret(
    payload: GenerateRequest,
    request: Request,
    response: Response,
) -> GenerateResponse:
    """Generate a CSPRNG password or passphrase and verify its strength."""
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"

    generator = request.app.state.generator
    analyzer = request.app.state.analyzer

    try:
        secret = generator.generate(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    analysis = analyzer.analyze(
        AnalyzeRequest(
            password=secret,
            check_breach=True,
            record_telemetry=False,
            source="web_ui",
        )
    )
    return GenerateResponse(
        generated_secret=secret,
        mode=payload.mode,
        analysis=analysis,
    )


@router.get("/telemetry", response_model=TelemetryListResponse)
def get_telemetry(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    rating: str | None = Query(default=None, pattern="^(Weak|Medium|Strong)$"),
    search: str | None = Query(default=None, max_length=64),
) -> TelemetryListResponse:
    """Return anonymized password audit telemetry and aggregate KPIs."""
    store = request.app.state.telemetry_store
    return TelemetryListResponse(
        summary=store.get_summary(),
        records=store.list_records(limit=limit, rating=rating, search=search),
    )


@router.post("/telemetry/demo-replay", response_model=DemoReplayResponse)
def replay_demo_scenarios(request: Request) -> DemoReplayResponse:
    """Replay synthetic baseline, anomalous, and attack password scenarios."""
    settings = request.app.state.settings
    analyzer = request.app.state.analyzer
    store = request.app.state.telemetry_store

    scenarios_path = settings.resolve_path(settings.scenarios_path)
    if not scenarios_path.exists():
        raise HTTPException(status_code=404, detail="Synthetic scenario dataset not found.")

    try:
        with scenarios_path.open("r", encoding="utf-8") as handle:
            scenarios = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        logger.error("Unable to load demo scenarios: %s", exc)
        raise HTTPException(status_code=500, detail="Invalid synthetic scenario dataset.") from exc

    if not isinstance(scenarios, list):
        raise HTTPException(status_code=500, detail="Scenario dataset must be a JSON array.")

    created_records = []
    weak_count = 0
    medium_count = 0
    strong_count = 0
    compromised_count = 0

    for item in scenarios:
        candidate = str(item.get("sample_password", ""))
        if not candidate:
            continue
        context = item.get("context_tokens", [])
        if not isinstance(context, list):
            context = []

        analysis = analyzer.analyze(
            AnalyzeRequest(
                password=candidate,
                context_tokens=[str(t) for t in context],
                check_breach=True,
                record_telemetry=False,
                source="demo_simulator",
            )
        )
        record = store.record(candidate, analysis, source="demo_simulator")
        created_records.append(record)

        if analysis.rating == "Weak":
            weak_count += 1
        elif analysis.rating == "Medium":
            medium_count += 1
        else:
            strong_count += 1

        if analysis.breach.is_breached or analysis.breach.is_common_password:
            compromised_count += 1

    return DemoReplayResponse(
        scenarios_executed=len(created_records),
        weak_detected=weak_count,
        medium_detected=medium_count,
        strong_detected=strong_count,
        breached_or_common_detected=compromised_count,
        records=created_records,
    )


@router.delete("/telemetry")
def reset_telemetry(request: Request) -> dict[str, int | str]:
    """Clear stored telemetry events to reset the demo lab state."""
    store = request.app.state.telemetry_store
    deleted = store.clear()
    return {"status": "reset", "deleted_records": deleted}
