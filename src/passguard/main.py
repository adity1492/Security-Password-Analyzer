"""FastAPI application factory, security middleware, and static web UI serving."""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from passguard.analyzer import PasswordAnalyzer
from passguard.breach import BreachChecker
from passguard.config import Settings, get_settings
from passguard.generator import PasswordGenerator
from passguard.routes import router as api_router
from passguard.storage import TelemetryStore


class _SlidingWindowLimiter:
    """Simple per-IP sliding window rate limiter for API endpoints."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        bucket = self._hits[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            return False
        bucket.append(now)
        return True


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the PassGuard FastAPI application."""
    settings = custom_settings or get_settings()
    _configure_logging(settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Privacy-first password strength analyzer, "
            "breach intelligence checker, and generator."
        ),
    )

    breach_checker = BreachChecker(settings)
    analyzer = PasswordAnalyzer(settings, breach_checker)
    generator = PasswordGenerator(settings)
    telemetry_store = TelemetryStore(settings)
    limiter = _SlidingWindowLimiter(max_requests=settings.rate_limit_per_minute)

    app.state.settings = settings
    app.state.breach_checker = breach_checker
    app.state.analyzer = analyzer
    app.state.generator = generator
    app.state.telemetry_store = telemetry_store

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )

    @app.middleware("http")
    async def security_headers_and_rate_limit(request: Request, call_next):
        if request.url.path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            if not limiter.allow(client_ip):
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded. Wait briefly before retrying."},
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        return response

    @app.get("/health", tags=["system"])
    def healthcheck() -> dict[str, str]:
        return {"status": "healthy", "service": settings.app_name, "version": settings.app_version}

    app.include_router(api_router)

    web_root: Path = settings.resolve_path(settings.web_dir)
    if web_root.exists():
        app.mount("/static", StaticFiles(directory=str(web_root)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(web_root / "index.html")

    return app


app = create_app()
