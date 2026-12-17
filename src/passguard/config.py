"""Application configuration loaded from environment variables and defaults."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings for PassGuard.

    All security-sensitive or deployment-specific settings are read from
    environment variables prefixed with ``PASSGUARD_``.
    """

    model_config = SettingsConfigDict(
        env_prefix="PASSGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PassGuard"
    app_version: str = "1.0.0"
    env: Literal["development", "production", "test"] = "development"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Breach check mode: offline (local simulated ranges), hybrid, or live HIBP API
    hibp_mode: Literal["offline", "hybrid", "live"] = "offline"
    hibp_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15.0)
    hibp_user_agent: str = "PassGuard-Security-Analyzer/1.0"
    hibp_api_base_url: str = "https://api.pwnedpasswords.com/range"

    # Password policy thresholds (aligned with NIST SP 800-63B guidance)
    min_length: int = Field(default=8, ge=4, le=64)
    recommended_length: int = Field(default=12, ge=8, le=64)
    strong_length: int = Field(default=16, ge=12, le=128)
    max_password_input: int = Field(default=256, ge=64, le=1024)

    # Storage and corpus file paths
    db_path: str = "data/passguard_telemetry.db"
    common_list_path: str = "data/common_passwords.txt"
    simulated_hibp_path: str = "data/simulated_hibp_ranges.json"
    wordlist_path: str = "data/eff_short_wordlist_sample.txt"
    scenarios_path: str = "data/sample_audit_scenarios.json"
    web_dir: str = "web"

    # Abuse protection & CORS
    rate_limit_per_minute: int = Field(default=120, ge=10, le=10000)
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"

    def resolve_path(self, raw_path: str) -> Path:
        """Resolve a configured relative path against the repository root."""
        candidate = Path(raw_path)
        if candidate.is_absolute():
            return candidate
        return PROJECT_ROOT / candidate

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins safely."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
