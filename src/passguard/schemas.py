"""Pydantic request and response schemas for PassGuard API."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class AnalyzeRequest(BaseModel):
    """Request payload for real-time password strength and breach analysis."""

    password: str = Field(..., min_length=0, max_length=256)
    context_tokens: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Optional non-secret context words (e.g., username or company) to flag reuse.",
    )
    check_breach: bool = Field(
        default=True,
        description="Whether to run common-password and k-Anonymity breach checks.",
    )
    record_telemetry: bool = Field(
        default=False,
        description="Record anonymized audit metrics (never the raw password or hash).",
    )
    source: Literal["web_ui", "demo_simulator", "api_batch"] = "web_ui"

    @field_validator("context_tokens")
    @classmethod
    def sanitize_context_tokens(cls, tokens: list[str]) -> list[str]:
        """Normalize and bound optional context tokens."""
        cleaned: list[str] = []
        for token in tokens:
            stripped = token.strip()
            if 2 <= len(stripped) <= 64:
                cleaned.append(stripped)
        return cleaned


class CharacterStats(BaseModel):
    """Character class composition summary."""

    length: int
    lowercase: int
    uppercase: int
    digits: int
    symbols: int
    unique_chars: int
    charset_size: int


class WeaknessFinding(BaseModel):
    """Individual detected weakness with remediation guidance."""

    code: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    description: str
    remediation: str
    penalty: int = Field(ge=0)
    mitre_technique: str | None = None
    cwe_id: str | None = None


class CrackTimeEstimate(BaseModel):
    """Estimated brute-force crack times across four attacker profiles."""

    online_throttled: str
    online_unthrottled: str
    offline_slow_kdf: str
    offline_fast_gpu: str


class BreachCheckResult(BaseModel):
    """Privacy-preserving common list and k-Anonymity breach check outcome."""

    checked: bool
    mode_used: Literal["offline", "live", "skipped"]
    is_common_password: bool
    common_match_type: Literal["none", "exact", "normalized_leet", "substring"] = "none"
    is_breached: bool
    breach_count: int = Field(default=0, ge=0)
    sha1_prefix: str = Field(
        default="",
        description="First 5 uppercase SHA-1 hex chars used for k-Anonymity range lookup.",
    )
    range_candidates_inspected: int = Field(default=0, ge=0)
    detail: str


class AnalyzeResponse(BaseModel):
    """Complete password analysis output returned to the UI and API clients."""

    score: int = Field(ge=0, le=100)
    rating: Literal["Weak", "Medium", "Strong"]
    entropy_bits: float = Field(ge=0.0)
    effective_entropy_bits: float = Field(ge=0.0)
    nist_compliant: bool
    policy_summary: str
    character_stats: CharacterStats
    crack_times: CrackTimeEstimate
    breach: BreachCheckResult
    weaknesses: list[WeaknessFinding]
    suggestions: list[str]
    strength_factors: list[str]


class GenerateRequest(BaseModel):
    """Request payload for cryptographic password or passphrase generation."""

    mode: Literal["password", "passphrase"] = "password"
    length: int = Field(default=16, ge=12, le=64)
    include_lowercase: bool = True
    include_uppercase: bool = True
    include_digits: bool = True
    include_symbols: bool = True
    exclude_ambiguous: bool = True
    word_count: int = Field(default=5, ge=4, le=10)
    separator: Literal["-", "_", ".", " "] = "-"
    capitalize_words: bool = True
    append_number_symbol: bool = True


class GenerateResponse(BaseModel):
    """Generated secret accompanied by its independent strength assessment."""

    generated_secret: str
    mode: Literal["password", "passphrase"]
    analysis: AnalyzeResponse


class TelemetryRecord(BaseModel):
    """Anonymized audit event stored in SQLite (zero raw passwords or hashes)."""

    id: int
    created_at: str
    source: str
    masked_preview: str
    length: int
    score: int
    rating: Literal["Weak", "Medium", "Strong"]
    entropy_bits: float
    breach_status: Literal["clean", "common_list", "breached_range", "both"]
    breach_count: int
    weakness_codes: list[str]
    policy_compliant: bool


class TelemetrySummary(BaseModel):
    """Aggregated security posture metrics for the telemetry dashboard."""

    total_checks: int
    weak_count: int
    medium_count: int
    strong_count: int
    breached_or_common_count: int
    compliant_count: int
    average_score: float
    average_entropy: float
    top_weaknesses: list[dict[str, int | str]]


class TelemetryListResponse(BaseModel):
    """Paginated telemetry feed + aggregate dashboard KPIs."""

    summary: TelemetrySummary
    records: list[TelemetryRecord]


class DemoReplayResponse(BaseModel):
    """Result summary from executing synthetic attack & baseline demo scenarios."""

    scenarios_executed: int
    weak_detected: int
    medium_detected: int
    strong_detected: int
    breached_or_common_detected: int
    records: list[TelemetryRecord]


class PublicConfigResponse(BaseModel):
    """Safe runtime configuration exposed to the web UI."""

    app_name: str
    app_version: str
    hibp_mode: str
    min_length: int
    recommended_length: int
    strong_length: int
