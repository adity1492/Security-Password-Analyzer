"""Privacy-preserving common-password and k-Anonymity breach checking."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Literal

import httpx

from passguard.config import Settings
from passguard.schemas import BreachCheckResult

logger = logging.getLogger("passguard.breach")

LEET_TRANS = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)


def normalize_leet(value: str) -> str:
    """Normalize common l33t-speak substitutions for dictionary comparison."""
    return value.lower().translate(LEET_TRANS)


class BreachChecker:
    """Checks passwords against a local common corpus and k-Anonymity SHA-1 ranges.

    Only the first 5 uppercase hex characters of the SHA-1 digest leave the
    scoring context during range queries. Raw passwords and full hashes are
    never persisted or transmitted.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._common_passwords: frozenset[str] = self._load_common_passwords(
            settings.resolve_path(settings.common_list_path)
        )
        self._common_leet: frozenset[str] = frozenset(
            normalize_leet(item) for item in self._common_passwords if len(item) >= 4
        )
        self._simulated_ranges: dict[str, list[str]] = self._load_simulated_ranges(
            settings.resolve_path(settings.simulated_hibp_path)
        )

    @staticmethod
    def _load_common_passwords(path: Path) -> frozenset[str]:
        if not path.exists():
            logger.warning("Common password file not found at %s; using empty set.", path)
            return frozenset()
        entries: set[str] = set()
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                cleaned = line.strip().lower()
                if cleaned and not cleaned.startswith("#"):
                    entries.add(cleaned)
        return frozenset(entries)

    @staticmethod
    def _load_simulated_ranges(path: Path) -> dict[str, list[str]]:
        if not path.exists():
            logger.warning("Simulated HIBP ranges not found at %s; using empty map.", path)
            return {}
        try:
            with path.open("r", encoding="utf-8-sig") as handle:
                raw = json.load(handle)
            if isinstance(raw, dict):
                return {
                    str(k).upper(): [str(v) for v in entries]
                    for k, entries in raw.items()
                    if isinstance(entries, list)
                }
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("Failed to parse simulated HIBP ranges: %s", exc)
        return {}

    def check_common(
        self, password: str
    ) -> tuple[bool, Literal["none", "exact", "normalized_leet", "substring"]]:
        """Check password against the local common password dictionary."""
        lowered = password.strip().lower()
        if not lowered:
            return False, "none"

        if lowered in self._common_passwords:
            return True, "exact"

        leet_norm = normalize_leet(lowered)
        stripped_edge = leet_norm.strip("!@#$%^&*()_+-=0123456789")
        leet_hit = leet_norm in self._common_leet
        stripped_hit = len(stripped_edge) >= 5 and stripped_edge in self._common_leet
        if leet_hit or stripped_hit:
            return True, "normalized_leet"

        # Flag passwords built around well-known weak dictionary roots >= 6 chars
        for root in self._common_passwords:
            if len(root) >= 6 and root in lowered and len(lowered) <= len(root) + 4:
                return True, "substring"

        return False, "none"

    @staticmethod
    def compute_sha1_parts(password: str) -> tuple[str, str]:
        """Return (5-char uppercase prefix, 35-char uppercase suffix) of SHA-1."""
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        return digest[:5], digest[5:]

    def _query_simulated_range(self, prefix: str) -> tuple[list[str], int]:
        entries = self._simulated_ranges.get(prefix, [])
        return entries, len(entries)

    def _query_live_hibp(self, prefix: str) -> list[str]:
        url = f"{self._settings.hibp_api_base_url.rstrip('/')}/{prefix}"
        headers = {
            "User-Agent": self._settings.hibp_user_agent,
            "Add-Padding": "true",
        }
        with httpx.Client(timeout=self._settings.hibp_timeout_seconds) as client:
            response = client.get(url, headers=headers)
            response.raise_for_status()
            return [line.strip() for line in response.text.splitlines() if ":" in line]

    @staticmethod
    def _match_suffix(entries: list[str], target_suffix: str) -> int:
        for line in entries:
            parts = line.split(":", maxsplit=1)
            if len(parts) != 2:
                continue
            suffix, raw_count = parts[0].strip().upper(), parts[1].strip()
            if suffix == target_suffix:
                try:
                    return max(0, int(raw_count))
                except ValueError:
                    return 1
        return 0

    def check(self, password: str, enabled: bool = True) -> BreachCheckResult:
        """Run common-list and k-Anonymity breach checks safely."""
        if not enabled or not password:
            return BreachCheckResult(
                checked=False,
                mode_used="skipped",
                is_common_password=False,
                common_match_type="none",
                is_breached=False,
                breach_count=0,
                sha1_prefix="",
                range_candidates_inspected=0,
                detail="Breach check skipped for empty input or by request.",
            )

        is_common, match_type = self.check_common(password)
        prefix, suffix = self.compute_sha1_parts(password)

        mode = self._settings.hibp_mode
        mode_used: Literal["offline", "live", "skipped"] = "offline"
        entries: list[str] = []
        live_error: str | None = None

        if mode in ("live", "hybrid"):
            try:
                entries = self._query_live_hibp(prefix)
                mode_used = "live"
            except httpx.HTTPError as exc:
                live_error = exc.__class__.__name__
                logger.info(
                    "Live HIBP lookup unavailable (%s); handling per mode=%s",
                    live_error,
                    mode,
                )
                if mode == "live":
                    return BreachCheckResult(
                        checked=False,
                        mode_used="live",
                        is_common_password=is_common,
                        common_match_type=match_type,
                        is_breached=False,
                        breach_count=0,
                        sha1_prefix=prefix,
                        range_candidates_inspected=0,
                        detail=(
                            f"Live HIBP range lookup failed ({live_error}); "
                            "common list still evaluated."
                        ),
                    )

        if mode == "offline" or (mode == "hybrid" and live_error is not None):
            entries, _ = self._query_simulated_range(prefix)
            mode_used = "offline"

        breach_count = self._match_suffix(entries, suffix)
        is_breached = breach_count > 0

        if is_breached and is_common:
            detail = (
                f"Matched local common-password list ({match_type}) and k-Anonymity "
                f"{mode_used} breach range ({breach_count:,} exposures for prefix {prefix}*)."
            )
        elif is_breached:
            detail = (
                f"Found in {mode_used} k-Anonymity breach range ({breach_count:,} exposures; "
                f"only prefix {prefix}* queried across {len(entries)} candidates)."
            )
        elif is_common:
            detail = (
                f"Matched local common-password dictionary ({match_type}); "
                "avoid predictable roots."
            )
        else:
            detail = (
                f"No match in common list or {mode_used} k-Anonymity range "
                f"(prefix {prefix}*, {len(entries)} candidates checked)."
            )

        return BreachCheckResult(
            checked=True,
            mode_used=mode_used,
            is_common_password=is_common,
            common_match_type=match_type,
            is_breached=is_breached,
            breach_count=breach_count,
            sha1_prefix=prefix,
            range_candidates_inspected=len(entries),
            detail=detail,
        )
