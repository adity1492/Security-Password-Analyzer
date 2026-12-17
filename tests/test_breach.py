"""Unit tests for common-password and k-Anonymity breach checking."""

import httpx

from passguard.breach import BreachChecker
from passguard.config import Settings


def test_common_password_and_leet_detection() -> None:
    checker = BreachChecker(Settings(env="test", hibp_mode="offline"))
    exact_common, exact_type = checker.check_common("password123")
    assert exact_common is True
    assert exact_type == "exact"

    leet_common, leet_type = checker.check_common("P@ssw0rd!")
    assert leet_common is True
    assert leet_type in ("exact", "normalized_leet")


def test_sha1_prefix_is_five_uppercase_hex_chars() -> None:
    prefix, suffix = BreachChecker.compute_sha1_parts("password")
    assert prefix == "5BAA6"
    assert len(prefix) == 5
    assert len(suffix) == 35


def test_offline_simulated_hibp_range_hit() -> None:
    checker = BreachChecker(Settings(env="test", hibp_mode="offline"))
    res = checker.check("P@ssw0rd!", enabled=True)
    assert res.checked is True
    assert res.mode_used == "offline"
    assert res.is_breached is True
    assert res.breach_count > 0
    assert res.range_candidates_inspected >= 1


def test_hybrid_mode_falls_back_when_live_fails(monkeypatch) -> None:
    checker = BreachChecker(Settings(env="test", hibp_mode="hybrid"))

    def fail_live(_prefix: str) -> list[str]:
        raise httpx.ConnectError("Simulated offline network")

    monkeypatch.setattr(checker, "_query_live_hibp", fail_live)
    res = checker.check("password123", enabled=True)
    assert res.checked is True
    assert res.mode_used == "offline"
    assert res.is_breached is True


def test_live_mode_queries_only_five_char_prefix(monkeypatch) -> None:
    checker = BreachChecker(Settings(env="test", hibp_mode="live"))
    observed_prefixes: list[str] = []
    prefix, suffix = checker.compute_sha1_parts("CustomUniqueDemo#99")

    def fake_live(queried_prefix: str) -> list[str]:
        observed_prefixes.append(queried_prefix)
        return [f"{suffix}:42", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"]

    monkeypatch.setattr(checker, "_query_live_hibp", fake_live)
    res = checker.check("CustomUniqueDemo#99", enabled=True)

    assert observed_prefixes == [prefix]
    assert len(observed_prefixes[0]) == 5
    assert res.mode_used == "live"
    assert res.is_breached is True
    assert res.breach_count == 42
