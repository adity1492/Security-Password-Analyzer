"""Unit tests for the PassGuard strength and pattern analysis engine."""

from passguard.analyzer import PasswordAnalyzer
from passguard.breach import BreachChecker
from passguard.config import Settings
from passguard.schemas import AnalyzeRequest


def _make_analyzer() -> PasswordAnalyzer:
    settings = Settings(env="test", hibp_mode="offline")
    checker = BreachChecker(settings)
    return PasswordAnalyzer(settings, checker)


def test_empty_password_returns_weak_zero() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(AnalyzeRequest(password="", check_breach=True))
    assert res.score == 0
    assert res.rating == "Weak"
    assert res.nist_compliant is False
    assert any(w.code == "EMPTY_PASSWORD" for w in res.weaknesses)


def test_short_password_capped_as_weak() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(AnalyzeRequest(password="K9!mP2x", check_breach=True))  # noqa: S106
    assert res.rating == "Weak"
    assert res.score <= 34
    assert any(w.code == "TOO_SHORT" for w in res.weaknesses)


def test_keyboard_walk_and_sequence_detected() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(AnalyzeRequest(password="qwerty1234", check_breach=True))  # noqa: S106
    codes = {w.code for w in res.weaknesses}
    assert res.rating == "Weak"
    assert "KEYBOARD_WALK" in codes
    assert "SEQUENTIAL_PATTERN" in codes


def test_repeated_characters_and_blocks_detected() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(AnalyzeRequest(password="abcabc111!", check_breach=True))  # noqa: S106
    codes = {w.code for w in res.weaknesses}
    assert "REPEATED_PATTERN" in codes


def test_context_token_reuse_penalized() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(
        AnalyzeRequest(
            password="AcmeCorp#2025",  # noqa: S106
            context_tokens=["AcmeCorp"],
            check_breach=True,
        )
    )
    codes = {w.code for w in res.weaknesses}
    assert "CONTEXT_TOKEN_REUSE" in codes
    assert res.nist_compliant is False


def test_strong_random_password_passes_nist() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(AnalyzeRequest(password="V7$kL9#pQ2@mR8!x", check_breach=True))  # noqa: S106
    assert res.rating == "Strong"
    assert res.score >= 75
    assert res.nist_compliant is True
    assert res.breach.is_breached is False


def test_strong_diceware_passphrase_passes_nist() -> None:
    analyzer = _make_analyzer()
    res = analyzer.analyze(
        AnalyzeRequest(password="Cedar-Lantern-Compass-Harbor-47!", check_breach=True)  # noqa: S106
    )
    assert res.rating == "Strong"
    assert res.score >= 75
    assert res.nist_compliant is True
