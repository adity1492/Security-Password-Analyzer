"""Unit tests for PassGuard CSPRNG password and passphrase generation."""

import pytest

from passguard.analyzer import PasswordAnalyzer
from passguard.breach import BreachChecker
from passguard.config import Settings
from passguard.generator import AMBIGUOUS_CHARS, PasswordGenerator
from passguard.schemas import AnalyzeRequest, GenerateRequest


def test_generated_password_respects_length_and_ambiguous_exclusion() -> None:
    settings = Settings(env="test", hibp_mode="offline")
    gen = PasswordGenerator(settings)
    secret = gen.generate(
        GenerateRequest(
            mode="password",
            length=24,
            include_lowercase=True,
            include_uppercase=True,
            include_digits=True,
            include_symbols=True,
            exclude_ambiguous=True,
        )
    )
    assert len(secret) == 24
    assert not any(ch in AMBIGUOUS_CHARS for ch in secret)
    assert any(ch.islower() for ch in secret)
    assert any(ch.isupper() for ch in secret)
    assert any(ch.isdigit() for ch in secret)


def test_generated_password_raises_when_no_classes_selected() -> None:
    gen = PasswordGenerator(Settings(env="test"))
    with pytest.raises(ValueError):
        gen.generate(
            GenerateRequest(
                mode="password",
                length=16,
                include_lowercase=False,
                include_uppercase=False,
                include_digits=False,
                include_symbols=False,
            )
        )


def test_generated_passphrase_achieves_strong_rating() -> None:
    settings = Settings(env="test", hibp_mode="offline")
    gen = PasswordGenerator(settings)
    analyzer = PasswordAnalyzer(settings, BreachChecker(settings))

    phrase = gen.generate(
        GenerateRequest(
            mode="passphrase",
            word_count=5,
            separator="-",
            capitalize_words=True,
            append_number_symbol=True,
        )
    )
    parts = phrase.split("-")
    assert len(parts) == 6  # 5 words + trailing number/symbol segment
    analysis = analyzer.analyze(AnalyzeRequest(password=phrase, check_breach=True))
    assert analysis.rating == "Strong"
    assert analysis.nist_compliant is True
