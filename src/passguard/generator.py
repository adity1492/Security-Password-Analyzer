"""Cryptographically secure password and Diceware passphrase generator."""

from __future__ import annotations

import logging
import secrets
from pathlib import Path

from passguard.config import Settings
from passguard.schemas import GenerateRequest

logger = logging.getLogger("passguard.generator")

LOWER_CHARS = "abcdefghijklmnopqrstuvwxyz"
UPPER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGIT_CHARS = "0123456789"
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{}:;,.?"
AMBIGUOUS_CHARS = set("lI1O0")

FALLBACK_WORDLIST = [
    "amber", "anchor", "apple", "arctic", "arrow", "atlas", "aurora", "badge",
    "bamboo", "beacon", "berry", "bison", "blade", "blaze", "bloom", "boulder",
    "breeze", "bridge", "bronze", "brook", "canyon", "carbon", "castle", "cedar",
    "cipher", "citrus", "cliff", "cloud", "clover", "cobalt", "comet", "compass",
    "copper", "coral", "cosmos", "crater", "creek", "crest", "crimson", "crystal",
    "cypress", "dagger", "dawn", "delta", "desert", "diamond", "dolphin", "dragon",
    "drift", "eagle", "echo", "eclipse", "ember", "emerald", "falcon", "feather",
    "fern", "fjord", "flame", "flint", "forest", "fortress", "fossil", "frost",
    "galaxy", "garden", "garnet", "geyser", "glacier", "granite", "grove", "harbor",
    "hawk", "hazel", "horizon", "indigo", "island", "ivory", "jasper", "juniper",
    "kestrel", "knight", "lagoon", "lantern", "laurel", "legend", "lemon", "lichen",
    "lighthouse", "lotus", "lunar", "magnet", "maple", "marble", "meadow", "mercury",
    "meteor", "mint", "mirror", "mist", "monarch", "monolith", "mosaic", "mountain",
    "nebula", "nectar", "nimbus", "noble", "north", "oak", "oasis", "obsidian",
    "ocean", "olive", "onyx", "opal", "orbit", "orchid", "oryx", "otter",
    "panther", "pebble", "pelican", "pepper", "phoenix", "pine", "planet", "prism",
]


def _secure_shuffle(chars: list[str]) -> list[str]:
    """Perform an unbiased Fisher-Yates shuffle using secrets.randbelow."""
    items = list(chars)
    for idx in range(len(items) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        items[idx], items[swap_idx] = items[swap_idx], items[idx]
    return items


class PasswordGenerator:
    """Generates strong random passwords and Diceware-style passphrases."""

    def __init__(self, settings: Settings) -> None:
        self._wordlist = self._load_wordlist(settings.resolve_path(settings.wordlist_path))

    @staticmethod
    def _load_wordlist(path: Path) -> list[str]:
        if not path.exists():
            logger.warning("Wordlist not found at %s; using built-in fallback list.", path)
            return list(FALLBACK_WORDLIST)
        words: list[str] = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                token = line.strip().lower()
                if token and not token.startswith("#") and token.isalpha() and len(token) >= 3:
                    words.append(token)
        return words if len(words) >= 64 else list(FALLBACK_WORDLIST)

    def generate_password(self, request: GenerateRequest) -> str:
        """Generate a random character-class-balanced password via CSPRNG."""
        pools: list[str] = []
        for enabled, raw_pool in (
            (request.include_lowercase, LOWER_CHARS),
            (request.include_uppercase, UPPER_CHARS),
            (request.include_digits, DIGIT_CHARS),
            (request.include_symbols, SYMBOL_CHARS),
        ):
            if not enabled:
                continue
            filtered = (
                "".join(ch for ch in raw_pool if ch not in AMBIGUOUS_CHARS)
                if request.exclude_ambiguous
                else raw_pool
            )
            if filtered:
                pools.append(filtered)

        if not pools:
            raise ValueError("Select at least one character class to generate a password.")

        combined = "".join(pools)
        # Ensure at least one character from each enabled class
        chars = [secrets.choice(pool) for pool in pools]
        while len(chars) < request.length:
            chars.append(secrets.choice(combined))

        shuffled = _secure_shuffle(chars[: request.length])
        return "".join(shuffled)

    def generate_passphrase(self, request: GenerateRequest) -> str:
        """Generate a memorable multi-word Diceware passphrase via CSPRNG."""
        selected = [secrets.choice(self._wordlist) for _ in range(request.word_count)]
        if request.capitalize_words:
            selected = [word.capitalize() for word in selected]

        phrase = request.separator.join(selected)
        if request.append_number_symbol:
            digit_pair = f"{secrets.randbelow(90) + 10}"
            symbol = secrets.choice("!@#$%&*?")
            phrase = f"{phrase}{request.separator}{digit_pair}{symbol}"
        return phrase

    def generate(self, request: GenerateRequest) -> str:
        """Dispatch password or passphrase generation."""
        if request.mode == "passphrase":
            return self.generate_passphrase(request)
        return self.generate_password(request)
