"""Core real-time password strength, pattern, entropy, and remediation engine."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from passguard.breach import BreachChecker, normalize_leet
from passguard.config import Settings
from passguard.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    BreachCheckResult,
    CharacterStats,
    CrackTimeEstimate,
    WeaknessFinding,
)

KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
    "qazwsxedcrfvtgbyhnujmikolp",
    "zaq1xsw2cde3vfr4bgt5nhy6mju7",
)

ALPHA_SEQ = "abcdefghijklmnopqrstuvwxyz"
DIGIT_SEQ = "0123456789"
YEAR_PATTERN = re.compile(r"(19[5-9]\d|20[0-3]\d)")
REPEAT_CHAR_PATTERN = re.compile(r"(.)\1{2,}")
REPEAT_BLOCK_PATTERN = re.compile(r"(.{2,6})\1+")


@dataclass(frozen=True)
class _PatternMatches:
    repeated_chars: list[str]
    repeated_blocks: list[str]
    sequences: list[str]
    keyboard_walks: list[str]
    years: list[str]
    context_hits: list[str]


def _format_duration(seconds: float) -> str:
    """Format crack-time seconds into human-readable intervals."""
    if seconds <= 1:
        return "Instant (< 1 sec)"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f}k years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f}M years"
    return "Centuries (10^9+ years)"


def _estimate_crack_times(
    effective_entropy_bits: float, is_compromised: bool
) -> CrackTimeEstimate:
    """Estimate brute-force crack times across four standard attacker profiles."""
    if is_compromised:
        # Known common/breached passwords are tried early in dictionary attacks.
        guesses = 10_000.0
    else:
        capped_bits = min(effective_entropy_bits, 110.0)
        guesses = 0.5 * (2.0**capped_bits)

    return CrackTimeEstimate(
        online_throttled=_format_duration(guesses / 0.1),       # ~6 attempts/min
        online_unthrottled=_format_duration(guesses / 100.0),   # 100 req/sec distributed
        offline_slow_kdf=_format_duration(guesses / 10_000.0),  # bcrypt/Argon2 GPU rig
        offline_fast_gpu=_format_duration(guesses / 1.0e10),    # 10B SHA-256/NTLM /sec
    )


def _find_sequential_runs(lowered: str) -> list[str]:
    """Detect ascending/descending alphanumeric sequences of length >= 3."""
    found: list[str] = []
    alnum_only = re.findall(r"[a-z0-9]{3,}", lowered)
    for chunk in alnum_only:
        for i in range(len(chunk) - 2):
            tri = chunk[i : i + 3]
            in_alpha = tri in ALPHA_SEQ or tri in ALPHA_SEQ[::-1]
            in_digit = tri in DIGIT_SEQ or tri in DIGIT_SEQ[::-1]
            if (in_alpha or in_digit) and tri not in found:
                found.append(tri)
    return found


def _find_keyboard_walks(lowered: str) -> list[str]:
    """Detect keyboard row/column walks (e.g., qwerty, asdf, 1qaz)."""
    found: list[str] = []
    # Check 4-char keyboard walks and classic 3-char rows
    for seq in KEYBOARD_SEQUENCES:
        rev = seq[::-1]
        for width in (5, 4):
            if len(seq) < width:
                continue
            for idx in range(len(seq) - width + 1):
                sub = seq[idx : idx + width]
                sub_rev = rev[idx : idx + width]
                if sub in lowered and sub not in found:
                    found.append(sub)
                if sub_rev in lowered and sub_rev not in found:
                    found.append(sub_rev)
    for tri in ("qwe", "wer", "ert", "rty", "asd", "sdf", "dfg", "zxc", "xcv", "cvb"):
        if tri in lowered and not any(tri in item for item in found):
            found.append(tri)
    return found


class PasswordAnalyzer:
    """Evaluates password strength, patterns, entropy, and breach exposure."""

    def __init__(self, settings: Settings, breach_checker: BreachChecker) -> None:
        self._settings = settings
        self._breach_checker = breach_checker

    @staticmethod
    def _compute_char_stats(password: str) -> CharacterStats:
        lower = sum(1 for ch in password if "a" <= ch <= "z")
        upper = sum(1 for ch in password if "A" <= ch <= "Z")
        digits = sum(1 for ch in password if "0" <= ch <= "9")
        symbols = len(password) - (lower + upper + digits)

        charset_size = 0
        if lower > 0:
            charset_size += 26
        if upper > 0:
            charset_size += 26
        if digits > 0:
            charset_size += 10
        if symbols > 0:
            charset_size += 33

        return CharacterStats(
            length=len(password),
            lowercase=lower,
            uppercase=upper,
            digits=digits,
            symbols=symbols,
            unique_chars=len(set(password)),
            charset_size=charset_size,
        )

    @staticmethod
    def _detect_patterns(password: str, context_tokens: list[str]) -> _PatternMatches:
        lowered = password.lower()
        leet = normalize_leet(password)

        repeated_chars = [m.group(0) for m in REPEAT_CHAR_PATTERN.finditer(password)]
        repeated_blocks = [m.group(1) for m in REPEAT_BLOCK_PATTERN.finditer(lowered)]
        sequences = sorted(
            set(_find_sequential_runs(lowered) + _find_sequential_runs(leet))
        )
        keyboard_walks = sorted(
            set(_find_keyboard_walks(lowered) + _find_keyboard_walks(leet))
        )
        years = YEAR_PATTERN.findall(password)

        context_hits: list[str] = []
        for token in context_tokens:
            norm_token = token.strip().lower()
            if len(norm_token) >= 3 and (norm_token in lowered or norm_token in leet):
                context_hits.append(token)

        return _PatternMatches(
            repeated_chars=repeated_chars,
            repeated_blocks=repeated_blocks,
            sequences=sequences,
            keyboard_walks=keyboard_walks,
            years=years,
            context_hits=context_hits,
        )

    def analyze(self, request: AnalyzeRequest) -> AnalyzeResponse:
        """Analyze a password and return full diagnostics and remediation."""
        password = request.password
        stats = self._compute_char_stats(password)

        if not password:
            empty_breach = BreachCheckResult(
                checked=False,
                mode_used="skipped",
                is_common_password=False,
                is_breached=False,
                detail="Enter a password to begin real-time analysis.",
            )
            return AnalyzeResponse(
                score=0,
                rating="Weak",
                entropy_bits=0.0,
                effective_entropy_bits=0.0,
                nist_compliant=False,
                policy_summary="No password provided.",
                character_stats=stats,
                crack_times=CrackTimeEstimate(
                    online_throttled="Instant (< 1 sec)",
                    online_unthrottled="Instant (< 1 sec)",
                    offline_slow_kdf="Instant (< 1 sec)",
                    offline_fast_gpu="Instant (< 1 sec)",
                ),
                breach=empty_breach,
                weaknesses=[
                    WeaknessFinding(
                        code="EMPTY_PASSWORD",
                        title="Password is empty",
                        severity="critical",
                        description="No characters entered.",
                        remediation=(
                            "Enter or generate a password of at least 12 characters."
                        ),
                        penalty=100,
                        cwe_id="CWE-521",
                    )
                ],
                suggestions=["Use at least 12-16 random characters or a 5-word passphrase."],
                strength_factors=[],
            )

        raw_entropy = (
            round(stats.length * math.log2(stats.charset_size), 2)
            if stats.charset_size
            else 0.0
        )
        breach = self._breach_checker.check(password, enabled=request.check_breach)
        patterns = self._detect_patterns(password, request.context_tokens)

        weaknesses: list[WeaknessFinding] = []
        strength_factors: list[str] = []
        suggestions: list[str] = []

        # Base score starts from length + character variety + unique-char richness
        length = stats.length
        class_count = sum(
            1 for cnt in (stats.lowercase, stats.uppercase, stats.digits, stats.symbols)
            if cnt > 0
        )
        base_score = 0

        if length >= 20:
            base_score += 60
            strength_factors.append(
                f"Excellent length ({length} characters) resists brute-force."
            )
        elif length >= self._settings.strong_length:
            base_score += 54
            strength_factors.append(
                f"Strong length ({length} characters) exceeds 16-char target."
            )
        elif length >= self._settings.recommended_length:
            base_score += 42
            strength_factors.append(
                f"Meets recommended minimum length ({length} characters)."
            )
        elif length >= self._settings.min_length:
            base_score += 28
        else:
            base_score += max(4, length * 3)

        # Character diversity contribution (up to 28 pts)
        base_score += min(28, class_count * 7)
        if class_count == 4:
            strength_factors.append(
                "Uses all 4 character classes (upper, lower, digits, symbols)."
            )
        elif length >= 18 and stats.unique_chars >= 10:
            # Long passphrases remain strong under NIST SP 800-63B even without symbols
            base_score += 12
            strength_factors.append(
                "High passphrase length compensates for fewer character classes."
            )

        # Uniqueness ratio bonus (up to 12 pts)
        uniqueness_ratio = stats.unique_chars / length
        if uniqueness_ratio >= 0.75 and length >= 10:
            base_score += 12
        elif uniqueness_ratio >= 0.55 and length >= 10:
            base_score += 6

        score_cap = 100
        effective_entropy = raw_entropy

        # 1. Length weaknesses
        if length < self._settings.min_length:
            min_l = self._settings.min_length
            rec_l = self._settings.recommended_length
            weaknesses.append(
                WeaknessFinding(
                    code="TOO_SHORT",
                    title=f"Below minimum length ({length} < {min_l})",
                    severity="critical",
                    description=(
                        "Short passwords can be exhausted rapidly by modern offline GPU cracking."
                    ),
                    remediation=f"Increase length to at least {rec_l}+ characters.",
                    penalty=35,
                    mitre_technique="T1110.001 (Brute Force)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                f"Extend your password to at least {rec_l}-16 characters."
            )
            score_cap = min(score_cap, 34)
            effective_entropy *= 0.8
        elif length < self._settings.recommended_length:
            rec_l = self._settings.recommended_length
            str_l = self._settings.strong_length
            weaknesses.append(
                WeaknessFinding(
                    code="BELOW_RECOMMENDED_LENGTH",
                    title=f"Moderate length ({length} chars)",
                    severity="medium",
                    description=(
                        "Passwords under 12 characters offer lower margin "
                        "against fast hash cracking."
                    ),
                    remediation=f"Aim for {rec_l}-{str_l} characters.",
                    penalty=12,
                    mitre_technique="T1110.001 (Brute Force)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                f"Add {self._settings.recommended_length - length}+ more unrelated characters."
            )

        # 2. Character variety weakness (unless long multi-word passphrase)
        if class_count <= 2 and length < 16:
            weaknesses.append(
                WeaknessFinding(
                    code="LOW_CHARACTER_VARIETY",
                    title="Limited character class diversity",
                    severity="high" if class_count == 1 else "medium",
                    description=(
                        f"Uses only {class_count} character class(es), "
                        "shrinking the attacker's search space."
                    ),
                    remediation=(
                        "Mix uppercase, lowercase, digits, and special characters"
                        "—or use a longer passphrase."
                    ),
                    penalty=16 if class_count == 1 else 10,
                    mitre_technique="T1110.001 (Brute Force)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                "Combine uppercase, lowercase, numbers, and symbols "
                "(or switch to 5+ random words)."
            )
            effective_entropy *= 0.85

        # 3. Repeated characters or blocks — the low-uniqueness-ratio arm is suppressed for
        # long passphrases (length >= 20) because longer strings naturally have lower
        # unique-char ratios as the character set is finite; only flag genuine repetition.
        low_uniqueness_trigger = length >= 6 and uniqueness_ratio < 0.45 and length < 20
        if patterns.repeated_chars or patterns.repeated_blocks or low_uniqueness_trigger:
            is_long_passphrase = length >= 20 and class_count >= 3
            sample = (
                patterns.repeated_chars
                or patterns.repeated_blocks
                or ["repeated characters"]
            )[0]
            weaknesses.append(
                WeaknessFinding(
                    code="REPEATED_PATTERN",
                    title="Repeated characters or segments detected",
                    severity="low" if is_long_passphrase else "medium",
                    description=f"Repetition such as '{sample}' reduces effective randomness.",
                    remediation=(
                        "Replace repeated characters or blocks with unpredictable characters."
                    ),
                    penalty=4 if is_long_passphrase else 16,
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                "Eliminate repeated characters (e.g., 'aaa', '111') and repeating chunks."
            )
            if not is_long_passphrase:
                effective_entropy *= 0.65

        # 4. Sequential runs — only meaningfully penalise short passwords; long passphrases
        # frequently contain letter runs (e.g. "rst" inside "burst") that NIST SP 800-63B
        # considers negligible when overall length compensates.
        if patterns.sequences:
            joined = ", ".join(patterns.sequences[:3])
            is_long_passphrase = length >= 20 and class_count >= 3
            weaknesses.append(
                WeaknessFinding(
                    code="SEQUENTIAL_PATTERN",
                    title="Predictable alphanumeric sequence",
                    severity="low" if is_long_passphrase else "high",
                    description=(
                        f"Detected sequential run(s): {joined}. "
                        "Cracking rule engines test these first."
                    ),
                    remediation=(
                        "Break up sequences like '123' or 'abc' with non-adjacent characters."
                    ),
                    penalty=4 if is_long_passphrase else 18,
                    mitre_technique="T1110.002 (Password Cracking)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(f"Remove sequential patterns ({joined}).")
            if not is_long_passphrase:
                effective_entropy *= 0.65

        # 5. Keyboard walks — same length-aware dampening as sequential patterns.
        if patterns.keyboard_walks:
            joined = ", ".join(patterns.keyboard_walks[:3])
            is_long_passphrase = length >= 20 and class_count >= 3
            weaknesses.append(
                WeaknessFinding(
                    code="KEYBOARD_WALK",
                    title="Predictable keyboard walk pattern",
                    severity="low" if is_long_passphrase else "high",
                    description=f"Detected adjacent keyboard pattern(s): {joined}.",
                    remediation=(
                        "Avoid QWERTY rows or diagonal keyboard patterns "
                        "such as 'qwerty' or '1qaz'."
                    ),
                    penalty=4 if is_long_passphrase else 20,
                    mitre_technique="T1110.002 (Password Cracking)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                f"Replace keyboard pattern ({joined}) with random words or characters."
            )
            if not is_long_passphrase:
                effective_entropy *= 0.6

        # 6. Year / Date patterns
        if patterns.years and length < 16:
            weaknesses.append(
                WeaknessFinding(
                    code="DATE_YEAR_PATTERN",
                    title="Contains likely year or date pattern",
                    severity="low",
                    description=(
                        f"Year-like sequence ({patterns.years[0]}) is commonly "
                        "appended in human passwords."
                    ),
                    remediation="Avoid birth years, current years, or memorable dates.",
                    penalty=8,
                    cwe_id="CWE-521",
                )
            )
            suggestions.append("Avoid appending calendar years (e.g., 1998, 2024) to passwords.")
            effective_entropy *= 0.85

        # 7. Context / personal info reuse
        if patterns.context_hits:
            hit_list = ", ".join(patterns.context_hits[:3])
            weaknesses.append(
                WeaknessFinding(
                    code="CONTEXT_TOKEN_REUSE",
                    title="Contains user or organization context",
                    severity="high",
                    description=(
                        f"Password contains supplied context token(s): {hit_list}."
                    ),
                    remediation=(
                        "Never include your username, email, name, or company in passwords."
                    ),
                    penalty=25,
                    mitre_technique="T1110 (Brute Force)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                "Remove personal, username, or organization keywords from your password."
            )
            score_cap = min(score_cap, 45)
            effective_entropy *= 0.55

        # 8. Common password & l33t match
        if breach.is_common_password:
            is_leet = breach.common_match_type == "normalized_leet"
            weaknesses.append(
                WeaknessFinding(
                    code="COMMON_PASSWORD_LEET" if is_leet else "COMMON_PASSWORD",
                    title=(
                        "Predictable l33t-speak variant of common password"
                        if is_leet
                        else "Found on common password list"
                    ),
                    severity="critical",
                    description=(
                        "Simple symbol/number substitutions (like '@' for 'a' or '0' for 'o') "
                        "are trivially reversed by rule-based wordlists."
                        if is_leet
                        else (
                            "This password appears in common password dictionaries "
                            "targeted by dictionary attacks."
                        )
                    ),
                    remediation=(
                        "Choose a completely unique random password "
                        "or multi-word Diceware passphrase."
                    ),
                    penalty=45,
                    mitre_technique="T1110.002 (Password Cracking)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                "Do not rely on predictable words or l33t-speak substitutions like '@' or '0'."
            )
            score_cap = min(score_cap, 24)
            effective_entropy = min(effective_entropy, 18.0)

        # 9. Breached password (k-Anonymity check)
        if breach.is_breached:
            weaknesses.append(
                WeaknessFinding(
                    code="BREACHED_PASSWORD",
                    title="Exposed in known data breach corpus",
                    severity="critical",
                    description=(
                        f"Matched {breach.breach_count:,} exposure(s) via "
                        f"{breach.mode_used} k-Anonymity range lookup "
                        f"(SHA-1 prefix {breach.sha1_prefix}*). "
                        "Vulnerable to credential stuffing."
                    ),
                    remediation=(
                        "Discard this password immediately and generate a new never-seen secret."
                    ),
                    penalty=50,
                    mitre_technique="T1110.004 (Credential Stuffing)",
                    cwe_id="CWE-521",
                )
            )
            suggestions.append(
                "Replace immediately—this secret is exposed in credential-stuffing lists."
            )
            score_cap = min(score_cap, 20)
            effective_entropy = min(effective_entropy, 14.0)

        if breach.checked and not breach.is_common_password and not breach.is_breached:
            strength_factors.append(
                f"Clear of common-password list and {breach.mode_used} k-Anonymity breach range."
            )

        total_penalty = sum(w.penalty for w in weaknesses)
        final_score = max(0, min(score_cap, base_score - total_penalty))

        if final_score >= 75:
            rating = "Strong"
        elif final_score >= 40:
            rating = "Medium"
        else:
            rating = "Weak"

        nist_compliant = (
            length >= self._settings.min_length
            and not breach.is_common_password
            and not breach.is_breached
            and not patterns.context_hits
            and rating != "Weak"
        )

        if nist_compliant and rating == "Strong":
            policy_summary = (
                "Compliant with NIST SP 800-63B guidance and resistant to "
                "dictionary/stuffing attacks."
            )
        elif nist_compliant:
            policy_summary = (
                "Meets baseline NIST length and breach checks, but hardening is recommended."
            )
        else:
            policy_summary = (
                "Non-compliant: fails length, pattern, context, or breach-exposure checks."
            )

        if not suggestions:
            suggestions.append(
                "Strong posture. Store uniquely inside a reputable password manager and enable MFA."
            )

        # Preserve order while removing duplicates
        dedup_suggestions = list(dict.fromkeys(suggestions))
        effective_entropy = round(max(0.0, effective_entropy), 2)
        crack_times = _estimate_crack_times(
            effective_entropy,
            is_compromised=(breach.is_common_password or breach.is_breached),
        )

        return AnalyzeResponse(
            score=final_score,
            rating=rating,
            entropy_bits=raw_entropy,
            effective_entropy_bits=effective_entropy,
            nist_compliant=nist_compliant,
            policy_summary=policy_summary,
            character_stats=stats,
            crack_times=crack_times,
            breach=breach,
            weaknesses=weaknesses,
            suggestions=dedup_suggestions,
            strength_factors=strength_factors,
        )
