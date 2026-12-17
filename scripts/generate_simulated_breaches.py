"""Generate synthetic k-Anonymity SHA-1 range buckets for offline PassGuard demos.

Usage:
    python scripts/generate_simulated_breaches.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_PATH = PROJECT_ROOT / "data" / "simulated_hibp_ranges.json"

SYNTHETIC_BREACHED_SAMPLES: dict[str, int] = {
    "123456": 23500000,
    "12345678": 4910000,
    "123456789": 7800000,
    "password": 3861493,
    "password1": 240120,
    "password123": 148200,
    "password123!": 41200,
    "P@ssw0rd!": 89400,
    "p@ssw0rd": 195300,
    "qwerty": 3910000,
    "qwerty123": 640500,
    "qwerty1234": 91200,
    "1qaz2wsx": 324000,
    "admin": 915000,
    "admin123": 312000,
    "letmein": 745000,
    "welcome": 482000,
    "Welcome1!": 64300,
    "iloveyou": 1240000,
    "dragon": 298000,
    "Summer2024!": 14200,
    "Winter2025!": 6420,
    "Tr0ub4dor&3": 18420,
    "PassGuard1!": 1240,
    "abc123": 985000,
    "hunter2": 39200,
}


def build_ranges() -> dict[str, list[str]]:
    """Build SHA-1 5-char prefix buckets with real suffixes + synthetic decoys."""
    buckets: dict[str, list[str]] = {}
    for secret, count in SYNTHETIC_BREACHED_SAMPLES.items():
        digest = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        bucket = buckets.setdefault(prefix, [])
        bucket.append(f"{suffix}:{count}")

    # Add deterministic decoy suffixes per prefix bucket to mirror HIBP range padding
    for prefix, entries in buckets.items():
        for idx in range(1, 25):
            decoy = hashlib.sha1(f"decoy-{prefix}-{idx}".encode("utf-8"), usedforsecurity=False).hexdigest().upper()[5:]
            entries.append(f"{decoy}:{(idx * 17) % 900 + 3}")
        entries.sort()
    return dict(sorted(buckets.items()))


def main() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ranges = build_ranges()
    with OUTPUT_PATH.open("w", encoding="utf-8") as handle:
        json.dump(ranges, handle, indent=2)
    print(f"Wrote {len(ranges)} k-Anonymity prefix buckets to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
