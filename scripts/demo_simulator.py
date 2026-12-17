"""One-command live demo & attack-replay simulator for PassGuard.

Streams synthetic weak, anomalous, breached, and strong baseline password
checks against a running PassGuard API server (or runs directly in-process).

Usage:
    python scripts/demo_simulator.py --url http://127.0.0.1:8000
    python scripts/demo_simulator.py --local
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_PATH = PROJECT_ROOT / "data" / "sample_audit_scenarios.json"


def run_against_api(base_url: str, delay: float, reset_first: bool) -> int:
    """Replay scenarios over HTTP against a running PassGuard server."""
    import httpx

    with SCENARIOS_PATH.open("r", encoding="utf-8") as handle:
        scenarios = json.load(handle)

    with httpx.Client(base_url=base_url.rstrip("/"), timeout=10.0) as client:
        health = client.get("/health")
        health.raise_for_status()
        print(f"[PassGuard Simulator] Connected to {base_url} -> {health.json()}")

        if reset_first:
            client.delete("/api/v1/telemetry").raise_for_status()
            print("[PassGuard Simulator] Cleared previous telemetry state.")

        for idx, item in enumerate(scenarios, start=1):
            payload = {
                "password": item["sample_password"],
                "context_tokens": item.get("context_tokens", []),
                "check_breach": True,
                "record_telemetry": True,
                "source": "demo_simulator",
            }
            resp = client.post("/api/v1/analyze", json=payload)
            resp.raise_for_status()
            data = resp.json()
            breach_flag = "BREACHED" if data["breach"]["is_breached"] else (
                "COMMON" if data["breach"]["is_common_password"] else "CLEAN"
            )
            print(
                f"  [{idx:02d}/{len(scenarios)}] {item['scenario_id']} | "
                f"{item['category']:<36} | Score: {data['score']:>3}/100 ({data['rating']:<6}) | "
                f"Entropy: {data['effective_entropy_bits']:>5.1f}b | {breach_flag}"
            )
            if delay > 0:
                time.sleep(delay)

        summary = client.get("/api/v1/telemetry?limit=1").json()["summary"]
        print("\n[PassGuard Simulator] Telemetry Summary:")
        print(
            f"  Total={summary['total_checks']} | Weak={summary['weak_count']} | "
            f"Medium={summary['medium_count']} | Strong={summary['strong_count']} | "
            f"Breached/Common={summary['breached_or_common_count']}"
        )
    return 0


def run_in_process() -> int:
    """Fallback offline execution directly using the local PassGuard engine."""
    sys.path.insert(0, str(PROJECT_ROOT / "src"))
    from passguard.analyzer import PasswordAnalyzer
    from passguard.breach import BreachChecker
    from passguard.config import get_settings
    from passguard.schemas import AnalyzeRequest
    from passguard.storage import TelemetryStore

    settings = get_settings()
    checker = BreachChecker(settings)
    analyzer = PasswordAnalyzer(settings, checker)
    store = TelemetryStore(settings)

    with SCENARIOS_PATH.open("r", encoding="utf-8") as handle:
        scenarios = json.load(handle)

    print("[PassGuard Simulator] Running in local in-process mode...")
    for idx, item in enumerate(scenarios, start=1):
        res = analyzer.analyze(
            AnalyzeRequest(
                password=item["sample_password"],
                context_tokens=item.get("context_tokens", []),
                check_breach=True,
                record_telemetry=False,
                source="demo_simulator",
            )
        )
        store.record(item["sample_password"], res, source="demo_simulator")
        print(
            f"  [{idx:02d}/{len(scenarios)}] {item['scenario_id']} | "
            f"Score: {res.score:>3}/100 ({res.rating:<6}) | "
            f"Weaknesses: {len(res.weaknesses)}"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PassGuard Demo & Attack-Replay Simulator")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Target PassGuard API URL")
    parser.add_argument("--delay", type=float, default=0.35, help="Delay in seconds between events")
    parser.add_argument("--reset", action="store_true", help="Reset telemetry before replaying")
    parser.add_argument("--local", action="store_true", help="Run directly without HTTP server")
    args = parser.parse_args()

    if args.local:
        return run_in_process()
    return run_against_api(args.url, args.delay, args.reset)


if __name__ == "__main__":
    raise SystemExit(main())
