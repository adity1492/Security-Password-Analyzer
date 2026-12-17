# Changelog

All notable changes to PassGuard are documented in this file.

## [1.0.0] - 2026-12-17

### Added
- Real-time password strength analyzer (`src/passguard/analyzer.py`) checking length, character variety, repeats, alphanumeric sequences, keyboard walks, calendar years, l33t-speak normalization, and optional user context leakage.
- Privacy-preserving common-list & k-Anonymity SHA-1 range breach checker (`src/passguard/breach.py`) supporting `offline`, `hybrid`, and `live` HIBP range API modes.
- CSPRNG random password & Diceware passphrase generator (`src/passguard/generator.py`) backed by Python `secrets`.
- Anonymized SQLite policy telemetry store (`src/passguard/storage.py`) with zero raw-password or full-hash persistence.
- FastAPI REST API (`src/passguard/main.py`, `src/passguard/routes.py`) with strict security headers, `no-store` caching, and sliding-window rate limiting.
- Responsive dark security workbench Web UI (`web/`) with Real-Time Analyzer, Cryptographic Generator, and Policy Telemetry & Attack Lab views.
- Synthetic datasets (`data/`), demo replay script (`scripts/demo_simulator.py`), `pytest` suite (`tests/`), Docker setup, and GitHub Actions CI.
