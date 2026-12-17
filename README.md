# PassGuard — Password Strength & Breach Intelligence Platform

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)
![NIST SP 800-63B](https://img.shields.io/badge/Aligned-NIST%20SP%20800--63B-10B981)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

> **Privacy-first real-time password strength analyzer, k-Anonymity breach intelligence checker, and CSPRNG credential generator.**

---

## Executive Summary & Problem Statement

**30-Second Elevator Pitch:**  
PassGuard helps users and security teams eliminate weak, predictable, and breached credentials before attackers exploit them. It analyzes passwords in real time for length, character diversity, repeats, keyboard walks, sequences, context leakage, and common/breached exposure using a privacy-preserving k-Anonymity SHA-1 prefix model—while generating cryptographically secure passwords and Diceware passphrases—without ever storing raw passwords or full hashes.

### Why This Matters
Weak and reused passwords remain a primary root cause of account takeover via brute-force (`MITRE T1110.001`), rule-based dictionary cracking (`T1110.002`), and credential stuffing (`T1110.004`). Traditional regex-only meters often score predictable passwords like `Qwerty123!` or `P@ssw0rd!` highly while failing to check real-world breach exposure safely.

### Target Users
- **Security & IAM Teams / SOC Analysts** demonstrating credential hygiene and auditing policy compliance.
- **AppSec Engineers & Developers** integrating NIST SP 800-63B aligned checks into onboarding/password-reset flows.
- **Students & Everyday Users** learning why patterns fail and generating strong, memorable credentials.

### v1 (MVP) Scope vs. Future Roadmap
- **Included in v1:** Real-time strength & pattern engine, 4-tier crack-time estimator, local common-password + l33t corpus, offline/hybrid/live k-Anonymity SHA-1 range breach check, CSPRNG password & Diceware passphrase generator, anonymized SQLite telemetry lab, modern Web UI, CLI simulator, Docker, CI, and full `pytest` suite.
- **Out of Scope (v2.0 Roadmap):** Full 10GB+ HIBP binary bloom-filter index, browser extension autofill integration, SSO/OIDC admin authentication for enterprise telemetry, and multi-language dictionary packs.

---

## Key Features & Web UI/UX Overview

1. **Real-Time Strength Analyzer:** Evaluates length, character classes, repetition (`aaa`, `abcabc`), alphanumeric sequences (`123`, `zyx`), QWERTY keyboard walks (`qwerty`, `1qaz`), calendar years, l33t-speak substitutions, and optional user/org context leakage (`AcmeCorp`).
2. **Common & k-Anonymity Breach Checker:** Screens against a local common-password corpus (`data/common_passwords.txt`) and performs SHA-1 5-character prefix k-Anonymity lookups (`offline`, `hybrid`, or `live` Have I Been Pwned Range API).
3. **Cryptographic Generator:** Uses Python's `secrets` CSPRNG + unbiased Fisher-Yates shuffle to generate random passwords and Diceware-style passphrases, then immediately verifies their strength.
4. **Policy Telemetry & Attack Lab:** Replays synthetic baseline, anomalous, and breached scenarios with KPI cards, posture charts, filtering, and an event inspection modal—storing zero raw passwords or hashes.

---

## System Architecture

```mermaid
flowchart LR
    UI["Web UI (HTML/CSS/JS) & CLI Simulator"] -->|"POST /api/v1/analyze & /generate"| API["FastAPI + Security Middleware"]
    API --> AN["PasswordAnalyzer<br/>Patterns + Entropy + Crack Times"]
    API --> GEN["PasswordGenerator<br/>CSPRNG secrets + Diceware"]
    AN --> BR["BreachChecker<br/>Common Corpus + SHA-1 Prefix"]
    BR -->|"offline / fallback"| SIM["Simulated HIBP Ranges"]
    BR -->|"live / hybrid (5-char prefix)"| HIBP["HIBP Range API"]
    AN -->|"explicit audit / replay"| DB[("SQLite Telemetry<br/>Masked Previews Only")]
```

For full STRIDE threat modeling, sequence diagrams, and MITRE/NIST/CWE mappings, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Tech Stack

| Layer | Technology | Justification |
| --- | --- | --- |
| Backend API | Python 3.11+ & FastAPI | Clean typed Pydantic validation, fast async/sync execution, built-in OpenAPI docs |
| Breach Client | `hashlib` + `httpx` | In-memory SHA-1 prefixing + reliable timeouts and offline fallback |
| Generator | Python `secrets` + Diceware wordlist | OS-backed CSPRNG (`CWE-338` safe) |
| Telemetry DB | SQLite (`sqlite3`) | Zero-setup local persistence with parameterized queries |
| Web UI/UX | HTML5 + CSS3 + Vanilla ES6+ JS | Zero `node_modules` supply chain, works offline, strict CSP (`script-src 'self'`) |
| QA & DevSecOps | `pytest`, `ruff`, `bandit`, Docker, GitHub Actions | Automated testing, linting, SAST checks, and reproducible container builds |

---

## Quickstart

### Local Python Setup
```bash
cp .env.example .env
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
PYTHONPATH=src uvicorn passguard.main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser.

### Docker Compose
```bash
docker compose up --build -d
```

See [docs/SETUP.md](docs/SETUP.md) for Windows PowerShell commands and troubleshooting.

---

## Usage Examples

### Replay Synthetic Attack & Baseline Scenarios
```bash
python scripts/demo_simulator.py --reset --delay 0.3
```

### Analyze via REST API (`curl`)
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"password":"qwerty1234","context_tokens":["acme"],"check_breach":true}'
```

### Generate a Diceware Passphrase (`curl`)
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"mode":"passphrase","word_count":5,"separator":"-"}'
```

---

## Testing & Security Checks

```bash
pytest
ruff check src tests scripts
bandit -r src -q
```

---

## Screenshots & Demo Guide

- Screenshot capture checklist: [docs/screenshots/README.md](docs/screenshots/README.md)
- Live 7-minute presentation script, Q&A prep, and slide outline: [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md)

---

## Ethical Use & Legal Disclaimer

PassGuard is built strictly for **defensive cybersecurity education, authorized policy auditing, and credential hardening**. All included breach range datasets are synthetic/curated for safe offline demonstration. Do not use this tool to test or attack systems without explicit authorization.
