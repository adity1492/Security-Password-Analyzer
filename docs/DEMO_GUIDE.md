# PassGuard Live Demo Kit, Q&A Prep & Slide Outline

## 1. Pre-Demo Checklist (10 Minutes Before Presenting)

1. Start PassGuard (`PYTHONPATH=src uvicorn passguard.main:app --host 127.0.0.1 --port 8000`).
2. Verify `GET http://127.0.0.1:8000/health` returns `{"status":"healthy"}`.
3. Confirm `PASSGUARD_HIBP_MODE=offline` (or `hybrid`) so the demo never hangs on conference Wi-Fi.
4. Reset telemetry (`DELETE /api/v1/telemetry` or click **Reset Lab** in the Telemetry tab) so KPIs start clean at `0`.
5. Open browser at `http://127.0.0.1:8000` at **110% zoom**, side-by-side with a terminal window ready to run `python scripts/demo_simulator.py --reset`.
6. Keep `pytest` ready to run in 1 second if an evaluator asks about verification.

---

## 2. Structured 7-Minute Live Demo Script

### Act 1 — Problem Framing & Architecture (0:00 – 1:00)
- **On Screen:** PassGuard **Strength Analyzer** view (`http://127.0.0.1:8000`).
- **Say:** "Most credential compromises trace back to weak, predictable, or reused passwords cracked via dictionary or credential-stuffing attacks. PassGuard is a privacy-first password posture workbench that evaluates strength in real time, checks breach exposure using k-Anonymity without ever leaking or storing passwords, and generates cryptographically strong replacements."

### Act 2 — Real-Time Pattern & Context Detection (1:00 – 2:45)
- **Click / Type:** Click preset **`qwerty1234`**, then **`AcmeCorp#2025`** (which auto-fills `AcmeCorp` in Context / Excluded Terms).
- **Say:** "Notice two things immediately: first, naive length checkers often reward `qwerty1234` because it has 10 characters, but PassGuard flags both `KEYBOARD_WALK` and `SEQUENTIAL_PATTERN` and drops effective entropy. Second, when an employee uses `AcmeCorp#2025`, PassGuard catches organization context reuse—something attackers target first in targeted password spraying."
- **Highlight:** Point to the 4-tier Crack-Time Threat Modeling card and the crimson meter.

### Act 3 — Privacy-Preserving Breach & L33t Check (2:45 – 4:15)
- **Click / Type:** Click preset **`P@ssw0rd!`** and click **Show** briefly, then **Hide**.
- **Say:** "People often think swapping `a` for `@` and `o` for `0` makes `password` safe. PassGuard normalizes l33t-speak, flags `COMMON_PASSWORD_LEET`, and runs a k-Anonymity SHA-1 range lookup. Look at the Privacy Shield card on the right: only the 5-character SHA-1 prefix leaves the scoring context, inspecting matching candidates in memory while the full password and hash never hit disk or the network."

### Act 4 — Cryptographic Password & Diceware Passphrase Generator (4:15 – 5:30)
- **Click:** Switch to **Secure Generator** tab. Click **Generate Secret** in Password mode, then toggle to **Diceware Passphrase** and click **Generate Secret** -> **Inspect in Analyzer**.
- **Say:** "Diagnosis without remediation isn't enough. PassGuard uses Python's CSPRNG `secrets` module with unbiased Fisher-Yates shuffling—never `random`—and supports both high-entropy random strings and memorable Diceware passphrases aligned with NIST SP 800-63B. Sending it back to the Analyzer confirms a Strong rating and full compliance."

### Act 5 — Policy Telemetry & Attack Simulation Lab (5:30 – 7:00)
- **Click / Run:** Switch to **Telemetry & Attack Lab** tab and click **Run Attack & Baseline Simulation** (or run `python scripts/demo_simulator.py --reset` in terminal). Click any weak row in the table to open the **Inspection Modal**.
- **Say:** "To demonstrate organizational visibility without compromising privacy, this simulator replays 10 synthetic baseline, anomalous, and attack scenarios. Notice the masked preview (`p••••••••3`) and zero raw passwords in SQLite. Evaluators and security teams can immediately see weak-password rates, breach hits, and top MITRE T1110 / CWE-521 weakness patterns."

---

## 3. Backup Plan (If Live Terminal/Network Fails)

- PassGuard defaults to `PASSGUARD_HIBP_MODE=offline`—zero internet required.
- If terminal replay fails, click **Run Attack & Baseline Simulation** directly inside the Web UI (`POST /api/v1/telemetry/demo-replay`).
- If browser clipboard API is blocked over non-HTTPS origin, copy manually from the highlighted Secret Display box.

---

## 4. Evaluator & Interviewer Q&A Prep

1. **Why SHA-1 in the breach checker if SHA-1 is deprecated for password storage?**
   - SHA-1 is used *solely* to match the Have I Been Pwned k-Anonymity range API protocol, which indexes public breach corpora by 5-character SHA-1 prefixes. PassGuard never stores user passwords; for authentication storage, Argon2id or bcrypt should always be used.
2. **How do you guarantee raw passwords aren't logged or saved?**
   - `/api/v1/analyze` never logs request payloads, returns `Cache-Control: no-store`, and `TelemetryStore.record()` only receives a non-reversible masked preview (`P•••••!`) plus aggregate numbers (`length`, `score`, `weakness_codes`). Verified directly by `test_sqlite_never_stores_raw_password_or_hash`.
3. **Why not calculate score solely from `length * log2(charset_size)`?**
   - Naive Shannon/charset entropy treats `Password123!` as ~78 bits even though cracking rules break it in seconds. PassGuard computes an *effective* entropy that penalizes sequences, keyboard walks, repeats, context tokens, and dictionary/breach hits.
4. **How does PassGuard align with NIST SP 800-63B?**
   - NIST SP 800-63B discourages arbitrary periodic rotation and rigid symbol rules in favor of minimum length (`>= 8`, target `12-16+`), long passphrases, and mandatory screening against common and previously breached passwords—all enforced natively by PassGuard.
5. **What if an attacker uses non-English dictionary words or custom company jargon?**
   - That is a known dictionary limitation; PassGuard mitigates targeted jargon via `context_tokens` (username, company, domain) and supports extending `data/common_passwords.txt` or switching `PASSGUARD_HIBP_MODE=hybrid` for global breach coverage.
6. **How would this scale in an enterprise IAM pipeline?**
   - The core `PasswordAnalyzer` and `BreachChecker` are stateless and thread-safe. In enterprise deployment, you would front FastAPI behind TLS, load `common_passwords` into Redis/bloom filters or an internal HIBP mirror, and forward telemetry JSON to a SIEM.
7. **Why Python `secrets` instead of `random`?**
   - Python's `random` uses Mersenne Twister (predictable internal state after observing outputs), whereas `secrets` wraps OS CSPRNG (`os.urandom`), preventing prediction of future generated credentials (`CWE-338`).
8. **Why no heavy React/Webpack build chain for the UI?**
   - Serving strict-CSP Vanilla ES6+ JS + CSS directly from FastAPI eliminates `node_modules` supply-chain surface, avoids build breakage during live demos, and keeps the Docker image compact.

---

## 5. Slide Deck Outline (9 Slides)

1. **Title:** PassGuard — Privacy-First Password Strength & Breach Intelligence Platform
2. **The Problem:** Weak/reused credentials fuel brute-force (`T1110.001`), dictionary (`T1110.002`), and credential stuffing (`T1110.004`)
3. **Why Existing Checkers Fail:** Naive regex rules accept `Qwerty123!` or send passwords to third-party servers
4. **Solution & Core Capabilities:** Real-time pattern engine, k-Anonymity breach shield, CSPRNG generator, anonymized telemetry
5. **System Architecture:** FastAPI + Analyzer/Breach/Generator engines + SQLite + Web UI (Mermaid diagram)
6. **Privacy & Security Engineering:** k-Anonymity 5-char prefix flow, `no-store`, strict CSP, zero secret persistence
7. **NIST SP 800-63B & MITRE ATT&CK Mapping:** Compliance thresholds & CWE-521 controls
8. **Live Demo Walkthrough:** Analyzer -> Generator -> Attack Simulation Lab
9. **Testing, CI/CD & Future Roadmap:** `pytest` + `ruff` + `bandit`, Docker non-root container, v2.0 bloom-filter & AD/Okta plugin roadmap
