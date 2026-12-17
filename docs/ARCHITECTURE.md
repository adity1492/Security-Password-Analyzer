# PassGuard Architecture, Threat Model & Framework Mapping

## 1. End-to-End ASCII Architecture

```text
+----------------------------------------------------------------------------------+
|                           CLIENT / DEMO ENVIRONMENT                              |
|  [ Web UI (web/index.html + app.js) ]       [ CLI Simulator (demo_simulator.py) ]|
+--------------------+---------------------------------------+---------------------+
                     | HTTPS / HTTP JSON (CSP + no-store)    |
                     v                                       v
+----------------------------------------------------------------------------------+
|                     FASTAPI EDGE & SECURITY MIDDLEWARE                           |
|  - Sliding-Window Rate Limiter (per-IP)                                          |
|  - Security Headers (CSP, X-Frame-Options: DENY, Referrer-Policy: no-referrer)   |
|  - Pydantic Input Validation (length <= 256, strict types)                       |
+----------------------------------------+-----------------------------------------+
                                         |
          +------------------------------+------------------------------+
          |                              |                              |
          v                              v                              v
+--------------------+     +--------------------------+     +----------------------+
| PasswordAnalyzer   |     | BreachChecker            |     | PasswordGenerator    |
| - Char classes     |     | - Common corpus + l33t   |     | - Python secrets     |
| - Repeats/Seqs     |     | - In-memory SHA-1        |     | - Fisher-Yates       |
| - Keyboard walks   |     | - 5-char prefix ONLY     |     | - Diceware wordlist  |
| - Context leakage  |     +------------+-------------+     +----------------------+
| - Entropy & crack  |                  |
+---------+----------+     +------------+-------------+
          |                | Mode Switch (config.py)  |
          |                +-----+--------------+-----+
          |                      |              |
          |            [offline] v              v [hybrid / live]
          |       +--------------------+  +------------------------------+
          |       | Simulated HIBP     |  | Have I Been Pwned Range API  |
          |       | Ranges JSON        |  | GET /range/{prefix5}         |
          |       +--------------------+  +------------------------------+
          v
+----------------------------------------------------------------------------------+
|                  PRIVACY-FIRST TELEMETRY STORE (SQLite)                          |
|  Stores ONLY: timestamp, masked_preview (e.g. P•••••!), length, score, rating,   |
|  entropy_bits, breach_status, weakness_codes. ZERO raw passwords or full hashes. |
+----------------------------------------------------------------------------------+
```

---

## 2. Mermaid Diagrams

### System Architecture

```mermaid
flowchart LR
    UI["Web UI / CLI Simulator"] -->|"POST /api/v1/analyze"| MW["FastAPI Middleware<br/>Rate Limit + CSP + Validation"]
    UI -->|"POST /api/v1/generate"| MW
    MW --> AN["PasswordAnalyzer<br/>Patterns + Entropy + NIST Check"]
    MW --> GEN["PasswordGenerator<br/>CSPRNG secrets + Diceware"]
    AN --> BR["BreachChecker<br/>Common Dict + SHA-1 Prefix"]
    BR -->|"offline / fallback"| SIM["data/simulated_hibp_ranges.json"]
    BR -->|"live / hybrid (5-char prefix)"| HIBP["HIBP Range API"]
    AN -->|"explicit audit / replay only"| DB[("SQLite Telemetry<br/>Anonymized Metadata Only")]
```

### Password Analysis Lifecycle Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Analyst
    participant UI as Web UI (app.js)
    participant API as FastAPI (/api/v1/analyze)
    participant Engine as PasswordAnalyzer
    participant Breach as BreachChecker
    participant HIBP as Range Store (Local / HIBP)

    User->>UI: Types candidate password
    UI->>API: POST /api/v1/analyze (debounced, over TLS/local)
    API->>Engine: Validate bounds & invoke analyze()
    Engine->>Breach: check(password)
    Breach->>Breach: Check common corpus + l33t normalization
    Breach->>Breach: Compute SHA-1 in memory -> split 5-char prefix + 35-char suffix
    Breach->>HIBP: Request range bucket for 5-char prefix ONLY
    HIBP-->>Breach: Return matching suffix:count candidates
    Breach->>Breach: Match 35-char suffix locally in memory
    Breach-->>Engine: BreachCheckResult (is_breached, count, prefix)
    Engine->>Engine: Detect repeats, sequences, keyboard walks, context reuse
    Engine-->>API: AnalyzeResponse (score, rating, crack times, tips)
    API-->>UI: JSON + Cache-Control: no-store
    UI-->>User: Render meter, k-Anonymity proof & remediation cards
```

---

## 3. STRIDE Threat Model & Attack Surface

- **Assets to Protect:** User candidate passwords in transit/memory, telemetry integrity, local common/breach corpora, generator CSPRNG unpredictability.
- **Trust Boundaries:** Browser <-> FastAPI API boundary; FastAPI <-> HIBP External Range API boundary; FastAPI <-> SQLite disk storage boundary.

| STRIDE Category | Threat Scenario | PassGuard Mitigation |
| --- | --- | --- |
| **Spoofing** | Attacker spoofs or intercepts HIBP responses | Strict HTTPS (`api.pwnedpasswords.com`), `User-Agent`, short timeout, safe offline fallback |
| **Tampering** | SQL injection via password/search inputs or XSS in UI | Parameterized SQLite queries (`?`), strict Pydantic validation, DOM `textContent` (zero `innerHTML`) |
| **Repudiation** | Unaudited weak password checks during compliance demos | Structured anonymized telemetry records timestamps, source, policy compliance, and weakness codes |
| **Information Disclosure** | Candidate passwords or hashes leaked in logs, browser cache, DB, or HIBP API | Zero password logging, `Cache-Control: no-store`, non-reversible masked previews in SQLite, 5-char SHA-1 prefix k-Anonymity |
| **Denial of Service** | Massive 10MB payload or request flood exhausting CPU/memory | `PASSGUARD_MAX_PASSWORD_INPUT=256` cap + per-IP sliding-window rate limiter (`429`) |
| **Elevation of Privilege** | Container breakout or arbitrary script injection | Non-root `passguard` container user, `no-new-privileges:true`, strict CSP (`script-src 'self'`) |

---

## 4. Security Framework Mapping

| Capability | MITRE ATT&CK / NIST / OWASP / CWE Reference |
| --- | --- |
| Brute-force & crack-time modeling | MITRE ATT&CK `T1110.001` (Brute Force), NIST SP 800-63B Section 5.1.1.2 |
| Dictionary, l33t, sequence & keyboard walk detection | MITRE ATT&CK `T1110.002` (Password Cracking), `CWE-521` (Weak Password Requirements) |
| Common & breached password blocking (k-Anonymity) | MITRE ATT&CK `T1110.004` (Credential Stuffing), OWASP ASVS `V2.1.7`, OWASP A07:2021 |
| Cryptographic password & Diceware generation | `CWE-338` mitigation via Python `secrets` CSPRNG (`os.urandom`) |
| Zero secret persistence & `no-store` caching | `CWE-312` (Cleartext Storage), `CWE-532` (Insertion of Sensitive Info into Log File) |

---

## 5. Assumptions, Limitations & False Positive / Negative Analysis

- **Assumptions:** PassGuard evaluates credential quality at creation/audit time; it does not replace MFA, account lockout, or server-side Argon2id hashing.
- **False Negatives:** Novel, non-English, or niche organization slang words outside `common_passwords.txt` and `simulated_hibp_ranges.json` will not be flagged unless `hibp_mode` is set to `live`/`hybrid` or added to `context_tokens`.
- **False Positives:** Very short dictionary substrings (`>=6` chars) inside a randomly generated string could occasionally match if someone uses a short random password—mitigated by requiring `len(password) <= len(root) + 4` for substring alerts and using `16+` char generation.
- **Noise Reduction:** Real-time typing (`record_telemetry=False`) does not flood the telemetry table; only explicit audit actions and simulator replays persist anonymized records.
