# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Built-In Self-Hardening Controls

PassGuard is engineered around strict credential-handling hygiene:

1. **Zero Secret Persistence:** Raw candidate passwords and full cryptographic hashes are never logged or written to SQLite. Only non-reversible masked previews and aggregate policy metrics are stored when telemetry logging is explicitly triggered.
2. **k-Anonymity Breach Verification:** During breach checks, SHA-1 hashing occurs in memory and only the 5-character hexadecimal prefix (`prefix*`) is queried against the local simulated corpus or the Have I Been Pwned Range API.
3. **Cache & Browser Protections:** `/api/v1/analyze` and `/api/v1/generate` emit `Cache-Control: no-store, max-age=0` alongside `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a strict `Content-Security-Policy` (`script-src 'self'`, `style-src 'self'`).
4. **Abuse & DoS Bounds:** Input lengths are strictly bounded (`PASSGUARD_MAX_PASSWORD_INPUT=256`), SQLite queries are 100% parameterized, and per-IP sliding-window rate limiting guards `/api/*`.
5. **Non-Root Containerization:** The production `Dockerfile` executes as an unprivileged `passguard` user.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Contact the maintainer privately via GitHub Security Advisories or email listed on the repository profile.
2. Include reproduction steps, affected endpoint/module, and potential impact.
3. Expect an initial acknowledgment within 72 hours and a coordinated fix timeline.
