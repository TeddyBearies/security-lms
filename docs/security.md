# Security Architecture & Verification Summary

This document walks through how the Simpsons University Secure LMS handles real threats across the application, API, database, and operating-system layers. Everything described here maps directly to code running in `campus/` and `lms/` or configs deployed under `deploy/`, and every control has a matching automated test or live server check.

## 1. Threat Model & Trust Boundaries

An academic LMS sits on top of two high-value assets: personal student/staff records (names, national IDs, phone numbers, disciplinary notes) and authoritative grades. Attackers usually go after this kind of platform in five predictable ways:

1. **Credential theft and takeover:** Password reuse from public breaches, brute-force guesses against login or recovery links, or stealing a staff account that lacks multi-factor authentication.
2. **Session and token hijacking:** Pulling JWTs out of `localStorage` via XSS, sniffing cookies over downgrade links, forging `alg: none` or `HS256` tokens, or replaying a captured refresh token.
3. **Broken access control and grade tampering:** Students trying horizontal IDOR against classmates' submissions, faculty editing grades after departmental sign-off, or an IT admin quietly altering marks.
4. **Malicious file uploads:** Uploading web shells, disguised executables, path-traversal ZIP archives (`../`), zip bombs, or malware-laced PDFs and DOCX documents.
5. **Audit erasure and data-at-rest exposure:** Reading sensitive PII directly from a leaked database dump, or wiping rows from the audit table to hide unauthorized changes.

Our architecture separates the system into clear trust boundaries (illustrated in `docs/diagrams/actual-pdf-data-flow.svg` and `docs/diagrams/proposed-expansion-network.svg`): the untrusted client browser/API caller, the Apache 2.4 + ModSecurity WAF reverse proxy, the unprivileged Django/Gunicorn process, the local ClamAV daemon, and the Unix-socket-only PostgreSQL database.

## 2. Core Controls Implemented

### Identity, Passwords & Rate Limiting (`M01`, `M08-02`)
- **Argon2id Tuning (`lms/security.py`):** `TunedArgon2PasswordHasher` sits first in `PASSWORD_HASHERS` with `time_cost=3`, `memory_cost=65536` (64 MiB), and `parallelism=4`, meeting OWASP Password Storage guidance while keeping login latency practical.
- **Breach Screening (`lms/security.py`):** `HIBPPasswordValidator` hashes candidate passwords locally with SHA-1, sends only the first 5 hex characters to the Have I Been Pwned range API (k-anonymity), and blocks any password found in public leaks.
- **Mandatory Staff MFA (`lms/policy.py`, `lms/middleware.py`, `lms/views/api.py`):** Faculty, Approvers, and Admins must enroll and verify a TOTP authenticator (`django-two-factor-auth`) on both the web UI and `/api/v1/auth/login`.
- **Throttling & Backoff (`lms/jwt_auth.py`, `lms/views/accounts.py`):** Web logins use `django-axes` (5 failures trigger lockout). API login, refresh, and recovery endpoints use `AuthRateLimit` with a 15-minute sliding window, exponential backoff on repeated failures, and a full 15-minute lockout at 5 attempts (`HTTP 429` with `Retry-After`).
- **Immediate Revocation (`lms/jwt_auth.py`, `lms/views/registry.py`, `lms/management/commands/recovery_link.py`):** Disabling an account, revoking a staff privilege, completing recovery, or running `recovery_link --lost-authenticator` immediately deletes active Django sessions, revokes every `RefreshTokenFamily`, and adds live access-token `jti` values to `RevokedToken`.

### Server-Side RBAC & Multi-Stage Grade Locks (`M01-01`, `M03-03`, `M03-04`)
- Five explicit roles exist on `Account`: `ROLE_STUDENT`, `ROLE_FACULTY`, `ROLE_APPROVER`, `ROLE_ADMIN`, and `SERVICE_ACCOUNT`.
- Pure `ROLE_ADMIN` accounts manage infrastructure, security telemetry, and GDPR erasure approvals, but they are explicitly blocked (`HTTP 403`) from modifying or approving academic grades.
- Grades move strictly through `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED`. Faculty can edit `DRAFT` grades and submit them. Only a scoped department `ROLE_APPROVER` can lock (`APPROVED_LOCKED`) or publish (`PUBLISHED`) a grade, and nobody can ever mark or approve their own submission.
- Every grade update checks an integer `version` field inside a `SELECT ... FOR UPDATE` database transaction; concurrent stale writes return `HTTP 409 Conflict`.

### Browser Sessions, Strict Cookies & Asymmetric JWTs (`M05`, `M06`)
- **Zero browser storage for tokens:** Access tokens stay strictly in memory/JSON responses; refresh tokens are never returned in JSON bodies and live only in an `HttpOnly`, `SameSite=Strict`, `Path=/` cookie (`__Host-refresh_token` with `Secure` in production).
- **Hardened HTTP headers (`lms/middleware.py`, `campus/settings.py`):** Every response carries `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and production HSTS (`max-age=31536000; includeSubDomains; preload`).
- **Asymmetric RS256/EdDSA JWTs (`lms/jwt_auth.py`):** Verification allows only `["RS256", "EdDSA"]`, rejecting `alg: none` and `HS256` algorithm confusion attempts outright. Access tokens expire in 10 minutes and carry a `dfp` device fingerprint (`SHA-256(browser_family + /24_subnet)`).
- **Refresh Rotation & Replay Kill Switch (`lms/jwt_auth.py`):** Refresh cookies are single-use and stored hashed (SHA-256) in `RefreshTokenRecord`. If a spent refresh token is presented again, the server treats it as token theft, revokes the entire `RefreshTokenFamily`, deny-lists every issued access `jti` in that family, and writes a `token.replay_detected` alert to the audit log.
- **Session Timeouts & Drift (`lms/middleware.py`):** Browser sessions enforce a 15-minute sliding inactivity timeout (`SESSION_COOKIE_AGE = 900`), an 8-hour hard absolute ceiling (`SESSION_ABSOLUTE_TIMEOUT = 28800`), and device/subnet drift invalidation (`session.device_drift`).
- **Strict API Input Validation (`lms/views/api.py`):** Every JSON endpoint validates its request body against a Pydantic v2 `StrictSchema` configured with `ConfigDict(extra="forbid")`, rejecting unknown mass-assignment fields with `HTTP 400`.

### Multi-Format Private Uploads (`M02`)
- `lms/files.py` accepts `.pdf`, `.docx`, and `.zip` up to 10 MB per file (100 MB per owner).
- PDFs must match `%PDF-` ... `%%EOF`. DOCX and ZIP files are unpacked safely in memory to verify `PK\x03\x04` headers, reject `../` or absolute paths, cap total decompressed size at 50 MB (anti-zip-bomb), and confirm `[Content_Types].xml` on `.docx`.
- Raw bytes are piped over `stdin` to `clamdscan --no-summary -` with zero shell invocation. If ClamAV finds malware or is offline, the upload fails closed.
- Clean files are saved outside the webroot under UUIDv4 names (`0700` directory) and re-hashed (SHA-256) before every download.

### Data Protection, GDPR & Signed Transcripts (`M04`, `M07`)
- **AES-256-GCM Field Encryption (`lms/security.py`):** `EncryptedTextField` encrypts `Account.national_id`, `Account.phone_number`, `Account.disciplinary_notes`, and `Grade.feedback` with AES-256-GCM using a fresh 96-bit random nonce on every write (`gcm1:...`). Raw PostgreSQL queries confirm plaintext never hits disk in those columns.
- **GDPR Data Subject Rights (`lms/views/privacy.py`, `lms/views/api.py`):** Learners can export their personal data as JSON or PDF and submit an erasure request. `ROLE_ADMIN` can execute audited anonymisation that wipes PII, disables the account, and revokes all active sessions and JWT families.
- **Ed25519-Signed Transcripts (`M04-02` P3):** Students can export deterministic `PUBLISHED`-only transcripts as CSV, PDF, or Ed25519-signed JSON. Anyone can verify authenticity at `/transcript/verify/` or `POST /api/v1/transcript/verify`; changing even a single grade breaks both the cryptographic signature and the `TranscriptRecord` registry match.

### Auditability & Database Hardening (`M09`, `M10`)
- Every security event writes a structured JSON record to `lms_audit` and the `campusshield.audit` logger (`timestamp`, `actor_id`, `role`, `action`, `resource_id`, `ip`, `outcome`, `details`).
- `deploy/runtime-grants.sql` revokes schema-creation rights and strips `UPDATE`/`DELETE` on `lms_audit` from the runtime PostgreSQL role `campusshield`, enforcing append-only logging directly inside PostgreSQL.
- `/audit/` and `/api/v1/ciso/metrics` display 24-hour failed logins, RBAC denials, token replay alerts, active session/family counts, and the latest verified `BackupStatus`.

## 3. Verification Results

All evidence logs are saved under `docs/evidence/`:

- **Automated Security Tests (`lms/test*.py`):** 55/55 passing on macOS PostgreSQL 17 and 55/55 passing in 6.84 s on Ubuntu 24.04.5 LTS PostgreSQL 16.
- **Django Production Deployment Check:** `manage.py check --deploy` reports `0 issues (0 silenced)` on Ubuntu 24.04.
- **SAST (`docs/evidence/bandit-report.txt`):** Bandit 1.9.4 scanned 3,916 lines with **0 High** and **0 Medium** issues (5 Low false positives, such as `"token_type": "Bearer"`).
- **Dependency Audit (`docs/evidence/pip-audit-report.txt`):** `pip-audit 2.10.1` against pinned `requirements.txt` reported **No known vulnerabilities found**.
- **Live DAST, Exploit & Concurrency Suite (`docs/evidence/dast-exploit-report.json`):** 11/11 checks passed against 4-worker Gunicorn, covering passive headers/CSP, CSRF rejection (`403`), Pydantic extra-field rejection (`400`), `alg: none` & `HS256` rejection (`401`), vertical IDOR block (`403`), device-drift rejection (`401`), SQLi/XSS rejection, Ed25519 tamper detection, refresh-token replay family revocation, and 200 concurrent authenticated requests (`0` errors, **51.49 ms** median latency, **63.81 ms** p95, **367.7 req/s**).
- **Live Hardened Ubuntu Stack (`docs/evidence/ubuntu-live-verification.txt`):** Apache 2.4 + ModSecurity 2.9.7 / OWASP CRS 3.3.5 returned `HTTP 403` on live SQLi and XSS probes; ClamAV 1.5.4 caught the EICAR test stream (`Eicar-Test-Signature FOUND`); Nmap 7.94 confirmed only ports `22`, `443`, and loopback `8100` open (PostgreSQL `5432` closed on TCP).
