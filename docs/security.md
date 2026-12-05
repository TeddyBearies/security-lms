# CampusShield Security Controls & Verification Summary

This document summarizes the threat model, implemented defences, and live test evidence for the **CampusShield Secure LMS**. Every control below maps directly to running code in `campus/` and `lms/` or configs under `deploy/`, and each one is backed by automated tests or live Ubuntu server verification.

## 1. Threat Model & Trust Boundaries

CampusShield protects two high-value university assets: student/staff account records and authoritative coursework and grades. Most real-world attacks on an academic LMS fall into five buckets:

1. **Credential theft & brute force:** Guessing weak passwords, stuffing breached credentials, or compromising a teacher/admin account that has no second factor.
2. **Session & token hijacking:** Stealing tokens out of browser storage via XSS, sniffing cookies over downgrade links, forging `alg: none` or `HS256` JWTs, or replaying a captured refresh cookie.
3. **Broken access control & grade tampering:** Students trying horizontal IDOR against classmates' work, teachers editing already approved grades, or IT admins quietly changing marks.
4. **Malicious uploads:** Sending disguised executables, path-traversal ZIP archives (`../`), zip bombs, or malware-infected PDFs and DOCX files.
5. **Audit erasure & data-at-rest exposure:** Reading sensitive text directly from a leaked SQL dump, or wiping rows from `lms_audit` to cover unauthorized actions.

Our architecture separates the system across clear trust boundaries (`docs/diagrams/actual-pdf-data-flow.svg` and `docs/diagrams/proposed-expansion-network.svg`): the client browser/API caller, Apache 2.4 + ModSecurity OWASP CRS, loopback Gunicorn running under the unprivileged `campusshield` OS account, local ClamAV, and Unix-socket-only PostgreSQL.

## 2. Implemented Controls

### Identity, Passwords & Rate Limiting
- **Tuned Argon2id (`lms/security/passwords.py`):** `TunedArgon2PasswordHasher` runs first in `PASSWORD_HASHERS` with `time_cost=3`, `memory_cost=65536` (64 MiB), and `parallelism=4`, plus a 12-character minimum.
- **Standalone Offline Operation (`campus/settings.py`):** `HIBPPasswordValidator` (5-character SHA-1 k-anonymity check) is built in and unit-tested, but stays off by default (`CAMPUS_HIBP=0`) so routine campus sign-ins never depend on external internet services.
- **Mandatory Staff MFA (`lms/policy.py`, `lms/middleware.py`, `lms/views/api/auth.py`):** Teachers, Department Managers, and IT Administrators must enroll and verify TOTP (`django-two-factor-auth`) on both the web portal and `/api/v1/auth/login`, backed by single-use static backup codes.
- **Operator Recovery & Instant Revocation (`lms/management/commands/recovery_link.py`, `lms/security/tokens.py`):** Only members of the `campusshield-recovery` OS group can issue 15-minute single-use recovery links. Disabling an account, revoking a privilege, completing recovery, or running `--lost-authenticator` immediately deletes active Django sessions, revokes every `RefreshTokenFamily`, and adds live access `jti` values to `RevokedToken`.
- **Throttling & Backoff (`lms/security/rate_limit.py`, `lms/views/accounts.py`):** Web logins use `django-axes` (5 failures trigger lockout). API login, refresh, and recovery endpoints enforce a 15-minute sliding window with exponential backoff and a 15-minute lockout at 5 attempts (`HTTP 429` + `Retry-After`).

### Eight-Role RBAC & Grade Workflow Locks
- CampusShield enforces all 8 proposal boundaries (`Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, `Recovery Operator`) strictly server-side in `lms/policy.py`.
- Pure IT Administrators manage infrastructure, staff privileges, privacy anonymisation, and audit views, but are explicitly blocked (`HTTP 403`) from modifying or approving academic grades.
- Grades move through `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` with integer optimistic version locking (`HTTP 409 Conflict` on stale concurrent writes) inside `SELECT ... FOR UPDATE` transactions. Nobody can ever mark or approve their own submission.

### Browser Sessions, Strict Cookies & Asymmetric JWTs
- **Zero browser storage for tokens:** Access tokens live in memory/JSON responses only; refresh tokens never appear in JSON bodies and are set strictly via an `HttpOnly`, `SameSite=Strict`, `Path=/` cookie (`__Host-refresh_token` with `Secure` in production).
- **Hardened HTTP headers (`lms/middleware.py`, `campus/settings.py`):** Every response sets `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and production HSTS (`max-age=31536000; includeSubDomains; preload`).
- **RS256/EdDSA JWTs & Replay Kill Switch (`lms/security/tokens.py`):** Explicitly allows only `["RS256", "EdDSA"]` (blocking `alg: none` and `HS256`), binds 10-minute access tokens to a `dfp` device fingerprint (`SHA-256(browser_family + /24_subnet)`), and hashes rotating single-use refresh tokens with SHA-256. Presenting a spent refresh cookie triggers `token.replay_detected`, kills the entire `RefreshTokenFamily`, and deny-lists active access `jti` values immediately.
- **Session Timeouts & Drift (`lms/middleware.py`):** Browser sessions enforce a 15-minute idle timeout, an 8-hour hard cap, and device/`/24` subnet drift invalidation (`session.device_drift`).
- **Strict API Input Schemas (`lms/views/api/common.py`):** Every `/api/v1/` JSON body validates against a Pydantic v2 `StrictSchema` (`ConfigDict(extra="forbid")`), rejecting unknown fields with `HTTP 400`.

### Private Multi-Format Uploads (`lms/files.py`)
- Accepts `.pdf`, `.docx`, and `.zip` up to 10 MB per file (100 MB per owner; 12 MB Apache body cap).
- Checks magic bytes (`%PDF-`...`%%EOF` or `PK\x03\x04`), DOCX `[Content_Types].xml`, ZIP path traversal (`../`), and a 50 MB uncompressed zip-bomb cap before streaming raw bytes over stdin to `clamdscan --no-summary -` fail-closed.
- Stores clean files outside the webroot under UUIDv4 names (`0700` directory) and re-verifies SHA-256 before every download.

### Encryption, Privacy & Signed Transcripts
- **AES-256-GCM Field Encryption (`lms/security/encryption.py`):** `EncryptedTextField` encrypts sensitive text fields (including `Grade.feedback`) with a fresh 96-bit random nonce per write (`gcm1:...`). Raw PostgreSQL tests confirm plaintext never appears in those columns.
- **Privacy Rights (`lms/views/privacy.py`):** Supports Egypt PDPL 151/2020 (and conditional GDPR/FERPA) via self-service JSON/PDF personal data exports and audited admin anonymisation.
- **Ed25519 Signed Transcripts (`lms/security/transcripts.py`):** Students export deterministic `PUBLISHED`-only transcripts as CSV, PDF, or Ed25519-signed JSON; `/transcript/verify/` and `/api/v1/transcript/verify` catch any single-character grade change immediately.

### Append-Only Audit Trail & Database Hardening
- Structured JSON events write to `lms_audit` and the `campusshield.audit` logger (`timestamp`, `actor_id`, `role`, `action`, `resource_id`, `ip`, `outcome`, `details`).
- `deploy/runtime-grants.sql` revokes `CREATE` on schema `public` and revokes `UPDATE`/`DELETE`/`TRUNCATE` on `lms_audit` from the `campusshield` runtime PostgreSQL role.
- `/audit/` and `/api/v1/ciso/metrics` display 24-hour failed logins, RBAC denials, token replay alerts, active session/family counts, and latest verified backup status.

## 3. Live Verification Results

All sanitized evidence outputs are stored under `docs/evidence/`:

- **Automated Tests (`lms/test*.py`):** **56 / 56 passed** on macOS PostgreSQL 17 and Ubuntu 24.04.5 LTS PostgreSQL 16.
- **Django Production Deployment Check:** `manage.py check --deploy` reports **0 issues (0 silenced)** on Ubuntu 24.04.
- **SAST (`docs/evidence/bandit-report.txt`):** Bandit 1.9.4 reports **0 High** and **0 Medium** findings.
- **Dependency Audit (`docs/evidence/pip-audit-report.txt`):** `pip-audit 2.10.1` against `requirements.txt` reports **No known vulnerabilities found**.
- **Live DAST, Exploit & Concurrency Suite (`docs/evidence/dast-exploit-report.json`):** **11 / 11 passed** against 4-worker Gunicorn (passive headers/CSP, CSRF `403`, Pydantic extra-field `400`, `alg: none` & `HS256` `401`, vertical IDOR `403`, device drift `401`, SQLi/XSS rejection, Ed25519 tamper catch, refresh-replay family revocation, and 200 concurrent requests with **0 errors**, **56.05 ms** median latency, **61.82 ms** p95, **343.1 req/s**).
- **Live Hardened Ubuntu 24.04.5 LTS Stack (`docs/evidence/ubuntu-live-verification.txt`):** ModSecurity OWASP CRS 3.3.5 returned `HTTP 403` on SQLi and XSS probes; ClamAV 1.5.4 caught the EICAR test stream (`Eicar-Test-Signature FOUND`); Nmap 7.94 confirmed only ports `22`, `443`, and loopback `8100` open (PostgreSQL `5432` closed).
