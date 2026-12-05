# CampusShield Security Controls & Verification Summary

This note walks through the threats facing CampusShield, the technical controls running across the web app, database, and Ubuntu host, and the live verification evidence stored in `docs/evidence/`.

## 1. Threat Model & Why We Kept It Server-Rendered

CampusShield protects two high-value university assets: student/staff accounts and official coursework and grades. Most attacks on a campus LMS fall into five predictable patterns:

1. **Credential theft & brute force:** Guessing weak passwords, stuffing breached credentials, or compromising a lecturer/admin account that lacks a second factor.
2. **Session hijacking & CSRF:** Stealing browser cookies over downgrade links, replaying a captured session from another machine, or forging cross-site form submissions.
3. **Broken access control & grade tampering:** Students attempting horizontal IDOR against classmates' submissions, teachers editing already submitted or locked marks, or IT administrators quietly altering grades.
4. **Malicious uploads:** Sending disguised executables, path-traversal ZIP archives (`../`), zip bombs, or malware-infected PDFs and DOCX documents.
5. **Audit erasure & data-at-rest exposure:** Reading private marking feedback straight from a leaked SQL dump, or wiping rows from `lms_audit` to hide unauthorized actions.

Because CampusShield is a traditional server-rendered Django application (not a JavaScript SPA or mobile app), we intentionally use **server-side PostgreSQL sessions** rather than browser JWTs. That choice removes an entire class of token-storage, algorithm-confusion, and client-side revocation complexity while keeping the codebase smaller, cleaner, and easier to audit.

## 2. Core Controls Implemented

### Identity, Passwords & Rate Limiting
- **Tuned Argon2id (`lms/security/passwords.py`):** `TunedArgon2PasswordHasher` runs first with `time_cost=3`, `memory_cost=65536` (64 MiB), and `parallelism=4`, plus a 12-character minimum.
- **Standalone Offline Default (`campus/settings.py`):** `HIBPPasswordValidator` (5-character SHA-1 k-anonymity check) is built in and unit-tested, and stays off by default (`CAMPUS_HIBP=0`) so campus sign-in never depends on external internet access.
- **Mandatory Staff MFA (`lms/policy.py`, `lms/middleware.py`):** Teachers, Department Managers, IT Administrators, and read-only reviewers must enroll and verify TOTP (`django-two-factor-auth`), backed by single-use static backup codes.
- **Named-Operator Recovery & Instant Session Kill (`lms/management/commands/recovery_link.py`, `lms/security/sessions.py`):** Only members of the `campusshield-recovery` OS group can issue 15-minute single-use recovery links. Disabling an account, revoking a staff privilege, completing recovery, anonymising an account, or running `--lost-authenticator` calls `revoke_user_sessions()` to delete every active Django `Session` row for that user immediately.
- **Throttling (`lms/security/rate_limit.py`, `lms/views/accounts.py`):** Web login uses `django-axes` (5 failures trigger lockout). Invalid `/recovery/` link probes hit our sliding-window exponential-backoff limiter (`HTTP 429` + `Retry-After`).

### Eight-Role RBAC & Multi-Stage Grade Locks
- All 8 CampusShield boundaries (`Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, `Recovery Operator`) are enforced server-side in `lms/policy.py`.
- Pure IT Administrators manage staff privileges, privacy anonymisation, and audit logs, and are blocked from marking or approving grades.
- Grades move strictly through `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` inside `SELECT ... FOR UPDATE` transactions. Once submitted, faculty edits return `HTTP 409 Conflict`, stale concurrent `grade_version` saves are rejected, and nobody can ever mark or approve their own submission.

### Browser Sessions, Strict Cookies & HTTP Headers
- **Hardened cookies (`campus/settings.py`):** Production sets `__Host-sessionid` and `__Host-csrftoken` with `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`. Nothing sensitive is ever written to `localStorage` or `sessionStorage`.
- **Session timeouts & drift (`lms/middleware.py`, `lms/security/fingerprint.py`):** Enforces a 15-minute sliding inactivity timeout, an 8-hour hard absolute ceiling, and browser-family + `/24` subnet drift invalidation (`session.device_drift`).
- **Response headers & CSRF logging (`lms/middleware.py`, `lms/views/accounts.py`):** Every response carries `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and production HSTS preload. Blocked CSRF submissions log `csrf.denied` to `lms_audit` and render `lms/csrf_error.html` (`403`).

### Private Multi-Format Uploads (`lms/files.py`)
- Accepts `.pdf`, `.docx`, and `.zip` up to 10 MB per file (100 MB per owner; 12 MB Apache body cap).
- Verifies extension allowlists, magic bytes (`%PDF-`...`%%EOF` or `PK\x03\x04`), DOCX `[Content_Types].xml`, ZIP path traversal (`../`), and a 50 MB uncompressed zip-bomb cap before streaming exact bytes over stdin to `clamdscan --no-summary -` fail-closed.
- Saves clean files outside the webroot under UUIDv4 names (`0700` directory) and re-verifies SHA-256 before every download.

### Data Minimisation, AES-256-GCM Encryption & Privacy Portal
- **Minimisation:** CampusShield collects zero national IDs or phone numbers.
- **AES-256-GCM (`lms/security/encryption.py`):** `EncryptedTextField` encrypts `Grade.feedback` with a fresh 96-bit random nonce per write (`gcm1:...`). Raw PostgreSQL queries confirm plaintext never hits disk in that column.
- **Privacy Portal (`lms/views/privacy.py`):** Supports Egypt PDPL 151/2020 (and conditional GDPR/FERPA) via self-service JSON/PDF personal data exports and audited admin anonymisation.

### Append-Only Audit Trail & Database Hardening
- Structured JSON events write to `lms_audit` and the `campusshield.audit` logger (`timestamp`, `actor_id`, `role`, `action`, `resource_id`, `ip`, `outcome`, `details`).
- `deploy/runtime-grants.sql` revokes `CREATE` on schema `public` and revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `lms_audit` from the `campusshield` runtime PostgreSQL role.
- `/audit/` (with `?format=json`) surfaces live 24-hour failed logins, RBAC denials, session drift alerts, active browser sessions, and latest backup status.

## 3. Verification Results

All sanitized evidence outputs live under `docs/evidence/`:

- **Automated Tests (`lms/test*.py`):** **50 / 50 passed** on macOS PostgreSQL 17 and Ubuntu 24.04.5 LTS PostgreSQL 16.
- **Django Production Deployment Check:** `manage.py check --deploy` reports **0 issues (0 silenced)** on Ubuntu 24.04.
- **SAST (`docs/evidence/bandit-report.txt`):** Bandit 1.9.4 reports **0 High** and **0 Medium** findings.
- **Dependency Audit (`docs/evidence/pip-audit-report.txt`):** `pip-audit 2.10.1` against our lean 8-package `requirements.txt` reports **No known vulnerabilities found**.
- **Live Web DAST, Exploit & Concurrency Suite (`docs/evidence/dast-exploit-report.json`):** **9 / 9 passed** against 4-worker Gunicorn (passive headers/CSP, `/register/` `404`, CSRF `403`, real web login, student IDOR `403`, hijacked-cookie device drift invalidation `302`, SQLi/XSS rejection, recovery `429` throttling, and 200 concurrent authenticated requests to `/profile/` with **0 errors**, **63.83 ms** median latency, **72.22 ms** p95, **304.4 req/s**).
- **Live Hardened Ubuntu 24.04.5 LTS Stack (`docs/evidence/ubuntu-live-verification.txt`):** ModSecurity OWASP CRS 3.3.5 returned `HTTP 403` on SQLi and XSS probes; ClamAV 1.5.4 caught the EICAR test stream (`Eicar-Test-Signature FOUND`); Nmap 7.94 confirmed only ports `22`, `443`, and loopback `8100` open (PostgreSQL `5432` closed).
