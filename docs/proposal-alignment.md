# Evolution & Alignment: Milestone 1 to `SRS-KH6000CMD-ENT-v3.0`

This project started life as a Milestone 1 Django + PostgreSQL security prototype (*CampusShield*) wired alongside a legacy Flask/MySQL reference app (`skillsphere/`). To bring the system into complete compliance with the final **KH6000CMD Enterprise SRS (`SRS-KH6000CMD-ENT-v3.0` — Simpsons University Secure Electronic LMS)**, we ran a structured six-phase remediation plus a Distinction P3 stretch control.

## What Changed and Why

1. **Repository Decoupling & Hygiene (Phase 1):**
   - Copied the actively rendered base templates and CSS into `lms/templates/` and `lms/static/lms/`, then deleted the entire unhardened `skillsphere/` Flask/MySQL directory (which previously held an open `/register` endpoint and loose cookie defaults).
   - Removed legacy cohort-importer scripts, stale SQLite artifacts (`campus.sqlite3`), local cache folders (`.ruff_cache/`), and internal checklists (`COURSEWORK-CHECKLIST.md`) so the repository contains a single clean, production-aligned Django + PostgreSQL codebase.
   - Unified template inheritance so `/audit/` and 2FA screens share the exact same site layout as the rest of the LMS.

2. **Authentication, RBAC & Grade Workflow Upgrades (Phase 2):**
   - Tuned Argon2id explicitly to `time_cost=3`, `memory_cost=65536` KiB, `parallelism=4` (`lms/security.py`), and added `HIBPPasswordValidator` (5-character SHA-1 k-anonymity check).
   - Expanded the role model to all five SRS roles (`ROLE_STUDENT`, `ROLE_FACULTY`, `ROLE_APPROVER`, `ROLE_ADMIN`, `SERVICE_ACCOUNT`), blocked pure `ROLE_ADMIN` accounts from modifying grades, and made privilege revocation or account deactivation kill active browser sessions and JWT families immediately.
   - Implemented the full `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` grade state machine with integer optimistic version locking (`HTTP 409 Conflict` on concurrent edits) and separation of duties between faculty markers and department approvers.

3. **Zero-Browser-Storage Sessions, Strict Cookies & Asymmetric JWTs (Phase 3):**
   - Tightened cookie defaults to `SameSite=Strict`, `HttpOnly`, `Path=/`, and `__Host-` prefixes in production (`__Host-sessionid`, `__Host-csrftoken`, `__Host-refresh_token`).
   - Added 15-minute sliding inactivity timeout, 8-hour absolute session cap, and browser device + `/24` subnet drift invalidation.
   - Built `/api/v1/` with strict Pydantic v2 allowlist schemas (`extra="forbid"`), 10-minute RS256 Bearer access tokens (rejecting `alg: none` and `HS*`), rotating single-use HttpOnly refresh cookies, refresh-replay detection (revoking the entire `RefreshTokenFamily` and deny-listing active `jti` values), and a sliding-window exponential-backoff rate limiter.

4. **Multi-Format Uploads, AES-256-GCM PII, GDPR, CISO Metrics & P3 Signed Transcripts (Phases 4 & 7):**
   - Upgraded `lms/files.py` and `deploy/apache.conf` from 5 MiB PDF-only to 10 MB PDF/DOCX/ZIP support with magic-byte validation, DOCX `[Content_Types].xml` checks, ZIP path-traversal and zip-bomb caps, and fail-closed ClamAV scanning over stdin.
   - Added `EncryptedTextField` (AES-256-GCM with fresh 96-bit nonces) for `national_id`, `phone_number`, `disciplinary_notes`, and `Grade.feedback`.
   - Built the self-service GDPR portal and API (`/privacy/`, `/privacy/export/`, `/api/v1/privacy/*`) and upgraded `/audit/` into a live CISO Security & Health Dashboard with structured JSON export (`/audit/?format=json`, `/api/v1/ciso/metrics`).
   - Implemented P3 Distinction control `M04-02`: deterministic CSV/PDF/Ed25519-signed JSON academic transcripts with public cryptographic verification at `/transcript/verify/` and `/api/v1/transcript/verify`.

5. **Reproducibility, Hybrid mTLS Gateway, SAST/DAST & Live Proof (Phase 5):**
   - Added deterministic `seed_lms` demo command, OpenAPI 3.1 spec (`docs/openapi.yaml`), Postman collection (`docs/postman_collection.json`), hybrid TLS 1.3 mTLS gateway config (`deploy/gateway-mtls.conf`), 3-2-1 WORM backup script (`deploy/backup.sh`), and Locust load profile (`tests/load/locustfile.py`).
   - Verified 55/55 automated tests on both macOS PostgreSQL 17 and Ubuntu 24.04 PostgreSQL 16, 11/11 live DAST/exploit/concurrency checks against 4-worker Gunicorn (51.49 ms median latency), 0 High/Medium Bandit issues, and 0 `pip-audit` CVEs.

## Honest Residual Limitations

- **External WebAuthn/FIDO2 passkeys:** Mandatory staff MFA is implemented with TOTP + single-use backup codes; FIDO2 hardware passkeys remain a planned next step to remove real-time phishing risk against staff OTP codes.
- **Automated OWASP ZAP container run:** Because Docker Desktop is not running on the local evaluation host, dynamic security verification used our reproducible live HTTP DAST & active exploit suite (`tests/security/exploit_dast_suite.py`) paired with live Apache ModSecurity OWASP CRS 3.3.5, ClamAV 1.5.4, and Nmap 7.94 verification on Ubuntu 24.04.5 LTS. Every OWASP ZAP baseline check (headers, CSP, cookies, CSRF, SQLi, XSS, IDOR, JWT forgery, replay) is directly tested and logged under `docs/evidence/`.
- **Off-site WORM bucket credentials:** `deploy/backup.sh` includes the `RESTIC_OFFSITE_REPOSITORY` copy step for immutable object storage, while actual cloud credentials are intentionally omitted from the repository so no real cloud API keys are provisioned or committed.
