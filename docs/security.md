# Security Controls & Verification Summary

This document outlines the main threats we designed CampusShield around, how each layer of defense works in code and on the Ubuntu host, and what we verified in testing.

## 1. Threat Model

A university LMS usually gets hit in five predictable ways:

1. **Password guessing & weak staff logins:** Brute-force attempts, reused passwords from public breaches, or compromised lecturer/admin accounts that only rely on a password.
2. **Session theft & CSRF:** Grabbing cookies over plain HTTP, replaying a stolen session cookie from another machine, or tricking a logged-in user's browser into submitting a forged form.
3. **Access-control bugs & grade tampering:** Students trying to download a classmate's coursework, teachers altering marks after submission, or IT admins editing academic grades.
4. **Malicious uploads:** Disguised executables, path-traversal ZIP files (`../`), zip bombs, or infected PDF/DOCX attachments.
5. **Audit tampering & exposed data at rest:** Reading private marking feedback straight out of a leaked SQL dump, or deleting rows from `lms_audit` to cover tracks.

Because CampusShield is a traditional server-rendered Django app, we stuck with **server-side PostgreSQL sessions** instead of browser JWTs. That avoids storing tokens in JavaScript, cuts out refresh-token complexity, and lets us kill a session immediately on the server whenever an account is disabled or a device is lost.

## 2. How Each Layer Works

### Accounts, Passwords & Throttling
- **Argon2id hashing (`lms/security/passwords.py`):** `TunedArgon2PasswordHasher` runs first (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`) with a 12-character minimum password length.
- **Offline-first breach screening (`campus/settings.py`):** `HIBPPasswordValidator` (5-character SHA-1 prefix k-anonymity check) is built in and tested, but stays off by default (`CAMPUS_HIBP=0`) so routine sign-ins never depend on external internet access.
- **Mandatory staff MFA (`lms/security/permissions.py`, `lms/security/middleware.py`):** `StaffMFAMiddleware` forces teachers, department managers, IT admins, and read-only reviewers to enrol and verify TOTP (`django-two-factor-auth`), backed by single-use static codes, and blocks `two_factor:disable`.
- **Named-operator recovery & instant session kill (`lms/management/commands/recovery_link.py`, `lms/security/sessions.py`):** Named operators in the `campusshield-recovery` OS group can issue 15-minute single-use links from the CLI. Department managers can also issue activation and password-reset links for eligible accounts in their department after an in-person ID check. Authenticator resets require the operator CLI. Disabling an account, revoking a staff role, finishing recovery, anonymising an account, or running `--lost-authenticator` calls `revoke_user_sessions()` to wipe that user's active Django sessions immediately.
- **Brute-force protection (`campus/settings.py`, `lms/security/rate_limit.py`):** Sign-in locks out after 5 failures via `django-axes`. Repeated invalid `/recovery/` guesses hit a sliding-window exponential backoff limiter (`HTTP 429` + `Retry-After`).

### Roles & Multi-Stage Grade Approval
- All eight CampusShield roles (`Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, and OS `Recovery Operator`) are enforced server-side in `lms/security/permissions.py` and the views.
- Pure IT admins handle staff access, privacy anonymisation, and audit logs, and can't mark or approve coursework.
- Grades move through `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` inside row-locked transactions (`SELECT ... FOR UPDATE`). Once submitted, teacher edits return `HTTP 409`, stale concurrent saves are blocked by `grade_version` and `submission_document_id` checks, and nobody can mark or approve their own submission.

### Browser Sessions, Cookies & Security Headers
- **Cookies (`campus/settings.py`):** In production, `__Host-sessionid` uses `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`, and `__Host-csrftoken` uses `Secure`, `SameSite=Strict`, and `Path=/`.
- **Session limits (`lms/security/middleware.py`, `lms/security/fingerprint.py`):** `SessionSecurityMiddleware` enforces a 15-minute idle timeout (via `SESSION_COOKIE_AGE`), an 8-hour absolute session cap, and browser-family + `/24` subnet drift detection (`session.device_drift`).
- **Headers & CSRF logging (`lms/security/middleware.py`, `lms/views/accounts.py`):** `SecurityHeadersMiddleware` adds `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, plus `X-Frame-Options: DENY` and production HSTS preload. Failed CSRF checks log `csrf.denied` and render `pages/csrf_error.html` (`403`).

### Private Coursework Uploads (`lms/security/uploads.py`)
- Accepts `.pdf`, `.docx`, and `.zip` up to 10 MB per file (100 MB per user; 12 MB Apache body cap).
- Checks extensions, magic bytes (`%PDF-`…`%%EOF` or `PK\x03\x04`), DOCX `[Content_Types].xml`, ZIP traversal (`../`), and a 50 MB decompressed limit, then streams the exact bytes over stdin to `clamdscan --no-summary -` fail-closed.
- Saves clean uploads outside the webroot under random UUIDv4 names (`0700` folder) and re-checks SHA-256 hashes before every download.

### Field Encryption & Append-Only Audit Log
- `Grade.feedback` uses `EncryptedTextField` (`lms/security/encryption.py`), which encrypts values with AES-256-GCM and a fresh random 96-bit nonce per write (`gcm1:...`).
- Structured JSON events write to `lms_audit` and the `campusshield.audit` logger. [deploy/runtime-grants.sql](../deploy/runtime-grants.sql) revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `lms_audit` from the `campusshield` database user.
- `/audit/` (and `/audit/?format=json`) surfaces 24-hour failed logins, access denials, drift alerts, active sessions, and latest backup status.

## 3. Verification Evidence

Evidence logs are kept in `docs/evidence/`:

- **Automated tests (`lms/tests/`):** 35 focused tests covering auth, recovery, MFA, courses, uploads, grade locking, RBAC, AES-256-GCM encryption, privacy exports/anonymisation, and audit hygiene.
- **Django deploy check:** `manage.py check --deploy` passes with **0 errors and 0 warnings**.
- **Static analysis (`docs/evidence/bandit-report.txt`):** Bandit 1.9.4 reported **0 High** and **0 Medium** issues. The report includes the application and test suite.
- **Live web exploit & concurrency suite (`tests/security/exploit_dast_suite.py`, baseline in `docs/evidence/dast-exploit-report.json`):** 9/9 checks passed against 4-worker Gunicorn (headers, cookie flags, `/register/` `404`, CSRF `403`, vertical privilege escalation `403`, hijacked-cookie drift `302`, SQLi/XSS rejection, `/recovery/` `429`, and 200 concurrent `/profile/` requests with 0 errors, 63.83 ms median, 72.22 ms p95, 304.4 req/s).
- **Live Ubuntu 24.04.5 LTS stack (`docs/evidence/ubuntu-live-verification.txt`):** ModSecurity returned `403` on SQLi and XSS probes, ClamAV 1.5.4 caught the EICAR test stream (`FOUND`), PostgreSQL grants confirmed `lms_audit` is insert/select only for `campusshield`, and only ports `22`, `443`, and loopback `8000`/`8100` were listening.
- **Dependency audit (`docs/evidence/pip-audit-report.txt`):** The report records the result for the dependencies resolved from `requirements.txt`.
