# CampusShield Secure LMS

CampusShield is a hardened, server-rendered Django 5.2 and PostgreSQL learning management system built for **KH6000CMD Security of Systems**. It runs standalone on an Ubuntu 24.04 server in Egypt with zero dependency on external internet services for daily teaching or sign-in, backed up to a separate encrypted Samsung T7 drive.

Rather than bolting on unused SPA APIs or browser JWTs, CampusShield keeps the architecture lean and focused: every security control in this repository protects the live web application directly, reducing the attack surface while giving instant server-side session revocation.

## What Is Implemented

- **Authentication & Eight-Role Separation (`campus/`, `lms/policy.py`, `lms/security/`):**
  - Tuned Argon2id password hashing (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`) with a 12-character minimum. Optional HIBP k-anonymity breach checking (`HIBPPasswordValidator`) is built in and tested, and stays off by default (`CAMPUS_HIBP=0`) so campus LAN logins stay completely offline.
  - No public self-registration. Department managers create accounts and named OS-group operators (`campusshield-recovery`) issue 15-minute single-use activation or recovery links.
  - Mandatory TOTP MFA (`django-two-factor-auth`) with single-use static backup codes for teachers, department managers, and IT administrators.
  - Eight CampusShield role boundaries (`Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, and OS `Recovery Operator`) enforced server-side. Pure IT administrators cannot edit or approve academic grades.
  - Multi-stage grade approval (`DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED`) with optimistic version checks (`HTTP 409 Conflict`) so teachers cannot edit submitted or locked marks and concurrent reviewers cannot silently overwrite each other.
- **Hardened Server Sessions, Strict Cookies & Rate Limiting (`lms/middleware.py`, `lms/security/sessions.py`):**
  - Server-side PostgreSQL sessions instead of browser JWTs — zero tokens in `localStorage` or `sessionStorage`, and instant logout/revocation when an account is disabled, loses privileges, completes recovery, or runs `--lost-authenticator`.
  - Production cookies use `__Host-` prefixes (`__Host-sessionid`, `__Host-csrftoken`) with `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`.
  - 15-minute sliding idle timeout, 8-hour hard absolute session ceiling, and browser/subnet drift invalidation (`session.device_drift`).
  - Strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, HSTS preload, and custom CSRF failure logging (`csrf.denied`).
  - `django-axes` (5 login failures trigger lockout) plus sliding-window exponential backoff on `/recovery/` (`HTTP 429` + `Retry-After`).
- **Private Multi-Format Coursework Uploads (`lms/files.py`, `deploy/apache.conf`):**
  - Accepts PDF, DOCX, and ZIP coursework up to 10 MB per file (100 MB per owner; 12 MB Apache body cap).
  - Validates extension allowlists, magic bytes, DOCX `[Content_Types].xml`, ZIP path traversal (`../`), and a 50 MB decompressed zip-bomb cap before streaming exact bytes over stdin to ClamAV (`clamdscan --no-summary -`) fail-closed.
  - Stores clean files outside the webroot under UUIDv4 names (`0700` directory) and re-verifies SHA-256 hashes before every download.
- **Data Minimisation, AES-256-GCM Encryption & Privacy Portal (`lms/security/encryption.py`, `lms/views/privacy.py`):**
  - Strict data minimisation: CampusShield collects zero national IDs or phone numbers.
  - Encrypts `Grade.feedback` at the column layer with AES-256-GCM and a fresh 96-bit random nonce per write (raw PostgreSQL queries confirm only `gcm1:...` ciphertext is stored).
  - Self-service `/privacy/` portal lets users export their personal data (JSON or PDF) and request audited admin anonymisation, aligned with **Egypt PDPL Law No. 151/2020 & Ministerial Decree No. 816/2025**, **Egypt Law No. 175/2018**, and conditional GDPR/FERPA alignment.
- **Append-Only Audit Trail, Security Dashboard & Encrypted Samsung T7 Backups (`lms/events.py`, `deploy/`):**
  - Structured JSON audit records write to `lms_audit`, where PostgreSQL (`deploy/runtime-grants.sql`) revokes `UPDATE`, `DELETE`, and `TRUNCATE` from the `campusshield` runtime user.
  - `/audit/` (with `?format=json`) displays 24-hour failed logins, RBAC denials, session drift alerts, active browser sessions, and latest backup status.
  - `deploy/backup.sh` and `deploy/mac-backup.py` transfer atomic PostgreSQL + private-file `restic` snapshots onto the encrypted APFS Samsung T7 (24h RPO, 30-min service RTO target, **2.15 s** measured restore drill).

## Quick Local Setup (PostgreSQL)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export CAMPUS_LOCAL=1
export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export PGDATABASE="campusshield"

python manage.py migrate
python manage.py seed_lms
python manage.py check
python manage.py test lms -v 2
```

Production configuration check (0 warnings, 0 errors):

```bash
CAMPUS_LOCAL=0 CAMPUS_HOSTS="campusshield.internal" \
  DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  python manage.py check --deploy
```

Live web DAST, active exploit verification, and concurrency benchmark against 4-worker Gunicorn:

```bash
gunicorn campus.wsgi:application --bind 127.0.0.1:8011 --workers 4 &
python tests/security/exploit_dast_suite.py http://127.0.0.1:8011
```

## Verification Summary

| Check | Scope | Result |
|---|---|---|
| `manage.py check --deploy` | Production Django security audit (macOS & Ubuntu 24.04) | **0 issues** (0 errors, 0 warnings) |
| `manage.py test lms` | Automated security & workflow tests (PG17 & Ubuntu PG16) | **50 / 50 passed** |
| `tests/security/exploit_dast_suite.py` | Live 4-worker Gunicorn web DAST, CSRF, IDOR, session hijack, SQLi/XSS, rate limit & load | **9 / 9 passed** (63.83 ms median, 304.4 req/s) |
| `bandit -r campus lms -x "lms/test*.py"` | Static code analysis | **0 High, 0 Medium** |
| `pip-audit -r requirements.txt` | Dependency CVE scan (8 pinned packages) | **0 known vulnerabilities** |
| Ubuntu 24.04.5 LTS Live Stack | Apache 2.4 + ModSecurity CRS 3.3.5 + ClamAV 1.5.4 + UFW + Nmap | SQLi/XSS **403**, EICAR **FOUND**, PG 5432 closed |

## Key Documentation

- [docs/proposal-alignment.md](docs/proposal-alignment.md) — Milestone 1 baseline & security hardening alignment
- [docs/requirements-traceability-matrix.md](docs/requirements-traceability-matrix.md) — OWASP ASVS 5.0.0 control traceability matrix
- [docs/security.md](docs/security.md) — Threat model, controls, and live verification evidence
- [docs/security-design-and-rpo-rto.md](docs/security-design-and-rpo-rto.md) — Cryptographic choices, Egypt on-prem + Samsung T7 BCDR, and proposed Phase 2 hybrid expansion
- [docs/privacy-and-legal.md](docs/privacy-and-legal.md) — Egypt PDPL 151/2020 + Decree 816/2025, Law 175/2018, and conditional GDPR/FERPA analysis
- [docs/deployment.md](docs/deployment.md) — Ubuntu 24.04 deployment and hardening walkthrough
