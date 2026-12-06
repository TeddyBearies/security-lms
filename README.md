# CampusShield Secure LMS

CampusShield is a server-rendered Django 5.2 and PostgreSQL learning management system built for **KH6000CMD Security of Systems**. It runs on a single Ubuntu 24.04 server in Egypt and doesn't need external internet services for daily teaching or sign-in, with encrypted backups copied to a separate Samsung T7 drive.

We kept the architecture deliberately small. There's no React SPA, no browser JWT layer, and no unused REST API sitting around widening the attack surface—everything in the repo directly serves and protects the live web app, and server-side sessions mean we can kick out a compromised account immediately.

[Browse the security features and their tests](lms/security/README.md)

## What's Inside

- **Authentication & Eight-Role Separation** ([campus/settings.py](campus/settings.py), [lms/security/permissions.py](lms/security/permissions.py), [lms/security/](lms/security/))
  - Passwords use tuned Argon2id (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`) with a 12-character minimum. Optional HIBP k-anonymity checking (`HIBPPasswordValidator`) is built in and tested, but stays off by default (`CAMPUS_HIBP=0`) so logins work offline on the campus LAN.
  - Public self-registration is disabled. Department managers create accounts and can issue 15-minute single-use activation or password-reset links for eligible accounts in their department after checking ID in person. Named OS operators in the `campusshield-recovery` group handle CLI recovery, including lost authenticators.
  - Staff accounts (teachers, department managers, IT admins, and reviewers) must use TOTP MFA (`django-two-factor-auth`) with single-use static backup codes.
  - Eight role boundaries are enforced on the server: `Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, and OS `Recovery Operator`. Pure IT admins can't mark or approve academic grades.
  - Grades move through `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` with optimistic version checks (`HTTP 409`), so teachers can't alter submitted or locked marks and two reviewers can't quietly overwrite each other.
- **Sessions, Cookies & Rate Limiting** ([lms/security/middleware.py](lms/security/middleware.py), [lms/security/sessions.py](lms/security/sessions.py))
  - Sessions live in PostgreSQL instead of browser storage, so nothing sensitive touches `localStorage` or `sessionStorage`, and disabling an account, revoking a role, completing recovery, or running `--lost-authenticator` deletes active browser sessions right away.
  - Production sets `__Host-sessionid` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`) and `__Host-csrftoken` (`Secure`, `SameSite=Strict`, `Path=/`).
  - Middleware enforces a 15-minute idle timeout, an 8-hour hard session cap, and browser-family + `/24` subnet drift checks (`session.device_drift`).
  - Responses carry strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, HSTS preload in production, and logged CSRF failures (`csrf.denied`).
  - `django-axes` locks login after 5 failures, and `/recovery/` uses a sliding-window exponential backoff limiter (`HTTP 429` + `Retry-After`).
- **Private Coursework Uploads** ([lms/security/uploads.py](lms/security/uploads.py), [deploy/apache.conf](deploy/apache.conf))
  - Accepts PDF, DOCX, and ZIP uploads up to 10 MB per file (100 MB quota per user, 12 MB Apache body cap).
  - Checks extension allowlists, magic bytes, DOCX `[Content_Types].xml`, ZIP path traversal (`../`), and a 50 MB uncompressed zip-bomb cap before piping the exact bytes over stdin to ClamAV (`clamdscan --no-summary -`) fail-closed.
  - Clean files are saved outside the webroot under random UUIDv4 filenames (`0700` directory) and re-hashed with SHA-256 on every download.
- **Privacy & Field Encryption** ([lms/security/encryption.py](lms/security/encryption.py), [lms/views/privacy.py](lms/views/privacy.py))
  - No national IDs, phone numbers, or biometrics are collected—those columns simply aren't in the schema.
  - `Grade.feedback` is encrypted at rest using AES-256-GCM with a fresh 96-bit nonce per write (`gcm1:...` in PostgreSQL).
  - `/privacy/` lets users download their personal data (JSON or multi-page PDF) and request audited IT anonymisation, lined up with Egypt PDPL Law No. 151/2020 (Decree No. 816/2025), Egypt Law No. 175/2018, and conditional GDPR/FERPA rules.
- **Append-Only Audit Trail & Encrypted Backups** ([lms/security/audit.py](lms/security/audit.py), [deploy/](deploy/))
  - Audit events write to `lms_audit`, where [deploy/runtime-grants.sql](deploy/runtime-grants.sql) revokes `UPDATE`, `DELETE`, and `TRUNCATE` from the `campusshield` runtime user.
  - `/audit/` (and `/audit/?format=json`) shows 24-hour failed logins, access denials, session drift alerts, active browser sessions, and backup status.
  - [deploy/backup.sh](deploy/backup.sh) and [deploy/mac-backup.py](deploy/mac-backup.py) send coordinated PostgreSQL + private-file `restic` snapshots to an encrypted APFS Samsung T7 (24h RPO, 30-minute service RTO target, 2.15s measured restore drill).

## Quick Local Setup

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

If you want to run tests locally without PostgreSQL, add `CAMPUS_SQLITE=1`.

Production configuration check (should return 0 warnings and 0 errors):

```bash
CAMPUS_LOCAL=0 CAMPUS_HOSTS="campusshield.internal" \
  DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  python manage.py check --deploy
```

Live DAST, exploit checks, and concurrency test against a 4-worker Gunicorn server:

```bash
gunicorn campus.wsgi:application --bind 127.0.0.1:8011 --workers 4 &
python tests/security/exploit_dast_suite.py http://127.0.0.1:8011
```

## Verification Snapshot

| Check | Scope | Result |
|---|---|---|
| `manage.py check --deploy` | Production Django security settings | **0 issues** (0 errors, 0 warnings) |
| `manage.py test lms` | Automated security & workflow tests on local PostgreSQL 17 (`lms/tests/`) | **35 / 35 passed** |
| `tests/security/exploit_dast_suite.py` | Live 4-worker Gunicorn checks (headers, cookies, CSRF, RBAC, drift, SQLi/XSS, rate limit, load) | **9 / 9 passed** (63.83 ms median, 304.4 req/s on baseline run) |
| `bandit -r campus lms` | Static code analysis (`docs/evidence/bandit-report.txt`) | **0 High, 0 Medium** |
| Ubuntu 24.04.5 LTS live host | Apache 2.4 + ModSecurity + ClamAV 1.5.4 + UFW (`docs/evidence/ubuntu-live-verification.txt`) | SQLi/XSS **403**, EICAR **FOUND**, PG 5432 closed |

## Documentation

- [docs/security.md](docs/security.md) — Threat model, security controls, and verification notes
- [docs/security-design-and-rpo-rto.md](docs/security-design-and-rpo-rto.md) — Why we picked each crypto/session design, plus backup RPO/RTO details
- [docs/privacy-and-legal.md](docs/privacy-and-legal.md) — Data lifecycle, Egypt PDPL 151/2020 & Law 175/2018, and conditional GDPR/FERPA notes
- [docs/deployment.md](docs/deployment.md) — Ubuntu 24.04 installation, recovery operators, and backup/restore runbook
- [docs/proposal-alignment.md](docs/proposal-alignment.md) — How the final build compares to the Milestone 1 proposal
- [docs/requirements-traceability-matrix.md](docs/requirements-traceability-matrix.md) — OWASP ASVS 5.0.0 control mapping
