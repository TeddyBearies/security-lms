# CampusShield Secure LMS

CampusShield is a hardened Django 5.2 and PostgreSQL learning management system built for **KH6000CMD Security of Systems**. It started as an on-premises Egypt university LMS prototype adapted from our Milestone 1 proposal, and then grew through a second round of security hardening covering stronger password hashing, multi-stage grade approvals, short-lived RS256 API tokens with refresh-replay protection, multi-format ClamAV upload scanning, AES-256-GCM encryption for sensitive columns, PDPL/GDPR data-subject rights, and Ed25519-signed academic transcripts.

Everything runs standalone on an Ubuntu 24.04 server in Egypt with zero dependency on external internet services for day-to-day teaching or sign-in, backed up to a separate encrypted Samsung T7 drive.

## What Is Implemented

- **Authentication & Role Separation (`campus/`, `lms/policy.py`, `lms/security/`):**
  - Tuned Argon2id password hashing (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`) with a 12-character minimum. Optional HIBP k-anonymity breach checking (`HIBPPasswordValidator`) is built in and unit-tested, but stays off by default (`CAMPUS_HIBP=0`) so routine sign-in stays strictly offline on the campus LAN.
  - No public self-registration. Department managers create accounts and named OS-group operators (`campusshield-recovery`) issue 15-minute single-use activation or recovery links.
  - Mandatory TOTP MFA (`django-two-factor-auth`) with single-use static backup codes for teachers, managers, and IT administrators across both the web interface and the JSON API.
  - Eight-role CampusShield capability boundaries (`Student`, `Teacher`, `Examiner`, `Summary`, `Department Manager`, `IT Administrator`, `Audit Reader`, and OS `Recovery Operator`) paired with a 4-stage grade approval lock (`DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED`) and optimistic version checks (`HTTP 409 Conflict`). Pure IT administrators cannot edit or approve academic marks.
- **Sessions, Strict Cookies & Asymmetric JWTs (`lms/middleware.py`, `lms/security/tokens.py`):**
  - Zero tokens in `localStorage` or `sessionStorage`. Production cookies use `__Host-` prefixes with `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`.
  - Browser sessions enforce a 15-minute sliding idle timeout, an 8-hour hard cap, and device + `/24` subnet drift checks.
  - The `/api/v1/` JSON interface validates every body with strict Pydantic v2 schemas (`extra="forbid"`), issues 10-minute RS256 access tokens (explicitly blocking `alg: none` and `HS256`), and rotates single-use HttpOnly refresh cookies. Replaying a spent refresh cookie immediately kills the entire `RefreshTokenFamily` and deny-lists live access `jti` values.
  - `django-axes` plus a sliding-window exponential-backoff limiter (`AuthRateLimit`) throttle login, refresh, and recovery abuse (`HTTP 429` with `Retry-After`).
- **Private Coursework Uploads (`lms/files.py`, `deploy/apache.conf`):**
  - Accepts PDF, DOCX, and ZIP coursework up to 10 MB per file (100 MB per owner; 12 MB Apache cap).
  - Checks extension allowlists, magic bytes, DOCX `[Content_Types].xml`, ZIP path traversal (`../`), and a 50 MB uncompressed zip-bomb cap before streaming raw bytes over stdin to ClamAV (`clamdscan --no-summary -`) fail-closed.
  - Saves clean files outside the webroot under UUIDv4 names (`0700` directory) and re-verifies SHA-256 hashes before every download.
- **Encryption, Privacy & Signed Transcripts (`lms/security/encryption.py`, `lms/views/privacy.py`):**
  - Encrypts sensitive columns (including `Grade.feedback`) at the database field layer with AES-256-GCM and a fresh 96-bit random nonce per write, while keeping demo accounts free of unnecessary national IDs or phone numbers to honor data minimisation.
  - Self-service privacy portal (`/privacy/`, `/api/v1/privacy/*`) for personal data export (JSON/PDF) and audited admin anonymisation aligned with **Egypt PDPL Law No. 151/2020 & Ministerial Decree No. 816/2025**, **Egypt Law No. 175/2018**, and conditional GDPR/FERPA alignment.
  - Deterministic `PUBLISHED`-only transcripts in CSV, PDF, and Ed25519-signed JSON with public verification at `/transcript/verify/` and `/api/v1/transcript/verify`.
- **Append-Only Audit Trail & Encrypted Backups (`lms/events.py`, `deploy/`):**
  - Structured JSON audit records write to `lms_audit`, where PostgreSQL (`deploy/runtime-grants.sql`) revokes `UPDATE` and `DELETE` from the `campusshield` runtime role.
  - `/audit/` and `/api/v1/ciso/metrics` show 24-hour failed logins, RBAC denials, token replay alerts, active session/family counts, and latest backup status.
  - `deploy/backup.sh` and `deploy/mac-backup.py` coordinate atomic PostgreSQL + private-file `restic` snapshots onto the encrypted Samsung T7 drive (24h RPO, 30-min service RTO target, 2.15 s measured restore drill), with an optional Phase 2 off-site WORM replication hook.

## Quick Local Setup (PostgreSQL)

CampusShield runs on PostgreSQL so row-level locks (`SELECT ... FOR UPDATE`), database constraints, and least-privilege grants behave identically in development and on Ubuntu.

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

Production configuration check (must report zero issues):

```bash
CAMPUS_LOCAL=0 CAMPUS_HOSTS="campusshield.internal" \
  DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  python manage.py check --deploy
```

Live DAST, exploit verification, and concurrent API benchmark against 4-worker Gunicorn:

```bash
gunicorn campus.wsgi:application --bind 127.0.0.1:8011 --workers 4 &
python tests/security/exploit_dast_suite.py http://127.0.0.1:8011
```

## Verification Summary

| Check | Scope | Result |
|---|---|---|
| `manage.py check --deploy` | Production Django security audit (macOS & Ubuntu 24.04) | **0 issues** (0 errors, 0 warnings) |
| `manage.py test lms` | Automated unit & integration tests (PG17 & Ubuntu PG16) | **56 / 56 passed** |
| `tests/security/exploit_dast_suite.py` | Live 4-worker Gunicorn DAST, CSRF, IDOR, `alg:none`, replay, Ed25519, load | **11 / 11 passed** (56.05 ms median, 343.1 req/s) |
| `bandit -r campus lms -x "lms/test*.py"` | Static code analysis | **0 High, 0 Medium** |
| `pip-audit -r requirements.txt` | Dependency CVE scan | **0 known vulnerabilities** |
| Ubuntu 24.04.5 LTS Live Stack | Apache 2.4 + ModSecurity CRS 3.3.5 + ClamAV 1.5.4 + UFW + Nmap | SQLi/XSS **403**, EICAR **FOUND**, PG 5432 closed |

## Key Documentation

- [docs/proposal-alignment.md](docs/proposal-alignment.md) — CampusShield Milestone 1 baseline & Phase 2 hardening alignment
- [docs/requirements-traceability-matrix.md](docs/requirements-traceability-matrix.md) — Control-by-control traceability matrix
- [docs/security.md](docs/security.md) — Threat model, implemented controls, and verification records
- [docs/security-design-and-rpo-rto.md](docs/security-design-and-rpo-rto.md) — Cryptographic choices, Egypt on-prem + Samsung T7 BCDR, and proposed Phase 2 hybrid expansion
- [docs/privacy-and-legal.md](docs/privacy-and-legal.md) — Egypt PDPL 151/2020 + Decree 816/2025, Law 175/2018, and conditional GDPR/FERPA analysis
- [docs/deployment.md](docs/deployment.md) — Ubuntu 24.04 deployment and hardening guide
- [docs/openapi.yaml](docs/openapi.yaml) — OpenAPI 3.1 contract for `/api/v1/`
