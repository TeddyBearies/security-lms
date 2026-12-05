# Simpsons University Secure Electronic LMS (`SRS-KH6000CMD-ENT-v3.0`)

This repository holds the hardened Django 5.2 + PostgreSQL learning management system built for the **KH6000CMD Security of Systems** enterprise specification (*Simpsons University Secure Electronic LMS*). It replaces the earlier Milestone 1 prototype with full P0, P1, P2, and P3 security controls across authentication, role-based access control, multi-format upload scanning, multi-stage grade approval, short-lived asymmetric JWTs, AES-256-GCM column encryption, GDPR data-subject rights, and Ed25519-signed academic transcripts.

## What Is Inside

- **Hardened Web & REST API (`campus/`, `lms/`):**
  - **Authentication & Passwords:** Tuned Argon2id hashing (`time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`), 12-character minimum length, Have I Been Pwned k-anonymity breach checks (`HIBPPasswordValidator`), mandatory TOTP MFA for Faculty, Approvers, and Admins, plus sliding-window exponential backoff (5 failures trigger a 15-minute lockout).
  - **Sessions & Asymmetric JWTs (`lms/jwt_auth.py`, `lms/middleware.py`):** 15-minute sliding inactivity timeout, 8-hour absolute session cap, device and `/24` subnet drift invalidation, strict `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies in production, and 10-minute RS256 access tokens paired with rotating HttpOnly refresh cookies. Replaying a spent refresh cookie revokes the entire token family immediately and adds active access `jti` values to the server deny-list. Nothing sensitive is ever placed in `localStorage` or `sessionStorage`.
  - **5-Role RBAC & Grade State Machine (`lms/policy.py`, `lms/views/api.py`, `lms/views/assessments.py`):** Enforces server-side scoping for `ROLE_STUDENT`, `ROLE_FACULTY`, `ROLE_APPROVER`, `ROLE_ADMIN`, and `SERVICE_ACCOUNT`. Pure `ROLE_ADMIN` accounts cannot modify academic grades. Grades follow a strict `DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED` lifecycle with optimistic version locking (`409 Conflict` on stale updates).
  - **Secure Multi-Format Uploads (`lms/files.py`):** Accepts PDF, DOCX, and ZIP files up to 10 MB (100 MB per-account quota), validates magic bytes and archive structure (blocking `../` path traversal and zip bombs), streams raw bytes over stdin to ClamAV (`clamdscan --no-summary -`) fail-closed, stores files under UUIDv4 names in a `0700` directory outside the webroot, and re-verifies SHA-256 hashes before every download.
  - **PII Encryption, GDPR & Signed Transcripts (`lms/security.py`, `lms/views/privacy.py`):** Encrypts `national_id`, `phone_number`, `disciplinary_notes`, and `Grade.feedback` at the field level using AES-256-GCM with a fresh 96-bit random nonce per write. Provides a self-service GDPR portal for JSON/PDF data export and admin-approved anonymisation, plus deterministic CSV/PDF/Ed25519-signed JSON transcripts with a public verification endpoint (`/transcript/verify/`, `/api/v1/transcript/verify`).
  - **CISO Telemetry & Immutable Audit Trail (`lms/events.py`, `lms/views/registry.py`):** Emits structured JSON audit records (`timestamp`, `actor_id`, `role`, `action`, `resource_id`, `ip`, `outcome`, `details`) into an append-only PostgreSQL table (`lms_audit` revokes `UPDATE`/`DELETE` from the runtime DB user) and surfaces live 24-hour metrics at `/audit/` and `/api/v1/ciso/metrics`.
- **Hardening & Deployment Configs (`deploy/`):** Apache 2.4 TLS + ModSecurity OWASP CRS reverse proxy (`deploy/apache.conf`), hybrid cloud-to-on-prem TLS 1.3 mTLS gateway (`deploy/gateway-mtls.conf`), PostgreSQL least-privilege grants (`deploy/runtime-grants.sql`), systemd service unit (`deploy/campusshield.service`), and 3-2-1 encrypted restic backup script (`deploy/backup.sh`).
- **API Specs, Load Profile & Security Tests (`docs/`, `tests/`):** OpenAPI 3.1 contract (`docs/openapi.yaml`), Postman collection (`docs/postman_collection.json`), Locust load profile (`tests/load/locustfile.py`), live HTTP DAST/exploit suite (`tests/security/exploit_dast_suite.py`), and 55 automated Django security tests (`lms/test*.py`).

## Quick Local Setup (PostgreSQL)

The application targets PostgreSQL exclusively so database-level constraints, row locks (`SELECT ... FOR UPDATE`), and least-privilege grants behave the same locally and in production.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export CAMPUS_LOCAL=1
export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export PGDATABASE="campusshield"
# Set PGHOST / PGUSER as needed for your local PostgreSQL instance

python manage.py migrate
python manage.py seed_lms
python manage.py check
python manage.py test lms -v 2
```

To run the production deployment check (no warnings allowed):

```bash
CAMPUS_LOCAL=0 DJANGO_ALLOWED_HOSTS="lms.simpsons.edu" \
  DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  python manage.py check --deploy
```

To run the live DAST, exploit-verification, and concurrency benchmark suite against Gunicorn:

```bash
gunicorn campus.wsgi:application --bind 127.0.0.1:8011 --workers 4 &
python tests/security/exploit_dast_suite.py http://127.0.0.1:8011
```

## Verification Snapshot

| Check | Scope | Result |
|---|---|---|
| `manage.py check --deploy` | Production Django security audit (macOS & Ubuntu 24.04) | **0 issues** (0 errors, 0 warnings) |
| `manage.py test lms` | 55 automated unit & integration tests (PG17 & Ubuntu PG16) | **55 / 55 passed** |
| `tests/security/exploit_dast_suite.py` | Live 4-worker Gunicorn DAST, CSRF, IDOR, `alg:none`, replay, Ed25519, load | **11 / 11 passed** (51.49 ms median, 367.7 req/s) |
| `bandit -r campus lms -x "lms/test*.py"` | Static application security testing (3,916 LOC) | **0 High, 0 Medium**, 5 benign Low |
| `pip-audit -r requirements.txt` | Dependency vulnerability scan | **0 known CVEs** |
| Ubuntu 24.04.5 LTS Live Stack | Apache 2.4 + ModSecurity CRS 3.3.5 + ClamAV 1.5.4 + UFW + Nmap | SQLi/XSS **403**, EICAR **FOUND**, PG TCP closed |

## Key Documentation

- [docs/requirements-traceability-matrix.md](docs/requirements-traceability-matrix.md) — Full `M01-01` to `M10-03` requirement traceability matrix
- [docs/security.md](docs/security.md) — Threat model, control inventory, and live verification evidence
- [docs/security-design-and-rpo-rto.md](docs/security-design-and-rpo-rto.md) — Cryptographic choices, 6-layer hybrid topology, and 3-2-1 WORM BCDR plan
- [docs/privacy-and-legal.md](docs/privacy-and-legal.md) — GDPR, FERPA, and Egypt PDPL / Cybercrime Law alignment
- [docs/proposal-alignment.md](docs/proposal-alignment.md) — Evolution from Milestone 1 to `SRS-KH6000CMD-ENT-v3.0`
- [docs/deployment.md](docs/deployment.md) — Ubuntu 24.04 deployment and hardening walkthrough
- [docs/openapi.yaml](docs/openapi.yaml) — OpenAPI 3.1 specification for `/api/v1/`
