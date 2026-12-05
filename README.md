# CampusShield LMS

CampusShield is a security-hardened university Learning Management System (LMS) built for **KH6000CMD Security** by adapting the original SkillSphere LMS templates, module cards and stylesheets onto **Django 5.2.20**, **Gunicorn 27.0.1**, **PostgreSQL 16/17**, **Apache 2.4 / ModSecurity / OWASP CRS 3.3.5**, and **ClamAV 1.5.4**.

All records are **fictional adult accounts** (no real student personal data is stored while High residual risks `R002` and `R010` remain open). The original SkillSphere Flask/MySQL baseline is preserved untouched under [`skillsphere/`](skillsphere/README.md) as the migration source and rollback reference.

## Quick start for markers (local PostgreSQL or loopback SQLite)

Use Python 3.11 or later. The assessed deployment uses local PostgreSQL; for a quick single-user loopback review, SQLite is also supported (`CAMPUS_SQLITE=1`).

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export CAMPUS_LOCAL=1
export DJANGO_SECRET_KEY="$(python -c 'from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())')"

# Option A: PostgreSQL (set PGDATABASE, PGUSER, PGHOST as appropriate)
# Option B: Single-user loopback SQLite preview
export CAMPUS_SQLITE=1

python manage.py migrate
python manage.py test lms
python manage.py demo_course
python manage.py initialize_campus it.operator Computing --registry-user registry.operator
python manage.py recovery_link student.ada
python manage.py runserver --insecure 127.0.0.1:8000
```

1. Append the printed `/recovery/<uid>/<token>/` path to `http://127.0.0.1:8000` to set an Argon2id password (minimum 12 characters).
2. Sign in at `http://127.0.0.1:8000/account/login/` as `student.ada` and open the enrolled course.
3. For staff workflows, issue a link for `teacher.lee` (`python manage.py recovery_link teacher.lee`) — signing in automatically requires first-device TOTP authenticator enrolment (`/account/two_factor/setup/`).
4. PDF uploads require a running ClamAV daemon (`clamdscan`); uploads fail closed when scanning is unavailable. Automated tests in `lms/` simulate scanner outcomes cleanly while Ubuntu release verification (`docs/security.md`) records live ClamAV results.

## Migrating and reconciling original SkillSphere records

Original SkillSphere MySQL data can be exported without password hashes and reconciled idempotently into PostgreSQL (single enrolment, single module, or full cohort):

```sh
# Export from original SkillSphere MySQL without password hashes (private permissions)
umask 077
flask --app skillsphere/app export-cohort > "$COHORT_FILE"

# Idempotent reconciliation into Django / PostgreSQL (preserves passwords, withdrawals and teacher edits)
python manage.py migrate
python manage.py import_skillsphere_cohort "$COHORT_FILE" --department "Computing" --section "Autumn 2025 / A"
```

Single-record commands `import_enrolment` and `import_module` remain available for incremental migration.

## Key security controls implemented

| Area | Implementation |
| --- | --- |
| Authentication, TOTP MFA & verified recovery | Argon2id, 12-char password policy, Axes 5-attempt lockout (429), mandatory staff TOTP enrolment (`lms/middleware.py`), 15-minute single-use recovery (`lms/views/accounts.py`, `lms/management/commands/recovery_link.py`) |
| Least-privilege server-side authorization | Separated Student, Teacher, Department Manager, IT Administrator, Examiner, Summary Reader and Audit Reader boundaries (`lms/policy.py`, `lms/views/registry.py`, `lms/views/corrections.py`) |
| Private coursework storage & integrity | `0700` private storage outside web root, 5 MiB file / 50 MiB owner quotas, `%PDF` validation, fail-closed `clamdscan` over stdin, SHA-256 verification on download (`lms/files.py`, `lms/views/assessments.py`) |
| Database privilege separation & audit trail | Separated migration owner, runtime role and read-only backup role (`deploy/runtime-grants.sql`); `lms_audit` `INSERT`-only (`UPDATE`/`DELETE`/`TRUNCATE` denied); `lms/events.py` |
| Ubuntu 24.04.5 LTS hardening & backups | Apache TLS 1.3 + ModSecurity/OWASP CRS (`deploy/apache.conf`), hardened systemd (`deploy/campusshield.service`), UFW, encrypted restic backup & host-side T7 pull (`deploy/backup.sh`, `deploy/mac-backup.py`) |

## Documentation & coursework evidence

- [Security evaluation & ASVS 5.0.0 verification record](docs/security.md)
- [Milestone 1 proposal alignment](docs/proposal-alignment.md)
- [Ubuntu deployment, backup & discussion-day runbook](docs/deployment.md)
- [Security design rationale & agreed RPO/RTO](docs/security-design-and-rpo-rto.md)
- [Privacy governance & legal analysis (Egypt Laws 151/2020 & 175/2018, Regs 816/2025, GDPR, FERPA)](docs/privacy-and-legal.md)
- [Risk register & treatment workbook (R001–R012)](docs/CampusShield%20Risk%20Register.xlsx)
- Architecture diagrams: [Actual installed PDF data flow](docs/diagrams/actual-pdf-data-flow.svg) · [Proposed university expansion network](docs/diagrams/proposed-expansion-network.svg)
