# CampusShield LMS

CampusShield is a local university learning portal for fictional adult student records. Students read course materials and announcements, replace submissions until the deadline, and receive published marks. Teachers manage content, view their roster and mark assigned sections. Department managers handle registration and teaching assignments. IT administrators manage privileges. Examiners, summary readers and audit readers receive separate grants.

The assessed live target is an Ubuntu server on the approved local network in Egypt with PostgreSQL on the same host. The [proposal alignment and release sequence](docs/proposal-alignment.md) records the remaining work and how off-campus instructor access affects the deployment.

## Run a classroom demonstration

Use Python 3.11 or later with Django 5.2. The deployment database is PostgreSQL. For a single-user demonstration on loopback, SQLite is also supported.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export CAMPUS_LOCAL=1 CAMPUS_SQLITE=1
export DJANGO_SECRET_KEY="$(python -c 'from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())')"
python manage.py migrate
python manage.py demo_course
python manage.py initialize_campus it.operator Computing
python manage.py recovery_link student.ada
python manage.py runserver --insecure 127.0.0.1:8000
```

Append the printed activation path to `http://127.0.0.1:8000` and set a password. Keep the same shell environment while working. The local server option serves the stylesheet with debug disabled. For the teaching workflow, issue a separate link for `teacher.lee`, sign in and enrol an authenticator app. Use separate browser profiles for the two accounts. `student.noor` provides a second student and `examiner.sam` has read-only assessment access. Activate `it.operator` to manage accounts and roles through Registry. The demo command seeds an empty database once.

Issue recovery links from your named operating-system login after checking the person's identity in private. The Mac rehearsal uses a local administrator account. Ubuntu uses the `campusshield-recovery` group. The command records the login name from the operating system. For a verified lost authenticator, add `--lost-authenticator` to invalidate the previous password, sessions and registered factors. Hand the link directly to the account holder, who sets a new password and enrols a new authenticator before accessing staff pages.

PDF uploads need a working ClamAV daemon and clamdscan. The app rejects an upload when scanning is unavailable. Configure `CAMPUS_CLAMDSCAN` to the absolute scanner path if it differs from Ubuntu's `/usr/bin/clamdscan`. Automated upload tests simulate scanner outcomes.

## Project layout

| Area | Implementation |
| --- | --- |
| Account login, recovery and MFA | Django authentication, django-two-factor-auth, `lms/views/accounts.py`, `lms/middleware.py` |
| Course dashboard, roster and publishing | `lms/views/courses.py` |
| Submissions, downloads and grading | `lms/views/assessments.py`, `lms/files.py` |
| Account administration, course grants and audit review | `lms/views/registry.py` |
| Course and department boundaries | `lms/policy.py` |
| Data and page structure | `lms/models.py`, `lms/migrations/`, individual templates in `lms/templates/lms/` |
| Deployment and recovery | `deploy/`, [Ubuntu deployment](docs/deployment.md) |
| Academic rationale and verification | [Security evaluation](docs/security.md) |

Run `python manage.py test` from the configured shell. For PostgreSQL tests, unset `CAMPUS_SQLITE`, set `PGDATABASE`, `PGUSER`, `PGHOST` and optionally `PGPORT`, then use an isolated test role authorised to create a test database. Production separates schema ownership from web requests.

## SkillSphere lineage

SkillSphere used a single Flask route module, MySQL connector queries, Jinja templates and separate logins for students, instructors and administrators. The prior database report describes relationships among learners, instructors, courses and learning material. CampusShield carries those relationships into versioned Django migrations, adds term-specific offerings, and represents a person's scoped roles alongside one login. Course modules and lessons become published materials or announcements. CampusShield starts with fresh fictional data. The archive's plaintext credentials and old account data are unsuitable for a security baseline.
