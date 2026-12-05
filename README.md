# CampusShield LMS

The active app is the existing CampusShield LMS. It runs locally on port 8766. [Run the original app](skillsphere/README.md)

## Migrating an original enrolment

The first adapted journey uses the original student sign-in form, dashboard and styles with Django and local PostgreSQL. A student signs in with their assigned code, then opens their section. The original Flask app still runs against MySQL.

For the fictional pilot, export a student enrolment from the Flask app with its database configured. Save the file outside the repository with access limited to the operator. From the Django environment, select a disposable local PostgreSQL database, run its migrations, then import the file.

```sh
# In the original app directory and its Flask environment
umask 077
flask --app app export-enrolment 1 > "$EXPORT_FILE"

# From the repository root in the Django environment
python manage.py migrate
python manage.py import_enrolment "$EXPORT_FILE" --department "Pilot department" --section "Pilot section"
```

Set `EXPORT_FILE` to a private file path before running the commands. The original record supplies the learner, course and enrolment day. The example department and section are provisional. The import assigns a code such as `student-1`, records the source IDs and leaves the password unset for activation through the existing recovery process. Running the import again preserves the existing membership and password.

## Moving a course module

In the same Flask environment, run `flask --app app export-module 1 > "$MODULE_FILE"` with a private file path and the same file permissions as the enrolment export. Import it from Django with `python manage.py import_module "$MODULE_FILE" --offering 1`, using the offering ID returned by the enrolment import. The importer checks that the section belongs to the original course.

The original materials have no publication flag. The assigned Teacher reviews each reading or HTTPS link in the course page and selects **Published** when students should see it. Unsupported file types stop the import for review. Running the command again preserves teaching edits. Existing section-wide assignments and materials can still be opened without assigning them to a module.

## Earlier Django rehearsal

The original sign-in, module card, teaching dashboard, roster and account forms have been exercised on the PostgreSQL pilot. Submission, marking and the assessed Ubuntu release still need verification on the adapted app.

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
python manage.py initialize_campus it.operator Computing --registry-user registry.operator
python manage.py recovery_link student.ada
python manage.py runserver --insecure 127.0.0.1:8000
```

Append the printed activation path to `http://127.0.0.1:8000` and set a password. Keep the same shell environment while working. The local server option serves the stylesheet with debug disabled. For the teaching workflow, issue a separate link for `teacher.lee`, sign in and enrol an authenticator app. Use separate browser profiles for the two accounts. `student.noor` provides a second student and `examiner.sam` has read-only assessment access. On first setup, `--registry-user` prepares a separate account with no password or privileges. Activate `it.operator` and use **Manage staff access** to grant the verified Registry operator the Manager role. The Manager creates ordinary accounts and assigns students and teachers within their department. IT grants examiner, summary and audit access separately. The demo command seeds an empty database once.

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

## Adapting the existing CampusShield app

The course pages, module cards, instructor dashboard and management forms in the active app remain the basis of the assessed LMS. Adapt each workflow in place and verify its records as it moves to the proposed Django and local PostgreSQL stack. [Page mapping and proposal decisions](docs/proposal-alignment.md#adapting-the-current-pages)
