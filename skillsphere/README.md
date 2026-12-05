# CampusShield

CampusShield runs from the original SkillSphere Flask app in this folder. The homepage, three sign-in pages, dashboards, course modules and management forms come from the submitted SkillSphere ZIP. This preview uses the existing MySQL database. Page 2 of the proposal specifies Django and PostgreSQL for the assessed deployment.

## Where to find a page

| Folder | Contents |
| --- | --- |
| `templates/public` and `templates/auth` | Homepage, registration, and role-specific logins |
| `templates/student` | Enrolled courses, course detail, and expandable module cards |
| `templates/instructor` | Assigned courses, module content, and enrollment |
| `templates/admin` | Course, module, content, student, and instructor management |
| `templates/layouts` and `templates/partials` | Shared page layouts, navigation, and login form |
| `templates/archive` | Three original templates with no route in the submitted app |
| `static/css` | Shared UI styles, the two page layouts, and page-specific styles |

## Run locally

Use Python 3.11 and a local MySQL 8.4 server. From this folder, create a virtual environment and install the dependencies.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Use an empty MySQL database named `skillsphere`. In a MySQL administration session, select that database and load the following files from this folder.

```sql
USE skillsphere;
SOURCE database/schema.sql;
SOURCE database/queries_and_trigger.sql;
```

Give a local application user SELECT, INSERT, UPDATE, and DELETE on that database. The app defaults to the user `skillsphere` on `127.0.0.1:3306`. Set `SKILLSPHERE_DB_USER` and `SKILLSPHERE_DB_PASSWORD` in the local shell as needed. Set `SKILLSPHERE_DB_SOCKET` to use a Unix socket. The database name, host, and port can also be set with `SKILLSPHERE_DB`, `SKILLSPHERE_DB_HOST`, and `SKILLSPHERE_DB_PORT`.

```sh
flask --app app populate-db
flask --app app run --host 127.0.0.1 --port 8766
```

Open [CampusShield](http://127.0.0.1:8766/). Choose Student, Instructor, or Admin and use the corresponding fictional address, `student@example.test`, `instructor@example.test`, or `admin@example.test`. Set `SKILLSPHERE_DEMO_PASSWORD` in your local shell before running `populate-db` (otherwise a random per-run hash is generated). The database stores password hashes. The app generates a process-local session secret by default.

## Reconstruction details

The ZIP contained empty schema and database files. The MySQL schema follows pages 35–38 of the SkillSphere database report. The enrollment table includes the course reference used by the original queries, and optional fields accept the values submitted by the original forms. The archive's aggregate queries and course update trigger are in `database/queries_and_trigger.sql`.

The sample records replace the archive's random data generator so the same accounts always have courses to explore. The instructor roster route had no template in the ZIP. Its reconstructed view uses the existing enrollment operations and the shared instructor page styles. It is accessible at `/instructor/course/1/roster` when signed in as the demo instructor.
