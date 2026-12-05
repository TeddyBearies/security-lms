# CampusShield Design, Milestone 1 Alignment & Security Hardening

CampusShield began with our Milestone 1 proposal for a local, hardened Django + PostgreSQL university LMS hosted in Egypt and adapted incrementally from the earlier SkillSphere prototype. This record shows how every Milestone 1 commitment was met, which extra security measures we added to harden the web app, and what we intentionally left out to keep the attack surface tight.

## 1. How Milestone 1 Commitments Map to the Final Build

| Milestone 1 Proposal Area | Original Commitment (`§§1–9`) | Final Verified State in CampusShield |
|---|---|---|
| **Standalone Egypt On-Premises Deployment (`§§2–3`)** | Hardened Ubuntu 24.04 server in Egypt (`campusshield.internal`), Apache + ModSecurity OWASP CRS fronting loopback Gunicorn, Unix-socket-only PostgreSQL, and routine sign-in independent of internet services. | Live on Ubuntu 24.04.5 LTS with Apache 2.4.58, ModSecurity 2.9.7 / OWASP CRS 3.3.5, UFW default-deny, PostgreSQL 16 (TCP 5432 closed), and ClamAV 1.5.4. Optional HIBP check defaults off (`CAMPUS_HIBP=0`) so login never depends on external internet access. |
| **Clean Single-Stack Codebase (`A1–A11`)** | Adapt original templates, CSS, and module layouts cleanly into Django + PostgreSQL without leaving unhardened legacy Flask endpoints exposed. | Active templates and the 7 active CSS files live cleanly under `lms/templates/` and `lms/static/lms/css/` (zero orphaned templates or CSS). Once the Milestone 1 cohort migration (`A1–A11`) completed and passed reconciliation on `e817fb9`, the unhardened `skillsphere/` Flask/MySQL directory (with its open `/register` route) and temporary migration scripts were retired from the final release tree. |
| **Eight-Role Separation of Duties (`§4`)** | Separate academic Registry (`Department Manager`), teaching (`Teacher`), read-only review (`Examiner`, `Summary`), learning (`Student`), IT administration (`IT Administrator`), audit reading (`Audit Reader`), and OS-level recovery (`campusshield-recovery`). | All 8 CampusShield boundaries are enforced server-side in `lms/policy.py`, `lms/views/`, and `lms/management/commands/recovery_link.py`. Pure IT administrators are blocked from marking or approving academic grades. |
| **Authentication, Sessions & Recovery (`§6`)** | Argon2id password hashing, 12-char min, Axes 5-try lockout, mandatory staff TOTP MFA + single-use backup codes, and 15-minute single-use recovery links issued only by named OS-group operators. | Strengthened with tuned Argon2id (`t=3, m=64 MiB, p=4`), `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies, 15-minute idle + 8-hour hard session cap, device/`/24` subnet drift invalidation, recovery rate limiting (`429`), and immediate browser session revocation on deactivation or `--lost-authenticator`. |
| **Private Coursework Uploads (`§6`)** | Private `0700` storage outside webroot, UUIDv4 filenames, fail-closed ClamAV scanning, and SHA-256 verification before every download. | Preserved and expanded from 5 MiB PDF-only to **10 MB PDF, DOCX, and ZIP** (`lms/files.py`, 12 MB Apache body cap) with magic-byte, DOCX `[Content_Types].xml`, ZIP path-traversal (`../`), and 50 MB zip-bomb checks ahead of fail-closed ClamAV stdin scanning. |
| **Encrypted Separate Backups (`§6`, `H7`)** | Coordinated PostgreSQL + private-file `restic` snapshots transferred by host-side `deploy/mac-backup.py` to the encrypted APFS Samsung T7 (`CampusShield/Ubuntu`), targeting 24h RPO / 30m service RTO / 4h host rebuild RTO. | Both `deploy/mac-backup.py` and `deploy/backup.sh` are tracked in `deploy/`. Timed isolated restore passed in **2.15 seconds** with owner SHA-256 verified and peer access denied (`404`). `deploy/backup.sh` also includes an optional `RESTIC_OFFSITE_REPOSITORY` hook for Phase 2 off-site Egypt WORM backups. |
| **Legal, Privacy & Data Minimisation (`R5`)** | Fictional adult records only, no national IDs or phone numbers collected, primary alignment with Egypt PDPL 151/2020 + Decree 816/2025 + Law 175/2018, and conditional GDPR/FERPA analysis. | Zero national IDs or phone numbers exist in the database schema (`0009_streamline_campusshield_schema.py`). Enhanced with AES-256-GCM encryption on `Grade.feedback`, a self-service `/privacy/` export & admin anonymisation portal, and structured append-only audit telemetry. |

## 2. Targeted Hardening Measures Added — And What We Intentionally Excluded

- **Added because they directly strengthen CampusShield:**
  1. Multi-stage grade approval (`DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED`) with optimistic version locking (`HTTP 409 Conflict`).
  2. Strict `__Host-` `SameSite=Strict` cookies, 15m idle + 8h hard session ceiling, device/`/24` subnet drift detection, and custom CSRF failure logging (`csrf.denied` -> `lms/csrf_error.html`).
  3. 10 MB PDF/DOCX/ZIP magic-byte, traversal, and zip-bomb checks ahead of fail-closed ClamAV scanning.
  4. AES-256-GCM column encryption (`EncryptedTextField`) on `Grade.feedback`, proven directly in PostgreSQL (`gcm1:...`).
  5. Self-service `/privacy/` JSON/PDF export and audited admin anonymisation + live `/audit/` Security & Health Dashboard (`?format=json`).
  6. Live 9-check web exploit & concurrency suite (`tests/security/exploit_dast_suite.py`, 63.83 ms median at 304.4 req/s).
- **Intentionally excluded to keep the attack surface minimal:**
  - **No browser JWTs or separate `/api/v1/` REST layer:** CampusShield is a server-rendered Django web app, not a mobile app or React SPA. Server-side PostgreSQL sessions give instant revocation with zero risk of exposing tokens to JavaScript and eliminate unnecessary libraries (`PyJWT`, `pydantic`).
  - **No public unauthenticated transcript-verification page:** Keeps the public unauthenticated surface strictly limited to **Home** and **Account help**, matching the Milestone 1 proposal.

## 3. Honest Operational Prerequisites Before Real Student Data

- **Phishing-Resistant MFA (`R-02`):** Add FIDO2/WebAuthn passkeys alongside TOTP for IT Administrators and Department Managers before broader off-campus access.
- **Off-Site Immutable Egypt Backup Copy (`R-15`):** Attach an off-site Egypt WORM/immutable repository via `RESTIC_OFFSITE_REPOSITORY` so Copy 3 is geographically separated from the host and Samsung T7.
- **Automated OWASP ZAP Container Scan:** Docker Desktop was inactive on this laptop, so dynamic verification ran our live 9-check web exploit suite (`tests/security/exploit_dast_suite.py`) plus live Ubuntu ModSecurity OWASP CRS 3.3.5, ClamAV 1.5.4, and Nmap 7.94 probes. Wiring ZAP into CI is a clean next step.
- **Institutional Legal & Registry Sign-Off:** Keep fictional adult records only until University Legal/DPO confirm PDPC licensing and retention schedules.
