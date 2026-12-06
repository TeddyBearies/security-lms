# Milestone 1 Alignment & Architecture Decisions

CampusShield started from our Milestone 1 proposal for a local, hardened Django + PostgreSQL university LMS hosted in Egypt and adapted from the earlier SkillSphere prototype. This page tracks how the final build lines up with that proposal, what we added along the way, and what we left out on purpose.

## 1. Milestone 1 Commitments vs. Final Build

| Proposal Area | What We Proposed | Current Verified State |
|---|---|---|
| **Egypt On-Premises Hosting** | Single hardened Ubuntu 24.04 server (`campusshield.internal`), Apache + ModSecurity OWASP CRS fronting loopback Gunicorn, local Unix-socket PostgreSQL, and offline-capable daily sign-in. | Verified on Ubuntu 24.04.5 LTS with Apache 2.4.58, ModSecurity 2.9.7 + OWASP CRS, UFW default-deny, PostgreSQL 16 (TCP 5432 closed), and ClamAV 1.5.4. HIBP breach checks default off (`CAMPUS_HIBP=0`) so logins work without internet access. |
| **Single-Stack Django Codebase** | Migrate UI layouts cleanly into Django + PostgreSQL and retire unhardened legacy Flask endpoints. | All templates and stylesheets live under `lms/templates/` and `lms/static/lms/css/` with dead Flask routes, legacy forms, and unused assets removed. The old `skillsphere/` Flask/MySQL tree (and its open `/register` endpoint) was retired after cohort migration finished. |
| **Eight-Role Separation** | Split `Department Manager`, `Teacher`, `Examiner`, `Summary`, `Student`, `IT Administrator`, `Audit Reader`, and OS `Recovery Operator`. | All eight boundaries are enforced server-side in `lms/security/permissions.py`, `lms/views/`, and `lms/management/commands/recovery_link.py`. Pure IT admins cannot edit or approve academic grades. |
| **Auth, Sessions & Recovery** | Argon2id, 12-char minimum, Axes lockout, mandatory staff TOTP MFA + single-use backup codes, and 15-minute operator recovery links. | Strengthened with tuned Argon2id (`t=3, m=64 MiB, p=4`), `__Host-` `SameSite=Strict` cookies (`HttpOnly` on session), 15-minute idle + 8-hour hard session cap, browser/subnet drift kill, `/recovery/` rate limiting (`429`), and immediate session revocation. |
| **Private Coursework Storage** | `0700` storage outside webroot, UUIDv4 filenames, fail-closed ClamAV scanning, and SHA-256 verification on download. | Expanded from 5 MiB PDF-only to **10 MB PDF, DOCX, and ZIP** (`lms/security/uploads.py`, 12 MB Apache body cap) with magic-byte, DOCX `[Content_Types].xml`, ZIP traversal (`../`), and 50 MB zip-bomb checks ahead of fail-closed ClamAV stdin scanning. |
| **Encrypted Backups** | Nightly PostgreSQL + private-file `restic` snapshots copied by host-side `deploy/mac-backup.py` to an encrypted APFS Samsung T7 (`CampusShield/Ubuntu`), targeting 24h RPO / 30m service RTO / 4h host rebuild RTO. | Both `deploy/mac-backup.py` and `deploy/backup.sh` are in `deploy/`. A clean isolated restore drill completed in **2.15 seconds** with owner SHA-256 verified and peer access denied (`404`). `backup.sh` also includes an optional `RESTIC_OFFSITE_REPOSITORY` hook for Phase 2 off-site backups. |
| **Privacy & Data Minimisation** | Fictional adult records only, no national IDs or phone numbers, Egypt PDPL 151/2020 + Decree 816/2025 + Law 175/2018 primary, conditional GDPR/FERPA. | Zero national IDs or phone numbers in the database schema (`0009_streamline_campusshield_schema.py`). Added AES-256-GCM encryption on `Grade.feedback`, a self-service `/privacy/` JSON/PDF export and admin anonymisation portal, and append-only audit logging. |

## 2. What We Added — And What We Left Out

**Added because they directly harden the live web app:**
1. Multi-stage grade approval (`DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED`) with optimistic version locking (`HTTP 409`).
2. Strict `__Host-` `SameSite=Strict` cookies, 15m idle + 8h hard session ceiling, device/`/24` subnet drift checks, and logged CSRF denials (`csrf.denied`).
3. 10 MB PDF/DOCX/ZIP validation (magic bytes, traversal, and zip-bomb checks) ahead of ClamAV.
4. AES-256-GCM column encryption (`EncryptedTextField`) on `Grade.feedback`.
5. `/privacy/` export + anonymisation portal and `/audit/` security dashboard (`?format=json`).
6. Live 9-check web exploit and concurrency script (`tests/security/exploit_dast_suite.py`).

**Left out on purpose to keep the attack surface small:**
- **No browser JWTs or separate `/api/v1/` REST layer:** CampusShield is server-rendered Django, not a React SPA or mobile app. Server-side PostgreSQL sessions give instant revocation, keep tokens out of JavaScript, and drop unneeded dependencies (`PyJWT`, `pydantic`).
- **No public unauthenticated transcript-verification page:** Keeps the unauthenticated surface limited to the welcome page and `/help/`.

## 3. Prerequisites Before Real Student Data

- **Phishing-resistant MFA:** Add FIDO2/WebAuthn passkeys alongside TOTP for IT admins and department managers before allowing broader off-campus access.
- **Off-site immutable Egypt backup copy:** Wire an off-site Egypt WORM/immutable `restic` repo into `RESTIC_OFFSITE_REPOSITORY` so the third copy sits in a separate building/region from the host and Samsung T7.
- **CI DAST automation:** Docker Desktop was inactive on the dev laptop, so dynamic checks ran via `tests/security/exploit_dast_suite.py` plus live Ubuntu ModSecurity, ClamAV, and socket checks. Adding an automated OWASP ZAP job in CI is a sensible next step.
- **Legal & DPO sign-off:** Keep fictional adult records only until University Legal and the DPO confirm PDPC licensing and retention schedules.
