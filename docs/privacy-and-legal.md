# CampusShield Privacy Governance & Legal Analysis

CampusShield runs on **fictional adult records** (`student-1`, `student-2`, `instructor-1`, `manager-1`, `admin-1`) for the pilot and coursework evaluation. Real student data should not be loaded until the university's Data Protection Officer (DPO) and Legal Office ratify the institutional governance items noted below.

Because CampusShield is hosted on premises in Egypt, **Egyptian statutory law is the directly applicable baseline**, while GDPR and FERPA are analyzed as conditional international frameworks for visiting students or partner programmes.

## 1. Personal-Data Lifecycle & Minimisation

| Stage | Data Held | How CampusShield Protects It | Responsible Role |
|---|---|---|---|
| **Collection & minimisation** | University code, name, institutional email, department, enrolments, coursework files, marks, feedback, security audit logs | Public registration is disabled. Only Department Managers create accounts. CampusShield collects **no national IDs, phone numbers, payment details, biometrics, or exam-proctoring feeds** — those fields are absent from the database schema altogether. | Academic Registry |
| **Access & verified corrections** | Profile details (`first_name`, `last_name`, `email`) and course records | Users view their own profile at `/profile/` and request corrections. A Department Manager applies changes only after verifying university ID in person (`AccountCorrectionForm.identity_verified`) with HMAC concurrency checks. Self-service data export (JSON or PDF) is available at `/privacy/export/`. | Department Manager (ordinary accounts) / IT (staff roles) |
| **Retention, erasure & post-restore rule** | Coursework files, grades, memberships, `lms_audit`, `restic` snapshots | Withdrawing an enrolment revokes course access while preserving academic history. Replacing a submission removes the prior file after commit and clears any stale draft mark. Users can request anonymisation at `/privacy/`; an IT Administrator executes audited erasure that scrubs identifying fields, disables login, and immediately deletes all active browser `Session` rows. **Post-restore rule:** after restoring an older Samsung T7 snapshot, Registry and IT must replay any subsequent lawful erasure or correction log before reopening the service so erased records never reappear. | Academic Registry & Systems Operations |
| **Authorised disclosure** | Submissions, published marks, rosters, audit logs | Enforced server-side by role and section. Students see only their own submissions and `PUBLISHED` grades. Examiners and Summary readers hold narrow read-only grants. Pure IT administrators cannot edit or approve grades. | Academic Registry / Legal & DPO |
| **Breach detection & containment** | Suspected stolen credentials, unauthorized file access, or session drift | IT ends active browser sessions and revokes factors immediately via `recovery_link --lost-authenticator` or staff revocation, preserves append-only `lms_audit` and Apache/ModSecurity logs, and escalates to the DPO. | University IT -> DPO / Legal |

## 2. Regulatory & Statutory Alignment

### Directly Applicable in Egypt (Primary Baseline)

1. **Egypt Personal Data Protection Law No. 151 of 2020 & Executive Regulations (Ministerial Decree No. 816 of 2025):**
   - **What it requires:** Lawful basis for processing, purpose limitation, data minimisation, data-subject rights (access, correction, erasure), strong technical safeguards, DPO appointment, Personal Data Protection Centre (PDPC) licensing where applicable, cross-border transfer controls, and statutory breach notification (72 hours to the PDPC and affected individuals where applicable).
   - **How CampusShield aligns:** Keeping PostgreSQL, private coursework files, and encrypted Samsung T7 backups physically inside Egypt avoids cross-border transfers. Strict schema minimisation, Argon2id hashing, TLS 1.3, AES-256-GCM field encryption on `Grade.feedback`, strict RBAC, and the `/privacy/` export and anonymisation portal directly support technical compliance and data-subject rights.
   - **Institutional sign-off needed before live rollout:** Confirm PDPC licensing status, ratify retention schedules, and register the university DPO escalation contact.

2. **Egypt Anti-Cyber and Information Technology Crimes Law No. 175 of 2018:**
   - **What it requires:** Protects system integrity against unlawful access, interception, or alteration, and requires operators to preserve tamper-evident technical logs for incident investigations.
   - **How CampusShield aligns:** PostgreSQL revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `lms_audit` from the runtime database user, SHA-256 checks catch silent file tampering on every download, and Apache/ModSecurity logs record blocked probes without leaking credentials or recovery URLs.

### Conditionally Applicable International Frameworks

3. **EU General Data Protection Regulation (GDPR — Regulation 2016/679):**
   - Applies under Art. 3(2) if the university enrolls students or works with external examiners located in the EU/EEA.
   - Supported by **Art. 5** (minimisation), **Art. 6** (documented academic basis), **Arts. 15–17** (`/privacy/export/`, `/profile/` verified corrections, `/privacy/` audited anonymisation), **Art. 32** (Argon2id, TLS 1.3, AES-256-GCM, TOTP MFA, ClamAV), and **Arts. 33–34** (real-time security telemetry on `/audit/` to meet the 72-hour notification clock).

4. **US Family Educational Rights and Privacy Act (FERPA — 20 U.S.C. § 1232g):**
   - Applies only under US dual-degree or exchange partner agreements.
   - Supported by strict section-scoped faculty access (need-to-know educational interest), `PUBLISHED`-only student grade visibility, and separation of IT administration from academic marking.

## 3. Log Hygiene & User Safety Guidance (`/help/`)

Security logs should never leak secrets. In [deploy/apache.conf](../deploy/apache.conf), access logs record only `"%t %>s %D"` and ModSecurity uses `SecAuditLogParts AZ`, keeping passwords, TOTP tokens, single-use recovery URLs, and uploaded files out of plain-text server logs. `Referrer-Policy: no-referrer` prevents internal URLs from leaking out of the browser.

Every user can reach `/help/` straight from the sign-in screen for four practical habits: verify the `campusshield.internal` HTTPS address before signing in, use a unique 12+ character passphrase, always click **Sign out** on shared lab computers (never saving passwords in the browser), and report lost authenticators or unexpected account changes to Registry and IT in person.
