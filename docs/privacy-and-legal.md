# Privacy Governance & Legal Notes

CampusShield currently runs on **fictional adult records** (`student-1`, `student-2`, `instructor-1`, `manager-1`, `admin-1`) for local testing and coursework evaluation. Real student records shouldn't be imported until the university's Data Protection Officer (DPO) and Legal Office sign off on licensing, retention periods, and incident contacts.

Because the server runs on premises in Egypt, **Egyptian law is the direct legal baseline**. GDPR and FERPA are included as conditional frameworks in case the university enrols EU/EEA visiting students or runs US exchange/dual-degree courses.

## 1. Personal Data Lifecycle

| Stage | What We Store | How It's Protected | Owner |
|---|---|---|---|
| **Collection** | University code, name, institutional email, department, enrolments, coursework files, marks, feedback, audit logs | No public sign-up—only Department Managers create accounts. National IDs, phone numbers, payment details, biometrics, and proctoring feeds aren't collected and don't exist in the database schema. | Academic Registry |
| **Access & corrections** | Profile fields (`first_name`, `last_name`, `email`) and course records | Users check their details on `/profile/` and flag corrections. Department Managers only save updates after checking university ID in person (`identity_verified`) with signed concurrency tokens. Self-service JSON and multi-page PDF exports live at `/privacy/export/`. | Department Manager (ordinary accounts) / IT (staff) |
| **Retention, erasure & restore rule** | Coursework files, grades, enrolments, `lms_audit`, encrypted `restic` snapshots | Withdrawing an enrolment ends course access while keeping academic history. Replacing a submission deletes the old file after commit and clears any stale mark. Users can ask for anonymisation on `/privacy/`, and an IT admin scrubs identifying fields, disables login, and deletes open browser sessions. **After a backup restore**, Registry and IT must replay any newer erasure or correction requests before reopening the site so erased records don't come back. | Academic Registry & Systems Ops |
| **Disclosure** | Submissions, published marks, rosters, audit logs | Enforced server-side by role and section. Students only see their own submissions and `PUBLISHED` grades. Examiners and Summary readers get narrow read-only views, and pure IT admins can't edit or approve grades. | Academic Registry / Legal & DPO |
| **Incident response** | Suspected stolen credentials, unauthorized downloads, or session drift | IT ends active sessions and revokes factors immediately via `recovery_link --lost-authenticator` or staff revocation, preserves append-only `lms_audit` and Apache/ModSecurity logs, and escalates to the DPO. | University IT -> DPO / Legal |

## 2. Statutory & Regulatory Alignment

### Directly Applicable in Egypt

1. **Egypt Personal Data Protection Law No. 151 of 2020 & Executive Regulations (Ministerial Decree No. 816 of 2025)**
   - **Key obligations:** Lawful basis, purpose limitation, data minimisation, data-subject rights (access, correction, erasure), technical security controls, DPO appointment, Personal Data Protection Centre (PDPC) licensing where required, cross-border transfer rules, and 72-hour breach reporting.
   - **How CampusShield fits:** Keeping PostgreSQL, private coursework files, and encrypted Samsung T7 backups physically inside Egypt avoids cross-border transfers altogether. Schema minimisation, Argon2id, TLS 1.2/1.3, AES-256-GCM encryption on `Grade.feedback`, strict RBAC, and the `/privacy/` export and anonymisation portal support technical compliance directly.
   - **Needs institutional sign-off before live use:** Confirm PDPC licensing status, ratify data retention schedules, and register the university's DPO escalation contact.

2. **Egypt Anti-Cyber and Information Technology Crimes Law No. 175 of 2018**
   - **Key obligations:** Protect systems from unauthorized access or tampering, and keep tamper-resistant technical logs for incident investigations.
   - **How CampusShield fits:** PostgreSQL revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `lms_audit` for the runtime user, SHA-256 checks catch file tampering on download, and Apache/ModSecurity log blocked probes without recording passwords or recovery URLs.

### Conditionally Applicable Frameworks

3. **EU GDPR (Regulation 2016/679)**
   - Applies under Art. 3(2) if the university enrols students or works with external examiners in the EU/EEA.
   - Backed up by Art. 5 (minimisation), Art. 6 (academic basis), Arts. 15–17 (`/privacy/export/`, `/profile/` verified corrections, `/privacy/` anonymisation), Art. 32 (Argon2id, TLS, AES-256-GCM, TOTP MFA, ClamAV), and Arts. 33–34 (`/audit/` activity view to support the 72-hour notification clock).

4. **US FERPA (20 U.S.C. § 1232g)**
   - Applies only under US exchange or dual-degree partner agreements.
   - Supported by section-scoped faculty access, `PUBLISHED`-only student grade visibility, and separating IT administration from academic marking.

## 3. Log Hygiene & User Help (`/help/`)

Logs shouldn't turn into a second place for secrets to leak. In [deploy/apache.conf](../deploy/apache.conf), access logs only write `"%t %>s %D"` and ModSecurity uses `SecAuditLogParts AZ`, keeping passwords, TOTP codes, single-use recovery URLs, and uploaded files out of plain-text logs. `Referrer-Policy: same-origin` strips cross-origin referrers without breaking same-origin form POSTs.

Anyone can open `/help/` straight from the sign-in screen for plain advice: check the `campusshield.internal` address before signing in, use a unique 12+ character passphrase, always sign out on shared lab computers, and report lost authenticators or unexpected account changes to Registry and IT in person.
