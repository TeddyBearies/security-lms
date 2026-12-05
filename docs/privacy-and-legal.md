# Privacy, Legal & Regulatory Alignment

Because the Simpsons University Secure Electronic LMS holds educational records, personal identifiers, and academic assessments, legal compliance is not just paperwork — it directly shapes our database schema, retention policies, and access controls. This document maps our implemented controls to **GDPR** and **FERPA** as the primary governance baseline for Simpsons University, while also noting how the same safeguards align with **Egyptian Personal Data Protection Law No. 151 of 2020** and **Egyptian Anti-Cyber and Information Technology Crimes Law No. 175 of 2018** for the Cairo operating context.

## 1. GDPR Alignment (EU Regulation 2016/679)

| GDPR Provision | Legal Expectation | Concrete Implementation in This LMS |
|---|---|---|
| **Art. 5 (Data Minimization & Storage Limitation)** | Collect only data needed for teaching and assessment; do not keep unnecessary personal data indefinitely. | Account forms collect only university code, name, email, department, and optional encrypted contact fields. Public self-registration is disabled so random external data never enters the database. |
| **Art. 6 (Lawful Basis)** | Process educational records under legitimate academic/contractual necessity with clear notice. | Account creation and enrolment happen through authorized department registries, with every enrolment grant and withdrawal recorded in `Membership` and `Audit`. |
| **Art. 15 (Right of Access)** | Let users obtain a portable copy of their personal data without undue friction. | Self-service `/privacy/export/?format=json` and `?format=pdf`, plus `GET /api/v1/privacy/export`, export the signed-in user's profile, encrypted contact fields (decrypted only for the owner), enrolments, and published grades, logging `privacy.data_exported`. |
| **Art. 16 (Right to Rectification)** | Let individuals correct inaccurate personal details safely. | Students request profile corrections via `/profile/`; department managers review and apply changes only after in-person ID verification (`AccountCorrectionForm.identity_verified`) with HMAC concurrency checks. |
| **Art. 17 (Right to Erasure)** | Support verified deletion/anonymisation when no overriding legal obligation prevents it. | Users request erasure via `/privacy/`; `ROLE_ADMIN` executes audited anonymisation (`/privacy/` or `POST /api/v1/privacy/erasure`) which scrubs name, email, national ID, phone, and disciplinary notes, marks `anonymized_at`, disables login, and revokes every active session and JWT family while preserving anonymized referential integrity for institutional grade statistics. |
| **Art. 32 (Security of Processing)** | Apply state-of-the-art technical measures including encryption, confidentiality, integrity, and resilience. | AES-256-GCM field encryption (`national_id`, `phone_number`, `disciplinary_notes`, `Grade.feedback`), Argon2id passwords, TLS 1.3 + HSTS, strict RBAC, fail-closed ClamAV scanning, and encrypted 3-2-1 WORM backups. |
| **Arts. 33 & 34 (Breach Notification — 72 Hours)** | Detect unauthorized access fast enough to notify regulators within 72 hours and affected individuals when risk is high. | Append-only structured JSON audit logs (`lms_audit`) and the CISO dashboard (`/audit/`, `/api/v1/ciso/metrics`) surface 24-hour failed logins, RBAC denials, device drift, and refresh-token replay alerts immediately. |

## 2. FERPA Alignment (20 U.S.C. § 1232g — Educational Records)

FERPA protects student education records (enrolments, submitted coursework, feedback, and grades) from unauthorized disclosure:

- **Need-to-know scoping:** `lms/policy.py` restricts faculty strictly to the sections they actively teach (`Membership.TEACHER`). A lecturer in another department cannot view a student's submissions, feedback, or grades.
- **No accidental draft leakage:** Students only see grades once they reach `PUBLISHED` status (and transcript exports under `M04-01`/`M04-02` filter strictly on `status=Grade.PUBLISHED`).
- **Separation of IT admin vs academic grades:** Pure `ROLE_ADMIN` accounts cannot alter or approve academic marks, protecting grade integrity from operational overreach.
- **Controlled auditability:** External examiners and summary reviewers receive explicit, revocable read-only grants (`EXAMINER`, `SUMMARY`) that never extend to registry edits or grade changes.

## 3. Local Context Alignment (Egypt Laws 151/2020 & 175/2018)

For deployments hosted in Egypt or serving local university branches, the same technical architecture satisfies the core obligations of local legislation:

- **Egypt PDPL (Law No. 151 of 2020):** Mirrors GDPR principles on lawful collection, purpose limitation, access/rectification/erasure requests, technical security controls, and mandatory breach reporting to the Personal Data Protection Center within 72 hours.
- **Egypt Anti-Cybercrime Law (Law No. 175 of 2018):** Requires service providers to preserve tamper-evident technical access logs and protect system integrity against unlawful access or data alteration. Our PostgreSQL-enforced append-only `lms_audit` table (where `UPDATE` and `DELETE` are revoked from the application DB role) and SHA-256 document verification directly support forensic integrity.

## 4. Logging Hygiene & Sensitive Data Redaction

Security logs are useless if they leak the very secrets they are meant to protect. Across both Apache (`deploy/apache.conf`) and Django (`lms/events.py`, `campus/settings.py`):
- Passwords, TOTP secrets, JWT strings, refresh cookies, and recovery tokens are **never** written to `lms_audit` or application logs.
- `deploy/apache.conf` logs only timestamp, HTTP status, and response duration (`"%t %>s %D"`) and restricts ModSecurity audit parts to `AZ` so single-use recovery URLs and uploaded coursework bytes never land in plain text inside web server logs.
- `Referrer-Policy: no-referrer` stops internal URLs from leaking into outbound browser requests.
