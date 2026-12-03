# CampusShield security evaluation

## Architecture decision

Retain Django authentication, private local storage and a local PostgreSQL database for assessed student records. SkillSphere's Flask implementation included useful course ownership checks and parameterised queries. A source review also found plaintext password creation and comparison, an embedded session secret, debug mode at launch and an empty schema file. A clean schema and deliberate activation of fresh fictional accounts address those inherited risks.

Supabase uses PostgreSQL, so Django could connect to its database. Hosted Supabase would introduce an external trust boundary, a network dependency for normal operation, and questions about database and backup location. Those changes conflict with the proposal's local service and Egypt residency assumptions unless the project is formally revised. Supabase Auth and Storage would also duplicate the chosen account, MFA and private-file workflows. Self-hosting could retain locality, but adds services to operate, patch and restore with little benefit for one class. Revisit a managed service for a separately approved non-critical workload, such as public course descriptions. Keep identity records, submissions, grades and audit events on campus.

References: [Supabase Postgres](https://supabase.com/docs/guides/database/overview), [Supabase self-hosting](https://supabase.com/docs/guides/self-hosting).

## Class concepts applied to the LMS

| Concept | What an instructor can inspect |
| --- | --- |
| Public and private keys | The internal CA signs the server certificate. Apache presents it, and the server uses its private key during TLS authentication. See the CSR and hostname verification steps in the deployment guide. |
| Symmetric encryption | TLS session keys protect browser traffic. Restic encrypts database and file backups. Host volume encryption protects a powered-off server and requires verification on Ubuntu. |
| Password hashing and MFA | Django stores salted Argon2 hashes, verifies passwords, then requires staff with elevated access to enrol and use TOTP. Recovery links expire after 15 minutes. Password reset invalidates the used token. |
| Least privilege | Course membership, department scope and ownership are checked on the server. Access to marking, audit logs and enrolment administration is independently assigned. |
| OWASP | Access-control checks address broken access control. Django template escaping, CSRF middleware and ORM queries address common web input risks. The proposal uses ASVS 5.0.0 as a verification reference. Apache configuration anticipates OWASP CRS as an additional filter. |
| Confidentiality, integrity and availability | Owner-checked downloads protect confidentiality. Publication rules, constrained marks and submission version checks protect integrity. An encrypted restore drill tests availability. |

Sources: [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OWASP Core Rule Set](https://coreruleset.org/), [NIST SP 800-30](https://csrc.nist.gov/pubs/sp/800/30/r1/final).

## Risk register and treatment

Scores use proposal likelihood × impact, each 1–5. Low is 1–4, moderate 5–9, high 10–16 and critical 17–25. Residual scores are engineering estimates for the fictional pilot. Review them after target-host testing and whenever roles, hosting or data use changes.

| Asset and weakness | Initial | Owner and treatment | Evidence and remaining exposure | Residual |
| --- | --- | --- | --- | --- |
| Student grades and files. A valid login alone gives insufficient context. | 4×4=16 | Academic registry reviews scoped membership and grants per offering. | Peer file access and out-of-course assessment access denied. Collusion and erroneous authorised grants remain possible. | 2×4=8 |
| Staff credentials. A stolen password could enable grading or administration. | 3×5=15 | IT enforces Argon2, MFA, session expiry and login throttling. Registry verifies recovery requests in person. | A real test TOTP completes the staff login flow. Five failed password attempts trigger a lockout. First-device enrolment and authenticator replacement still need supervised operations. | 2×5=10 |
| Content and forms. Untrusted text or forged changes could alter displayed records. | 3×5=15 | Application maintainer uses autoescaping, CSRF tokens, ORM queries and validated forms. | CSRF submission rejected, sample text escaped and above-maximum mark rejected. Target WAF validation remains open. | 2×4=8 |
| File storage. Harmful or oversized uploads threaten readers and disk capacity. | 3×4=12 | Operations maintains scanner definitions, per-file and per-user limits, private storage, forced downloads and free-space alerts. | Simulated rejected and unavailable scanner outcomes prevent storage. Linux daemon integration, disk alerts and detection quality require host testing. A crash between filesystem and database writes can leave an unreferenced private file. | 3×4=12 |
| Teaching continuity. One host or device could fail. | 3×4=12 | Operations takes encrypted off-device backups, reviews failed jobs and runs restore drills. | Separate database and file restore passed locally. Timed production backup, device independence and recovery time require Ubuntu verification. | 2×4=8 |
| Audit records and secrets. A powerful runtime role could erase evidence. | 3×5=15 | DBA separates runtime and migration roles, restricts audit changes and protects recovery material. | Verified runtime INSERT granted and UPDATE, DELETE, TRUNCATE denied on audit table. A database owner or host administrator retains broad access. | 2×5=10 |

Keep the installation on fictional adult data while high risks remain. Limit data collection, document access and correction decisions, agree retention and deletion periods, and include restored backups in those decisions. The proposal identifies Egypt's Personal Data Protection Law 151/2020 and Executive Regulations 816/2025. The assignment also asks the university to assess GDPR and FERPA obligations. The institution must determine applicability and its legal basis before live use.

## Verification record

The application suite passed against a disposable PostgreSQL 17.4 cluster using the normal Django request stack. The dependency manifest pins Django 5.2.20. Repeat checks when upgrading the production database or application packages.

| Procedure | Observed outcome |
| --- | --- |
| `python manage.py test` | 12 tests passed. Coverage includes login throttling, a password-plus-TOTP login, mandatory staff enrolment, single-use recovery, CSRF, grant scope, escaped publications, grade limits, cross-student downloads, deadline checks, scanner failure and replacement of previously marked work. |
| `python manage.py makemigrations --check --dry-run` | No pending schema changes. |
| `pip-audit -r requirements.txt` | No known advisories reported for the resolved dependency set at evaluation time. |
| `bandit -r campus lms -x lms/tests.py` | Two low-severity findings for importing subprocess and starting the scanner process. The command uses a deployment-controlled executable, fixed arguments, stdin for document bytes, a timeout and no shell. No medium or high findings. |
| Production `manage.py check --deploy` | Two warnings about subdomain HSTS and public preload. HSTS is enabled on the LMS hostname. Authority over sibling hosts is outside this internal deployment. |
| Local TLS handshake | Started Gunicorn on loopback with a temporary CA-signed ECDSA certificate. A trusted client retrieved the portal over HTTPS and observed HSTS, CSP and no-store headers. Hostname verification accepted localhost and rejected a different hostname. The target Apache certificate chain still needs its own check. |
| SQL privilege review | After applying the deployment grants as schema owner, `has_table_privilege` for the runtime role returned true for audit INSERT and false for UPDATE, DELETE and TRUNCATE. |
| Encrypted restore drill | Dumped a populated PostgreSQL database, backed it up with a synthetic private submission using restic 0.20.0, ran repository verification with data reads, restored into a separate directory and database, then checked the student, assignment, document reference and exact file bytes. |

The PostgreSQL and restic drill ran on the development Mac. It exercised backup contents and recovery independently of the Linux service timer. The web tests use a simulated scanner to exercise success and failure deterministically. Ubuntu host encryption, live ClamAV, TLS trust, UFW, Apache/CRS, passive ZAP analysis and network exposure still require target-host evidence. Record the actual deployment settings and results before claiming those controls work.
