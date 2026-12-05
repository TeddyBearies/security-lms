# CampusShield Security Design, Cryptographic Rationale & BCDR Plan

This note explains how CampusShield runs today on a single hardened Ubuntu 24.04 server in Egypt, how we structured the optional Phase 2 hybrid expansion, why we chose server-side sessions and each cryptographic control over common alternatives, and how our encrypted Samsung T7 backup drills measure up against our RPO and RTO targets.

## 1. Active On-Premises Deployment vs. Proposed Phase 2 Expansion

- **Active Verified Deployment (`docs/diagrams/actual-pdf-data-flow.svg`):** One hardened Ubuntu 24.04.5 LTS server in Egypt (`campusshield.internal`). Apache 2.4 + ModSecurity 2.9.7 (OWASP CRS 3.3.5) terminates TLS, strips server banners, enforces a 12 MB request cap, and proxies over loopback to Gunicorn (`127.0.0.1:8100`). PostgreSQL listens strictly on a local Unix socket with OS peer authentication (`TCP 5432` closed). Uploaded coursework lives in a `0700` directory outside the webroot, scanned fail-closed by ClamAV 1.5.4 over stdin. Routine teaching and sign-in stay **100% independent of external internet services**.
- **Proposed Phase 2 Hybrid Expansion (`docs/diagrams/proposed-expansion-network.svg`):** If the university later expands beyond a single campus LAN host, a cloud edge WAF absorbs public traffic and forwards verified requests into the campus DMZ over a TLS 1.3 mutual-TLS tunnel (`deploy/gateway-mtls.conf`), using `SSLVerifyClient require` and an Apache 2.4 `Require expr` check pinning the client certificate CN (`cloud-edge-waf.campusshield.internal`).

## 2. Cryptographic & Session Trade-Offs

### Server-Side PostgreSQL Sessions vs. Browser JWTs
- **Why server sessions won for CampusShield:** CampusShield is a server-rendered Django web application, not a mobile app or decoupled JavaScript SPA. Keeping session state on the server in PostgreSQL lets us revoke a compromised or offboarded account **instantly** (one `Session.delete()`), keeps tokens completely out of JavaScript (`localStorage`/`sessionStorage`), and avoids JWT algorithm-confusion or refresh-token complexity altogether.
- **How sessions are hardened:** Production cookies use `__Host-sessionid` and `__Host-csrftoken` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`), paired with a 15-minute idle timeout, an 8-hour hard cap, and browser-family + `/24` subnet drift invalidation (`session.device_drift`).

### Password Hashing: Argon2id (`t=3, m=64 MiB, p=4`) vs. PBKDF2 / bcrypt
- PBKDF2-SHA256 is purely CPU-bound and cracks quickly on GPUs; bcrypt caps input at 72 bytes and stays fixed at 4 KiB of memory.
- Argon2id (`lms/security/passwords.py`) requires 64 MiB of RAM per hash across 3 passes and 4 lanes, dramatically raising offline cracking cost while staying fast during campus logins.
- Optional HIBP k-anonymity breach checking (`HIBPPasswordValidator`, sending only a 5-character SHA-1 prefix) is built in and unit-tested, but defaults off (`CAMPUS_HIBP=0`) to preserve standalone offline operation.

### Field-Level AES-256-GCM Alongside Full-Disk Encryption
- Full-disk encryption (macOS FileVault on the physical host + encrypted APFS Samsung T7) protects stolen powered-off drives, while `EncryptedTextField` (`lms/security/encryption.py`) encrypts `Grade.feedback` inside Django with AES-256-GCM and a fresh 96-bit random nonce per write (`gcm1:...`). That protects sensitive marking notes even if a raw SQL dump is exposed, and GCM authentication tags detect silent ciphertext tampering.

### Transport & Server Identity: TLS 1.2/1.3 + Internal CA
- Apache enforces modern TLS with HSTS (`max-age=31536000; includeSubDomains; preload`) and server keys stored `0600` outside Git.

### Multi-Factor Authentication: TOTP Now vs. FIDO2 / WebAuthn Later
- Mandatory TOTP (`django-two-factor-auth`) works offline on any staff smartphone without waiting on hardware-key procurement, backed by single-use static backup codes and named-operator recovery (`recovery_link --lost-authenticator`).
- Honest limitation (`R-02`): TOTP codes can still be relayed by a real-time adversary-in-the-middle phishing proxy. Adding FIDO2/WebAuthn passkeys for IT Administrators and Department Managers is our top Phase 2 identity upgrade.

### File Integrity: SHA-256 Verification (`lms/files.py`)
- Stored coursework files are hashed with **SHA-256** on upload and re-hashed before every download to catch accidental corruption or silent disk tampering (noting clearly that hashing checks integrity and is not encryption).

## 3. Recovery Objectives (RPO / RTO) & Samsung T7 Backup Strategy

| Objective | CampusShield Target | Measured / Configured Result | How It Works |
|---|---|---|---|
| **RPO (Max Data Loss)** | **24 hours** | **<= 24 hours** (nightly 02:30 Cairo job) | Coordinated PostgreSQL dump + private `0700` file copy via `deploy/backup.sh` and `deploy/mac-backup.py` |
| **RTO — Isolated Service Restore** | **30 minutes** | **2.15 seconds** measured clean restore drill | Scripted encrypted `restic` restore to clean PostgreSQL + `PRIVATE_ROOT`, verified owner SHA-256 match and peer `404` |
| **RTO — Full Host Rebuild** | **4 hours** | **<= 4 hours** (documented runbook) | Fresh Ubuntu 24.04 VM + `deploy/` configs + Samsung T7 encrypted snapshot restore |

### Honest Assessment of Backup Immutability (`R-15`)
- **What works right now:** Two independent encrypted copies — live host storage (FileVault SSD) plus the external **encrypted APFS Samsung T7** (`CampusShield/Ubuntu`) storing `restic` snapshots encrypted with AES-256-CTR + Poly1305. Because the Ubuntu guest cannot mount the T7 directly (only host-side `deploy/mac-backup.py` writes to it), a compromised guest VM cannot ransom the backup drive.
- **Remaining gap before real student rollout:** Both the host and Samsung T7 sit at the same physical site, and the T7 is not hardware-WORM immutable against a compromised host account. `deploy/backup.sh` includes the `RESTIC_OFFSITE_REPOSITORY` hook so University IT can add a geographically separated, immutable off-site copy in Egypt before onboarding real student records.
