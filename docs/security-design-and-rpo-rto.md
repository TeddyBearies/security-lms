# CampusShield Security Design, Cryptographic Rationale & BCDR Plan

This note explains how CampusShield is structured today on a single hardened Ubuntu 24.04 server in Egypt, how we designed the optional Phase 2 hybrid cloud expansion, why we chose each cryptographic primitive, and how our backup drills measure up against our RPO and RTO targets.

## 1. Active On-Premises Architecture vs. Proposed Phase 2 Hybrid Expansion

Keeping the live pilot strictly separate from future expansion keeps our risk assessment honest:

- **Active Verified Deployment (`docs/diagrams/actual-pdf-data-flow.svg`):** One hardened Ubuntu 24.04.5 LTS host inside Egypt serving `campusshield.internal` over HTTPS. Apache 2.4 + ModSecurity 2.9.7 (OWASP CRS 3.3.5) terminates TLS, strips server banners, enforces a 12 MB request cap, and proxies over loopback to Gunicorn (`127.0.0.1:8100`). PostgreSQL listens only on a local Unix socket with OS peer authentication (`TCP 5432` closed). Uploaded coursework sits in a `0700` directory outside the webroot, scanned fail-closed by ClamAV 1.5.4 over stdin. Routine sign-in and teaching stay **100% independent of external internet services**.
- **Proposed Phase 2 Hybrid Expansion (`docs/diagrams/proposed-expansion-network.svg`):** When the university later scales beyond a single campus LAN host, a cloud edge WAF absorbs public traffic and forwards verified requests into the campus DMZ over a TLS 1.3 mutual-TLS tunnel (`deploy/gateway-mtls.conf`). That reference gateway uses `SSLVerifyClient require` and an Apache 2.4 `Require expr` check pinning the client certificate CN (`cloud-edge-waf.campusshield.internal`) signed by the CampusShield Internal CA.

## 2. Cryptographic & Authentication Choices (And Trade-Offs)

Each cryptographic tool in CampusShield solves one specific problem, and we intentionally avoid blurring them together:

### Password Hashing: Argon2id (`t=3, m=64 MiB, p=4`) vs. PBKDF2 / bcrypt
- PBKDF2-SHA256 is CPU-bound only, making offline GPU cracking far cheaper if a hash table ever leaks. bcrypt adds memory lookups, but caps inputs at 72 bytes and stays fixed at 4 KiB of memory.
- Argon2id (`lms/security/passwords.py`) forces 64 MiB of RAM per hash across 3 passes and 4 lanes, slowing down GPU cracking rigs drastically while staying fast enough for normal campus logins.
- Optional HIBP k-anonymity screening (`HIBPPasswordValidator`, sending only a 5-character SHA-1 prefix) is implemented and unit-tested, but defaults to off (`CAMPUS_HIBP=0`) so CampusShield preserves its standalone offline campus-LAN guarantee.

### Field-Level AES-256-GCM vs. Disk Encryption Alone
- Full-disk encryption (macOS FileVault on the physical host, plus encrypted backup media) protects stolen powered-off drives, but it does nothing while the database is running.
- `EncryptedTextField` (`lms/security/encryption.py`) encrypts sensitive text fields (such as `Grade.feedback`) inside Django with AES-256-GCM and a fresh 96-bit random nonce per write (`gcm1:...`). Authenticated encryption catches silent database bit-flipping as well as reading raw SQL dumps.

### Transport & Server Identity: TLS 1.2/1.3 + Internal CA (+ Phase 2 mTLS)
- Apache enforces modern TLS with HSTS (`max-age=31536000; includeSubDomains; preload`) and server keys stored `0600` outside Git.
- For the Phase 2 hybrid gateway (`deploy/gateway-mtls.conf`), TLS 1.3 with client-certificate verification prevents attackers from bypassing the edge WAF even if IP allowlists drift.

### Multi-Factor Authentication: TOTP Now vs. FIDO2 / WebAuthn Later
- Mandatory TOTP (`django-two-factor-auth`) works offline on any staff smartphone without waiting on hardware-key procurement, backed by single-use static backup codes and operator-verified recovery (`recovery_link --lost-authenticator`).
- Honest limitation (`R002`): TOTP codes can still be phished by a real-time adversary-in-the-middle proxy. Adding FIDO2/WebAuthn passkeys for IT Administrators and Department Managers is our top Phase 2 upgrade because passkeys bind cryptographically to `campusshield.internal`.

### API Tokens: Short-Lived RS256 JWTs + Rotating HttpOnly Refresh Cookies
- Browser sessions remain the default for standard server-rendered web pages, hardened with `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies, a 15-minute idle timeout, an 8-hour absolute ceiling, and device/`/24` subnet drift detection.
- For API integrations (`/api/v1/`), we chose asymmetric **RS256** (10-minute access tokens held in memory only, explicitly blocking `alg: none` and `HS256`) paired with single-use hashed refresh cookies (`__Host-refresh_token`). Replaying a spent refresh cookie immediately revokes the entire `RefreshTokenFamily` and adds live access `jti` values to `RevokedToken`.

### File Integrity & Signed Transcripts: SHA-256 vs. Ed25519
- Stored coursework files use **SHA-256** (`lms/files.py`) to detect accidental corruption or silent disk tampering before download (noting clearly that hashing is not encryption).
- Official student transcripts use **Ed25519** asymmetric signatures (`lms/security/transcripts.py`) stored alongside a `TranscriptRecord` digest so anyone can verify a transcript publicly at `/transcript/verify/` without needing access to the signing key.

## 3. Recovery Objectives (RPO / RTO) & Samsung T7 Backup Strategy

| Objective | CampusShield Target | Measured / Configured Result | How It Works |
|---|---|---|---|
| **RPO (Max Data Loss)** | **24 hours** | **≤ 24 hours** (nightly 02:30 Cairo job) | Coordinated PostgreSQL dump + private `0700` file copy via `deploy/backup.sh` and `deploy/mac-backup.py` |
| **RTO — Isolated Service Restore** | **30 minutes** | **2.15 seconds** measured clean restore drill | Scripted encrypted `restic` restore to clean PostgreSQL + `PRIVATE_ROOT`, verified owner SHA-256 match and peer `404` |
| **RTO — Full Host Rebuild** | **4 hours** | **≤ 4 hours** (documented runbook) | Fresh Ubuntu 24.04 VM + `deploy/` configs + Samsung T7 encrypted snapshot restore |

### Honest Assessment of Backup Immutability (`R010`)
- **What is working right now:** Two independent encrypted copies — live host storage (FileVault-protected SSD) plus the external **encrypted APFS Samsung T7** (`CampusShield/Ubuntu`) storing `restic` snapshots encrypted with AES-256-CTR + Poly1305. Because the Ubuntu guest cannot mount the T7 directly (only host-side `deploy/mac-backup.py` writes to it), a compromised guest VM cannot ransom the backup drive.
- **Remaining gap for full university rollout:** Both the host and the Samsung T7 sit at the same physical site, and the T7 is not hardware-WORM immutable against a compromised host account. `deploy/backup.sh` already includes the `RESTIC_OFFSITE_REPOSITORY` hook so University IT can add a third geographically separated, immutable off-site copy in Egypt before onboarding real student data.
