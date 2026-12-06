# Security Design, Crypto Trade-Offs & Backup Plan (RPO / RTO)

This note covers why we picked each session and crypto choice over common alternatives, how the current single-host Egypt setup compares to the proposed Phase 2 hybrid gateway, and how our Samsung T7 backup drills stack up against our recovery targets.

## 1. Current Single-Host Setup vs. Proposed Phase 2 Expansion

- **Current setup ([docs/diagrams/actual-pdf-data-flow.svg](diagrams/actual-pdf-data-flow.svg)):** One Ubuntu 24.04.5 LTS server in Egypt (`campusshield.internal`). Apache 2.4 + ModSecurity terminates TLS, strips server banners, enforces a 12 MB upload cap, and proxies to loopback Gunicorn (`127.0.0.1:8100`). PostgreSQL listens on a local Unix socket with peer auth (`TCP 5432` closed), and ClamAV scans uploaded files over stdin before they land in a `0700` folder outside the webroot. Daily sign-in and coursework work with zero external internet dependency.
- **Proposed Phase 2 hybrid expansion ([docs/diagrams/proposed-expansion-network.svg](diagrams/proposed-expansion-network.svg)):** If the university later needs public off-campus traffic at scale, a cloud edge WAF can sit in front and forward vetted requests into the campus DMZ over a TLS 1.3 mutual-TLS tunnel ([deploy/gateway-mtls.conf](../deploy/gateway-mtls.conf)). Apache requires a client certificate signed by the internal CA (`SSLVerifyClient require`) and pins the client CN to `cloud-edge-waf.campusshield.internal`.

## 2. Why We Made Each Crypto & Session Choice

### Server-Side PostgreSQL Sessions vs. Browser JWTs
- CampusShield renders HTML on the server—there's no SPA or native mobile client that needs stateless tokens.
- Storing sessions in PostgreSQL lets us kill a compromised or offboarded session immediately with one `Session.delete()`, keeps auth secrets completely out of `localStorage`/`sessionStorage`, and avoids JWT algorithm-confusion or refresh-token rotation bugs.
- Production cookies use `__Host-sessionid` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`) and `__Host-csrftoken` (`Secure`, `SameSite=Strict`, `Path=/`), backed by a 15-minute idle timeout, an 8-hour hard cap, and browser-family + `/24` subnet drift detection.

### Password Hashing: Argon2id (`t=3, m=64 MiB, p=4`) vs. PBKDF2 / bcrypt
- PBKDF2-SHA256 only burns CPU cycles and cracks much faster on GPUs. bcrypt tops out at 72-byte passwords and only uses 4 KiB of memory.
- Tuned Argon2id (`lms/security/passwords.py`) forces 64 MiB of RAM per hash across 3 passes and 4 lanes—still snappy for campus sign-ins, but far more expensive to crack offline.
- Optional HIBP k-anonymity checking (`HIBPPasswordValidator`, sending only a 5-character SHA-1 prefix) is built in and tested, and stays off by default (`CAMPUS_HIBP=0`) so logins never stall offline.

### Field-Level AES-256-GCM Alongside Full-Disk Encryption
- Full-disk encryption (FileVault on the Mac host + encrypted APFS on the Samsung T7) only protects powered-off stolen hardware.
- `EncryptedTextField` (`lms/security/encryption.py`) encrypts `Grade.feedback` inside Django with AES-256-GCM and a fresh 96-bit random nonce on every save (`gcm1:...`). Even if someone gets hold of a raw SQL dump, marking notes stay unreadable, and GCM's authentication tag catches ciphertext tampering.

### Transport & Server Identity: TLS 1.2/1.3 + Internal CA
- Apache enforces TLS 1.2/1.3 with HSTS (`max-age=31536000; includeSubDomains; preload`), keeping server private keys mode `0600` outside Git.

### Multi-Factor Authentication: TOTP Today, Passkeys Later
- Mandatory TOTP (`django-two-factor-auth`) works offline on any staff smartphone without waiting on hardware-key procurement, backed by single-use backup codes and operator-run `recovery_link --lost-authenticator`.
- **Known limitation:** TOTP codes can still be relayed by a real-time phishing proxy. Adding FIDO2/WebAuthn passkeys for IT admins and department managers is the next identity upgrade before broader remote access.

### File Integrity: SHA-256 Verification (`lms/security/uploads.py`)
- Coursework files are hashed with SHA-256 on upload and re-hashed on every download to catch disk corruption or silent tampering. (Hashing proves integrity; disk encryption protects confidentiality.)

## 3. Recovery Targets (RPO / RTO) & Backup Strategy

| Objective | Target | Measured / Configured | How It Works |
|---|---|---|---|
| **RPO (Max Data Loss)** | **24 hours** | **<= 24 hours** (nightly 02:30 Cairo job) | Coordinated PostgreSQL dump + private `0700` file copy via `deploy/backup.sh` and `deploy/mac-backup.py` |
| **RTO — Service Restore** | **30 minutes** | **2.15 seconds** measured drill | Encrypted `restic` restore into a clean PostgreSQL DB + `PRIVATE_ROOT`, verified with owner SHA-256 match and peer `404` |
| **RTO — Full Host Rebuild** | **4 hours** | **<= 4 hours** (documented runbook) | Fresh Ubuntu 24.04 VM + `deploy/` configs + Samsung T7 snapshot restore |

### Backup Immutability & Remaining Gap
- **What's protected today:** Live host storage (FileVault SSD) plus an external encrypted APFS Samsung T7 (`CampusShield/Ubuntu`) storing `restic` snapshots encrypted with AES-256-CTR + Poly1305. Because the Ubuntu guest VM never mounts the T7 directly (only host-side `deploy/mac-backup.py` writes to it), a compromised guest can't reach or encrypt the backup drive.
- **What still needs adding before live rollout:** Both the host and the Samsung T7 sit in the same physical location, and a compromised host account could still delete T7 files. `deploy/backup.sh` includes a `RESTIC_OFFSITE_REPOSITORY` hook so University IT can replicate encrypted snapshots to a geographically separate, immutable off-site target inside Egypt.
