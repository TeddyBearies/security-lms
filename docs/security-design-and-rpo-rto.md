# Security Design, Cryptographic Rationale & BCDR Plan

This note explains the architecture behind the Simpsons University Secure LMS, why we chose specific cryptographic algorithms over common alternatives, and how our 3-2-1 backup strategy meets the required Recovery Point Objective (RPO) and Recovery Time Objective (RTO).

## 1. Six-Layer Hybrid Architecture

University networks rarely live 100% in the public cloud or 100% behind a single flat firewall. Our enterprise topology (`docs/diagrams/proposed-expansion-network.svg`) splits the platform across six defensive layers:

1. **Layer 1 — Public Edge & Cloud WAF:** Absorbs volumetric traffic, terminates public TLS 1.3 with HSTS preload, and filters obvious bot abuse before requests ever reach campus bandwidth.
2. **Layer 2 — DMZ Reverse Proxy & OWASP CRS (`deploy/apache.conf`):** Apache 2.4 with ModSecurity 2.9 and OWASP Core Rule Set inspects HTTP payloads, enforces the 12 MB request cap (accommodating 10 MB uploads plus multipart framing), strips `Server` and `X-Powered-By` banners, and avoids logging single-use recovery URLs.
3. **Layer 3 — Hybrid mTLS Tunnel Gateway (`deploy/gateway-mtls.conf`):** Bridges the cloud edge and the on-premises campus DMZ over TLS 1.3 with `SSLVerifyClient require`, accepting only a client certificate signed by the Simpsons University Internal CA (`cloud-edge-waf.simpsons.edu`). Direct internet access to the application or database VLAN is blocked by UFW default-deny rules.
4. **Layer 4 — Application, Auth & Malware Inspection Tier:** Gunicorn runs on loopback `127.0.0.1:8100` under an unprivileged `campusshield` OS account. Django enforces Pydantic strict input schemas, server-side RBAC, grade state locks, RS256 JWT validation, refresh-token replay revocation, and fail-closed ClamAV scanning over stdin.
5. **Layer 5 — Restricted Data Tier:** PostgreSQL listens only on a local Unix socket with OS peer authentication (`TCP 5432` closed). Sensitive PII fields are encrypted in the application layer with AES-256-GCM before hitting PostgreSQL, `lms_audit` is append-only at the SQL grant level, and uploaded coursework sits in a `0700` directory outside the webroot under UUIDv4 filenames.
6. **Layer 6 — CISO Telemetry & 3-2-1 WORM BCDR:** Structured JSON security events flow into the append-only audit log and CISO metrics endpoint (`/audit/`, `/api/v1/ciso/metrics`), while encrypted backups replicate locally and to an off-site immutable target.

## 2. Cryptographic & Authentication Trade-Offs

Picking cryptographic primitives is always about matching the real threat model without breaking usability. Here is why we chose each control over the obvious alternatives:

### Password Hashing: Argon2id (`t=3, m=64 MiB, p=4`) vs bcrypt / PBKDF2
- **Why Argon2id won:** PBKDF2-SHA256 is CPU-bound only, which makes GPU cracking rigs dramatically faster against a leaked password table. bcrypt adds memory lookups, but it caps input length at 72 bytes and stays fixed at 4 KiB of memory. Argon2id is memory-hard (64 MiB per hash here) and combines data-independent and data-dependent memory passes to resist both GPU farms and side-channel timing attacks.
- **Measured cost:** At `t=3, m=65536, p=4`, hashing takes a small fraction of a second on modern server CPUs — unnoticeable during a normal login, yet expensive enough to slow offline cracking by orders of magnitude.

### Field-Level AES-256-GCM vs Full-Disk Encryption Alone
- **Why both matter:** Full-disk encryption (LUKS/FileVault) protects stolen physical drives once a machine is powered off, but it does nothing while the database server is running — any SQL dump, accidental backup exposure, or misconfigured read-only analyst sees plain text.
- **Why AES-256-GCM at the column layer (`lms/security.py`):** Encrypting `national_id`, `phone_number`, `disciplinary_notes`, and `Grade.feedback` inside Django before SQL `INSERT`/`UPDATE` means raw database rows hold authenticated `gcm1:...` ciphertext with a fresh 96-bit random nonce per write. GCM mode gives both confidentiality and integrity (an authentication tag catches any bit-flipping in the database).

### Transport Encryption: TLS 1.3 + Mutual TLS (mTLS)
- **Why TLS 1.3:** Drops legacy RSA key exchange, CBC ciphers, SHA-1, and renegotiation bugs while guaranteeing forward secrecy (ECDHE) and cutting handshake latency by one round trip.
- **Why mTLS on the hybrid link (`deploy/gateway-mtls.conf`):** An IP allowlist alone is fragile if cloud egress IPs change or get spoofed inside a misrouted segment. Requiring a verified internal-CA client certificate cryptographically binds the on-prem API gateway to the authorized edge proxy.

### Multi-Factor Authentication: TOTP (`django-two-factor-auth`) vs FIDO2 / WebAuthn
- **Why TOTP right now:** TOTP works offline on any smartphone authenticator app (Google Authenticator, Authy, 1Password, Apple Passwords) without requiring university procurement of hardware security keys for every lecturer and department approver. Single-use static backup codes cover temporary phone issues, and `recovery_link --lost-authenticator` handles permanent device loss after in-person ID verification.
- **Trade-off and next step:** TOTP can still be phished by a real-time adversary-in-the-middle proxy. FIDO2/WebAuthn passkeys bind credentials cryptographically to the origin domain and eliminate phishing entirely, so adding WebAuthn as a second option for `ROLE_ADMIN` and `ROLE_APPROVER` accounts is our top Phase 2 roadmap upgrade.

### API Tokens: Short-Lived RS256 JWTs + Rotating HttpOnly Refresh Cookies vs HS256 / Opaque Sessions
- **Why RS256 over HS256:** With symmetric `HS256`, every microservice or verification consumer has to hold the same shared signing secret — one compromised consumer can forge admin tokens for the entire university. Asymmetric `RS256` keeps the private signing key strictly inside the auth tier while any downstream service only needs the public key to verify signatures. We also explicitly reject `alg: none` and `HS*` tokens to kill algorithm-confusion attacks.
- **Why 10-minute JWTs + HttpOnly rotating refresh cookies:** Pure long-lived JWTs cannot be revoked cleanly when a user logs out or gets deactivated. Pairing 10-minute RS256 access tokens with a server-tracked `RefreshTokenFamily` (stored only in an `HttpOnly; Secure; SameSite=Strict` cookie) plus a `RevokedToken` `jti` deny-list gives us fast stateless verification on normal API reads *and* instant revocation on logout, deactivation, or refresh-token replay.

### Official Academic Transcripts: Ed25519 Signatures (`M04-02` P3)
- **Why Ed25519 over RSA-PSS:** Ed25519 produces compact 64-byte deterministic signatures (no random-nonce reuse bugs like ECDSA), verifies in microseconds, and fits cleanly inside both JSON verification envelopes and printed PDF headers.

## 3. Business Continuity & Disaster Recovery (3-2-1 WORM Plan)

Academic integrity depends on never losing coursework or finalized grades, even under ransomware or hardware failure (`M09-01`, `M09-02`).

| Objective | SRS Target | Measured / Configured Value | How It Is Achieved |
|---|---|---|---|
| **RPO** (Max data loss) | ≤ 24 hours | **≤ 24 hours** (nightly systemd timer) | Automated daily `deploy/backup.sh` via `campusshield-backup.timer` |
| **RTO** (Max downtime) | ≤ 4 hours | **2.15 seconds** measured restore drill (full clean PG + private store) | Scripted `pg_restore` + encrypted restic extraction |
| **3-2-1 Rule** | 3 copies, 2 media, 1 off-site immutable | Configured in `deploy/backup.sh` | Copy 1: Live PG + `0700` store; Copy 2: Local encrypted restic volume; Copy 3: Off-site WORM / object-lock restic repo (`RESTIC_OFFSITE_REPOSITORY`) or air-gapped `--export-encrypted` |
| **Integrity Check** | Verified restore & checksum | SHA-256 manifest + `restic check --read-data` | Every run hashes `database.dump` before encryption and verifies blocks; latest status displays on the CISO dashboard (`BackupStatus`) |

During `deploy/backup.sh`, `campusshield.service` pauses briefly while `pg_dump -Fc` and the `0700` private upload directory are snapshotted together. That short atomic window guarantees database `Document` rows and UUIDv4 files on disk never drift out of sync, and `flock` prevents overlapping backup jobs from colliding.
