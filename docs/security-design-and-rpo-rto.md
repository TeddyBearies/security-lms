# Security design rationale and agreed recovery objectives (R4)

This document explains the cryptographic, authentication, and continuity decisions implemented in CampusShield, compares them with institutional alternatives, and establishes the agreed **RPO/RTO targets** used to evaluate the Ubuntu release restore drill (H7).

## 1. Authentication comparison: TOTP vs. phishing-resistant MFA vs. institutional SSO

| Mechanism | Security properties | Operational fit for CampusShield | Disposition |
| --- | --- | --- | --- |
| **TOTP + single-use backup codes** (`django-two-factor-auth`) | Protects against password reuse and offline credential dumps; replay-resistant per 30-second window; works offline without external IdP or SMS fees. Vulnerable to real-time adversary-in-the-middle (AiTM) phishing proxies. | Matches Proposal §§3 & 6: fully local operation in Egypt, zero cloud dependency, enforced for all elevated staff (Teacher, Manager, IT, Examiner, Summary, Audit). | **Implemented on assessed release** |
| **Phishing-resistant FIDO2 / WebAuthn passkeys** | Cryptographically binds authentication to the origin hostname (`rpId`), neutralizing AiTM phishing proxies. Requires WebAuthn-capable hardware keys or platform authenticators and spare-key recovery procedures. | Stronger assurance for IT Administrators and Department Managers, especially if off-campus access or public portals expand. | **Recommended Phase 2 upgrade for IT & Managers** |
| **Institutional SSO (OIDC / SAML)** | Centralises lifecycle deprovisioning and login telemetry across campus apps. Introduces an external IdP dependency, single-point-of-failure risk, and token-signing key governance. | Conflicts with the pilot's standalone local-service constraint; suitable when the university deploys a campus-wide IdP with local failover. | **Proposed future integration only** |

## 2. Cryptographic controls and distinct security purposes

Each cryptographic primitive in CampusShield serves a distinct role and must not be conflated:

1. **Password hashing — Argon2id (`Argon2PasswordHasher`)**:
   - *Purpose*: One-way memory-hard key derivation with per-password random salts so leaked database hashes resist GPU/ASIC cracking.
   - *Policy*: Minimum 12 characters plus similarity, common-password, and numeric-only validators; PBKDF2 retained only as a fallback verifier for legacy upgrades.
2. **Transport encryption & server authentication — TLS 1.2/1.3 + Internal CA keys**:
   - *Purpose*: Confidentiality and integrity in transit plus server identity verification against impersonation on the campus LAN.
   - *Key custody*: Server private key resides on Ubuntu with `root:root` / `0600` (or `ssl-cert` read-only) permissions, never committed to Git and never bundled in the source submission archive.
3. **File integrity — SHA-256 digest (`Document.sha256`)**:
   - *Purpose*: Detects accidental corruption or unauthorised byte modification of stored PDFs (`verified_pdf` recomputes SHA-256 on every download and logs `document.verification_failed` on mismatch).
   - *Limitation*: Hashing is **not** encryption and does not defend against an attacker who holds write privileges to both `PRIVATE_ROOT` and PostgreSQL simultaneously.
4. **Encryption at rest & backup encryption**:
   - *Host volume encryption*: macOS FileVault (verified enabled) protects the physical host SSD and VM disk image when powered off; Ubuntu swap/staging/private paths are evaluated in H4.
   - *External backup encryption*: Double-layered — the Samsung T7 uses an **encrypted APFS volume**, and `restic` encrypts every snapshot payload with **AES-256-CTR + Poly1305** using a separate repository passphrase held offline outside the VM and outside Git.

## 3. Agreed recovery objectives (RPO / RTO) and backup architecture gaps

These targets are established prior to the H7 release-cohort restore drill:

| Objective | Agreed Target | Operational Justification |
| --- | --- | --- |
| **RPO (Recovery Point Objective)** | **24 hours** | Aligned with the daily 02:30 Cairo scheduled host-side backup (`deploy/mac-backup.py` → T7 `CampusShield/Ubuntu`). Acceptable for fictional pilot and routine weekly coursework; exam-day high-stakes submissions would require tighter WAL archiving. |
| **RTO — Isolated Service Restore** | **30 minutes** | Time to verify the latest encrypted snapshot, restore PostgreSQL and `PRIVATE_ROOT` on a healthy Ubuntu host, and confirm owner download & peer denial. |
| **RTO — Full Host Rebuild** | **4 hours** | Time to provision a fresh Ubuntu 24.04 LTS VM, apply Apache/CRS/UFW/PostgreSQL/ClamAV configuration, and restore the T7 snapshot after complete host failure. |

### Key recovery, retention and 3-2-1-1-0 / immutability gaps

- **Key custody & recovery**: The restic repository passphrase (`Offline backup recovery password.txt`) is stored outside the Ubuntu VM and excluded from Git. Before live deployment, University IT must place a sealed copy in dual-custody physical storage so staff turnover cannot render backups permanently unreadable.
- **Retention**: Planned retention is 30 daily snapshots plus end-of-term archives aligned with Registry policy. Post-restore verification (R5) must ensure deleted or corrected records are not silently resurrected from older snapshots.
- **Gap against 3-2-1-1-0 & immutability**:
  - *What is achieved*: Two independent copies (internal FileVault SSD + encrypted external Samsung T7) with guest-side ransomware isolation (guest T7 share is disabled; only host-side macOS writes to `CampusShield/Ubuntu`).
  - *Remaining gap*: Both the laptop host and T7 reside at the same physical site (no geographically separated off-site copy), and the T7 volume is not hardware/WORM immutable against a compromised macOS host account. Full institutional rollout requires a third encrypted copy stored off-site in Egypt on immutable/WORM or air-gapped media.
