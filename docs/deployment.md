# Ubuntu Deployment, Recovery & Backup Runbook

This guide walks through running CampusShield on a local Ubuntu 24.04 server inside an approved campus LAN. Apache handles HTTPS and ModSecurity (with the OWASP Core Rule Set), Gunicorn listens only on loopback (`127.0.0.1:8100`), PostgreSQL accepts local Unix-socket connections only, and ClamAV scans every private upload before it touches disk.

## 1. Host Setup & Service Installation

1. **Base host & packages:** Start with an Ubuntu 24.04 host using encrypted disks for the database, swap, temp uploads, and private files (keep disk recovery keys stored separately). Install PostgreSQL, Python (`venv`), Apache, `libapache2-mod-security2`, `modsecurity-crs`, `ufw`, `clamav-daemon`, `clamdscan`, and `restic`. Enable time sync (`systemd-timesyncd` or `chrony`) so TOTP codes don't drift, apply OS updates, and lock down console access.
2. **OS and database accounts:** Create a dedicated non-privileged OS user and PostgreSQL login named `campusshield`, and keep a separate schema-owner account for running migrations. Configure PostgreSQL for local peer authentication only. Deploy the project and its virtualenv under `/srv/campusshield` so the web user can read and execute the app, and create `/var/lib/campusshield/private` owned by `campusshield` with mode `0700`.
3. **Environment file:** Create `/etc/campusshield/app.env` owned by `root`, mode `0600`, with:
   - `DJANGO_SECRET_KEY` (generated once with Django's `get_random_secret_key` and backed up offline)
   - `LMS_PII_KEY` (a 32-byte URL-safe base64 key for AES-256-GCM grade feedback encryption)
   - `CAMPUS_HOSTS=campusshield.internal`
   - `PGDATABASE=campusshield` and `PGUSER=campusshield`
   - `CAMPUS_PRIVATE=/var/lib/campusshield/private`
   - Leave `CAMPUS_LOCAL` and `CAMPUS_SQLITE` unset.
4. **Migrations & least-privilege grants:** As the migration owner, run `python manage.py migrate`, then apply `psql -v ON_ERROR_STOP=1 -f deploy/runtime-grants.sql`. Re-run `runtime-grants.sql` whenever a new migration adds tables so `lms_audit` stays append-only and `campusshield_backup` keeps read access. Next, run `python manage.py collectstatic --noinput`, bootstrap the first department and admin with `initialize_campus`, and set up a periodic `clearsessions` cron or timer.
5. **Gunicorn & ClamAV:** Install [deploy/campusshield.service](../deploy/campusshield.service) in `/etc/systemd/system/`. Enable `clamav-daemon` and `clamav-freshclam`, give the `campusshield` user access to the ClamAV socket, and verify `clamdscan --no-summary -` works as `campusshield` on both a benign PDF and a stopped daemon (fail-closed).
6. **Internal TLS certificate:** Generate a private key (`umask 077`, root-readable only) and request a certificate for `campusshield.internal` from the university's internal CA, placing the chain and key where [deploy/apache.conf](../deploy/apache.conf) expects them:

```sh
umask 077
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out campusshield.csr \
  -subj "/CN=campusshield.internal" -addext "subjectAltName=DNS:campusshield.internal"
```

Verify the live chain from another machine on the LAN with:

```sh
openssl s_client -connect campusshield.internal:443 \
  -servername campusshield.internal -verify_hostname campusshield.internal \
  -CAfile university-ca.pem -verify_return_error
```

7. **Apache & WAF:** Enable Apache modules `ssl`, `headers`, `proxy`, `proxy_http`, and `security2`. Turn on ModSecurity request body inspection and the OWASP CRS ruleset, install [deploy/apache.conf](../deploy/apache.conf), and disable unused default sites. Run `apachectl configtest`, start `campusshield.service`, and reload Apache. Confirm access logs only record `"%t %>s %D"` and ModSecurity uses `SecAuditLogParts AZ` so credentials, OTP tokens, and recovery URLs never hit log files.
8. **Firewall & smoke test:** Configure UFW to allow HTTPS (`443/tcp`) only from the approved teaching LAN and SSH (`22/tcp`) only from the management subnet. Check listeners with `ss -lntp` to confirm PostgreSQL (`5432`) and Gunicorn (`127.0.0.1:8100`) aren't exposed externally, then test sign-in, upload, and download over HTTPS.

### Upgrading Older Data Before Migration 0002

If you're upgrading an older install from before migration `0002_document_integrity`, stop web writes first and point `CAMPUS_PRIVATE` at a verified copy of the private files. That migration hashes existing files to create their SHA-256 baseline and will abort if any file is missing or doesn't match its stored size. If a `document.verification_failed` event ever appears in `lms_audit`, investigate before restoring the file.

## 2. Recovery Operators

Give each authorised recovery operator their own Ubuntu login and add them to the `campusshield-recovery` OS group. Never put the `campusshield` web service user in that group, and don't use shared logins or `root`. Give operators peer-authenticated database access and read access to the settings needed to run `manage.py recovery_link`.

Before issuing a link, check the person's university ID in person, then run:

```sh
python manage.py recovery_link USERNAME
```

Hand the returned path to the user privately—it works once and expires after 15 minutes. If a staff member lost their authenticator phone, pass `--lost-authenticator` after verifying their ID. That immediately clears their old password, deletes their TOTP and static backup devices, and ends every active browser session so they have to enrol a new authenticator. Keep recovery paths out of screenshots, chat logs, and notes.

## 3. Backups & Restore Drills

### Option A: Directly Attached Backup Drive on Ubuntu

Store the encrypted `restic` repository on a separately mounted drive inside Egypt, keeping the `restic` password under separate offline custody. Install [deploy/campusshield-backup.service](../deploy/campusshield-backup.service) and [deploy/campusshield-backup.timer](../deploy/campusshield-backup.timer), and create root-owned `/etc/campusshield/backup.env` defining `CAMPUS_BACKUP_MOUNT`, `RESTIC_REPOSITORY`, `RESTIC_PASSWORD_FILE`, `CAMPUS_PRIVATE`, `PGDATABASE`, and read-only backup credentials (`campusshield_backup`).

Initialize the repository once with `restic init`, then enable the nightly 02:30 timer with `systemctl enable --now campusshield-backup.timer`. Each run checks that the mount is real and writable, briefly pauses Gunicorn so the PostgreSQL dump and private files match cleanly, restarts Gunicorn, encrypts the snapshot with `restic`, and runs `restic check --read-data`.

### Option B: Mac-Hosted Ubuntu VM Backing Up to an Encrypted Samsung T7

When Ubuntu runs inside a Lima VM on macOS, keep any guest-to-T7 shared mount disabled so a compromised guest VM can't reach or ransom the backup drive. Instead, run [deploy/mac-backup.py](../deploy/mac-backup.py) from a macOS user `LaunchAgent` (`edu.campusshield.t7-backup`, scheduled daily at 02:30):

- Pass the external volume mount path, its expected `VolumeUUID` from Disk Utility, and the full path to `limactl` in `ProgramArguments`.
- Inside Ubuntu, place [deploy/backup.sh](../deploy/backup.sh) at `/srv/campusshield/deploy/backup.sh`, keep `/etc/campusshield/restic-offline.password` root-readable only, and allow `campusshield_backup` read-only PostgreSQL access.
- On each run, `mac-backup.py` checks that the attached drive matches the enrolled `VolumeUUID` and has APFS encryption enabled, asks Ubuntu to export an encrypted `restic` archive over stdout, flushes it atomically under `CampusShield/Ubuntu` on the T7, and prints the archive name and SHA-256 checksum.

### Restoring from a Snapshot (or Running a Drill)

Always test restores into a clean directory and a fresh database so you never touch live data. If restoring a `.restic.tar` archive from the T7, verify its SHA-256 checksum first, unpack it into a `0700` directory, and run `restic`:

```sh
umask 077
mkdir -m 0700 "$RESTORE_DIR/repository"
tar -xf "$RETURNED_ARCHIVE" -C "$RESTORE_DIR/repository"
restic -r "$RESTORE_DIR/repository" check --read-data
restic -r "$RESTORE_DIR/repository" restore latest --tag campusshield --target "$RESTORE_DIR/extracted"
pg_restore --exit-on-error --no-owner --no-acl -d campusshield_drill "$RESTORE_DIR/extracted/database.dump"
```

Before reopening a restored production instance, reapply `deploy/runtime-grants.sql`, clear restored browser sessions (`clearsessions`), invalidate any open recovery links, and replay any lawful privacy erasures or corrections recorded after the backup timestamp.

## 4. Temporary Public Demo Access (Optional)

Normal operation stays on the internal campus LAN (`campusshield.internal`). If you ever need a temporary public HTTPS URL for a live demonstration:

1. **Keep data on premises:** Don't copy the database, private uploads, or TLS keys to a cloud host. Either demo directly on the campus LAN, or point a temporary DNS record at a small Cairo TCP-443 forwarder that tunnels back to local Ubuntu Apache over an outbound encrypted tunnel (SSH or WireGuard). Apache still terminates TLS and enforces ModSecurity locally.
2. **Use fictional demo data only:** Seed a separate demo database with `seed_lms`, keep SSH and PostgreSQL private, and keep the T7 guest share disabled.
3. **Verify and tear down:** Test certificate trust and student sign-in from mobile data (Wi-Fi/VPN off) beforehand, then shut down the tunnel, remove the forwarding rule, expire demo sessions, and verify the hostname is unreachable as soon as the session ends.
