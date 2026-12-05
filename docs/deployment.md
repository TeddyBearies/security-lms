# Local Ubuntu deployment and recovery

This runbook targets a local Ubuntu service on the approved LAN. Configure Apache to terminate HTTPS and apply ModSecurity with the OWASP Core Rule Set (CRS), Gunicorn to listen on loopback, PostgreSQL to accept local connections and ClamAV to scan private uploads. Public assets and submitted work have separate directories.

## Instructor access

The laptop is the selected physical host. The current Mac rehearsal runs Django with PostgreSQL over a private Unix socket. Sign-in, course access and an external-device restore have been verified. The assessed Ubuntu VM now boots on the laptop. The initial host check verified Ubuntu 24.04.5 LTS on ARM64 with an ext4 root on a 24 GiB sparse disk protected by the Mac’s FileVault. UFW allows SSH from the Lima management gateway. The laptop connects using `limactl shell campusshield`. Ubuntu and macOS verified reads, writes and cleanup on the encrypted T7. The dedicated folder at `/mnt/campusshield-backup` later returned a bad file descriptor even though it still appeared in the mount table. The VM recovered with that share disabled. The host-scheduled transfer subsequently passed with the guest share disabled. The backup script stopped before staging files when the mount was absent. The baseline runs in Ubuntu with Gunicorn on guest loopback and PostgreSQL on a private Unix socket. The assessed HTTPS route still needs verification.

### Discussion-day public demonstration

The demonstration requires an external HTTPS URL that the presenter can open on the laptop. This temporarily extends the proposal’s approved-network boundary. Record the access window, network owner’s permission, endpoint location and responsibility for DNS, certificates and logs. Use a separate fictional demonstration dataset and resolve the open access-control findings before offering public sign-in.

Point the public hostname at a small virtual server in Cairo. The Ubuntu VM on the Mac initiates an outbound encrypted tunnel to this gateway, so the Mac’s router needs no inbound port forwarding. The gateway forwards public TCP 443 through the tunnel to Apache on Ubuntu. Apache presents the publicly trusted certificate and applies the WAF before sending the request to Gunicorn. PostgreSQL and private coursework files stay on Ubuntu. Keep SSH management restricted and the T7 guest share disabled. The hostname, gateway and certificate are pending; show Hassan the rental cost before provisioning a paid gateway.

Before discussion day, keep the Mac powered, awake and online and test the assessed revision from a phone on mobile data with Wi-Fi and VPN off. Verify certificate trust, sign in as a fictional student and open an enrolled course. Record the URL and result without credentials. Use that URL during the discussion. At the end, close the public route, expire demo access and verify closure from mobile data. [Hosting decision](proposal-alignment.md#what-the-instructor-will-connect-to)

## Install the service

1. Provision a supported Ubuntu host with encrypted storage for the database, swap, upload spool and private files. Keep disk recovery material under separate custody. Install PostgreSQL, Python with venv support, Apache, libapache2-mod-security2, modsecurity-crs, UFW, clamav-daemon, clamdscan and restic. Configure time synchronisation for TOTP. Apply security updates and restrict physical and console access.
2. Create a dedicated OS user and PostgreSQL login named `campusshield`. Use a separate migration owner for the database. Keep PostgreSQL local and use peer authentication for the service user. Install the project and its venv under `/srv/campusshield` as a deployment operator. The web user needs read and execute access to code and binaries. It needs write access to `/var/lib/campusshield/private`, mode 0700. Supply sufficient free space and monitor the filesystem.
3. Create `/etc/campusshield/app.env`, owned by root, mode 0600. Set a stable random `DJANGO_SECRET_KEY`, `CAMPUS_HOSTS=campusshield.internal`, `PGDATABASE=campusshield`, `PGUSER=campusshield` and `CAMPUS_PRIVATE=/var/lib/campusshield/private`. Keep the local demonstration switches unset. Generate the signing secret once using Django's get_random_secret_key. Preserve it privately for recovery. Use the actual internal DNS name consistently.
4. With the migration owner's credentials, run `python manage.py migrate` and apply `psql -v ON_ERROR_STOP=1 -f deploy/runtime-grants.sql` in the LMS database. Reapply grants after schema changes. The runtime role must have no schema ownership, privileged memberships, superuser status or create-role rights. Run `collectstatic --noinput`, initialise the department and administrator, and issue the activation link through a trusted operator as described in the README. Authorised local operators verify identity before issuing a link. Schedule Django's `clearsessions` periodically.
5. Install `deploy/campusshield.service` under `/etc/systemd/system/`. Enable the ClamAV daemon and signature updater, and verify the service can scan a benign PDF via stdin as the application user. Give the service access to the scanner socket. Test both a permitted upload and scanner unavailability on the host.
6. Obtain a certificate for the internal DNS name from the university's trusted CA. An example request on the server appears below. Set the server key to root-only read access. Configure the CA-signed certificate chain and key at the paths used by `deploy/apache.conf`. The browser must trust the issuing CA. Keep the CA signing key off the LMS.
7. Enable Apache modules ssl, headers, proxy, proxy_http and security2. Enable the installed CRS ruleset and ModSecurity request body inspection. Confirm the rules are loaded once. Use the supplied virtual host as the LMS site and remove unrelated default sites from the dedicated host. Check `apachectl configtest` and the active vhosts and modules, then enable the Gunicorn service and reload Apache. Review WAF audit and error log destinations, retention and permissions. Avoid logging request bodies, tokens and credentials. Ubuntu's Apache logrotate policy handles its log directory. Limit journald storage and access locally.
8. Restrict inbound UFW rules to HTTPS from the approved teaching LAN and SSH from the management subnet. Preserve the management route before enabling the firewall. Verify exposed listeners with `ss -lntp`. Confirm that PostgreSQL and Gunicorn are unreachable from a student workstation. Validate normal sign-in, private PDF submission and marking through HTTPS with the WAF enforcing. Record the host, date and observed results.

```sh
umask 077
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out campusshield.csr \
  -subj "/CN=campusshield.internal" -addext "subjectAltName=DNS:campusshield.internal"
```

A browser validates the certificate chain and hostname. The server demonstrates possession of its private key during the TLS handshake. Session keys encrypt subsequent HTTP traffic. Test the deployed chain and name using `openssl s_client -connect campusshield.internal:443 -servername campusshield.internal -verify_hostname campusshield.internal -CAfile university-ca.pem -verify_return_error`. The local Django development server uses HTTP.

### Upgrading an existing installation

Before applying LMS migration 0002, stop web writes and confirm the private files match a trusted backup or other independently verified copy. Set `CAMPUS_PRIVATE` to that storage directory for the migration owner. The migration establishes the first SHA-256 baseline for existing documents. Missing or incorrectly sized files stop the transaction. Restore a trusted copy and rerun the migration. Subsequent downloads verify the exact bytes against the stored digest. Investigate a `document.verification_failed` audit event before restoring an affected file.

## Recovery operators

Assign each authorised operator an individual Ubuntu login and membership in the `campusshield-recovery` OS group. Keep the web service user outside that group. Provision local peer-authenticated database access for the named operator under the installation's recovery permissions, and give the operator protected access to the Django settings needed for issuance. Keep shared and root logins out of this procedure. After a fresh OS login, verify the operator can issue a link for a fictional account, the audit record names that login, and an ordinary account is denied. Review group membership when staff change.

Verify identity in person before issuing a link. Run `python manage.py recovery_link USERNAME` from the operator's own login and hand the path privately to the account holder. Use `--lost-authenticator` only for a verified device loss. This also invalidates the previous password and sessions, removes the old factors and requires a fresh password and staff authenticator enrolment. The link expires after 15 minutes. Keep the path and authenticator material out of screenshots, command logs and the risk register.

## Backups and recovery

For the Mac-hosted VM, use the [scheduled T7 backup on the Mac](#scheduled-t7-backup-on-the-mac). macOS writes the encrypted archive only under `CampusShield/Ubuntu` on the T7. Keep the guest share disabled and the recovery password under separate custody.

**For an Ubuntu installation with its own directly attached backup device.** Keep the encrypted restic repository on a separately mounted local backup device in Egypt. Keep an offline protected copy of the restic password and institution-managed secrets. Install the supplied backup service and timer next to the web service. In root-owned `/etc/campusshield/backup.env`, specify `CAMPUS_BACKUP_MOUNT`, `RESTIC_REPOSITORY`, `RESTIC_PASSWORD_FILE`, `CAMPUS_PRIVATE`, `PGDATABASE` and credentials for a backup reader. Initialise the repository once with `restic init`. Ensure the backup process can read every table and private file. Set retention and access policies with the university.

The script resolves the configured mount and repository paths, verifies that it can write, flush and remove a temporary file, and checks that restic can open the repository. It pauses Gunicorn while staging the dump and files on encrypted local storage. Suspend out-of-band administrative writes during that window. It restarts the app before archiving. Enable the timer with `systemctl enable --now campusshield-backup.timer`. Check the journal after the first run, monitor missed or failed backups and periodically run `restic check --read-data`.

For the 4 December rehearsal, Ubuntu paused Gunicorn, dumped PostgreSQL using a read-only backup account and copied private files. It resumed the service and encrypted the snapshot with restic. Finder copied an archive of the encrypted repository to the T7 and retrieved it into a fresh directory. The archive SHA-256 matched, and `restic check --read-data` passed on the returned copy. The 5 December scheduled transfer uses the host workflow below. The guest systemd backup timer stays disabled on this Mac.

To recover that archive, copy it back from the T7. Compare its SHA-256 with the separate restore record before extraction. Use a new private directory on the encrypted Ubuntu disk and set `RESTIC_PASSWORD_FILE` to the protected recovery password file. The rehearsal uses the tag `campusshield-ubuntu`.

```sh
umask 077
mkdir -m 0700 "$RESTORE_DIR/repository"
tar -xf "$RETURNED_ARCHIVE" -C "$RESTORE_DIR/repository"
restic -r "$RESTORE_DIR/repository" check --read-data
restic -r "$RESTORE_DIR/repository" restore latest --tag campusshield-ubuntu --target "$RESTORE_DIR/files-from-t7"
```

Import `files-from-t7/database.dump` into a fresh database. Point the isolated LMS at that database and `files-from-t7/files` to check the owner and peer download permissions.

For a drill, restore into an isolated empty directory and a newly created database.

```sh
restic restore latest --tag campusshield --target "$RESTORE_DIR"
pg_restore --exit-on-error --no-owner --no-acl -d campusshield_drill "$RESTORE_DIR/database.dump"
```

With the drill instance pointed at the restored database and files, confirm the submitted document matches its owner, assignment and reference. Check the required data retention decisions before returning a restored system to use. Restore the correct owners and runtime grants, expire restored sessions and invalidate outstanding recovery links before reopening a production instance. Preserve evidence, restrict affected accounts, inform the responsible data-protection contact and record the incident timeline.

### Scheduled T7 backup on the Mac

The pilot uses a macOS user LaunchAgent at 02:30 local time. Keep the Mac user logged in, Ubuntu running, and the enrolled encrypted T7 attached and unlocked. Terminal can be closed. Check the job log for the archive name and SHA-256. A failed run needs operator attention and a retry after the device or VM is available.

The agent runs Python 3 with `deploy/mac-backup.py`, followed by the external volume mount path, its expected VolumeUUID from Disk Utility and the absolute path to `limactl`. Set the plist label to `edu.campusshield.t7-backup`, use those absolute paths in `ProgramArguments`, and set `StartCalendarInterval` to Hour 2 and Minute 30. Set private standard output and error log paths in the user's CampusShield support directory. Install the plist under the user's Library/LaunchAgents directory and load it using `launchctl bootstrap gui/$(id -u) /absolute/path/to/the.plist`.

The host must be able to create files inside the volume’s existing CampusShield/Ubuntu folder. Inside Ubuntu, install the executable backup script under /srv/campusshield/deploy, keep /etc/campusshield/restic-offline.password root-readable, and allow the local backup process to use the read-only PostgreSQL login campusshield_backup. The Mac checks the identity and encryption of the drive before requesting an export. Ubuntu pauses Gunicorn for the coordinated database and file copy, resumes it, encrypts the snapshot and checks the repository. The host publishes the completed archive after flushing it. Recover the archive by the procedure above using the tag `campusshield` for scheduled exports. Keep the recovery password separately and agree retention before removing old archives.

## Discussion-day public demonstration planning (D1–D3)

Public HTTPS access for discussion day is a temporary, bounded extension of Proposal §§2–3 (approved LAN). The LMS application, local PostgreSQL 16 database, private files and Apache TLS termination stay on the local Ubuntu 24.04.5 LTS VM in Egypt. No student data or private keys are moved to a third-party cloud.

### D1 · Hostname, Cairo gateway options and approval gate

| Option | Region / Network Path | Indicative Cost | DNS & Gateway Custody | Approval & API-Key Gate |
| --- | --- | --- | --- | --- |
| **Option A · Small Cairo VPS TCP-443 forwarder** (e.g., Egypt-hosted VM running an outbound WireGuard/SSH reverse TCP-443 passthrough tunnel from Ubuntu) | Cairo, Egypt (keeps network transit in Egypt; TLS still terminates on local Ubuntu Apache) | ~USD $5–$10/month (prorated/hourly for demo window) | Presenter controls DNS A record (`demo.campusshield.<domain>`) and gateway VM; zero LMS DB/files on gateway | Requires Hassan’s explicit approval of rental cost before provisioning and separate explicit approval before creating any cloud/DNS API key. |
| **Option B · University-approved local/LAN or campus Wi-Fi demo** (zero public gateway) | Approved classroom LAN (`campusshield.internal` with Internal CA profile) | USD $0 | Presenter + instructor laptop on local network | Zero third-party cost; matches Proposal §§2–3 directly if public mobile-data access is waived. |

### D2 & D3 · Execution and closure checklist

1. After Hassan approves the chosen hostname and gateway cost (D1), point the DNS A record at the gateway and start an outbound encrypted tunnel from Ubuntu forwarding public TCP 443 to Apache (`campusshield.internal` + public demo SAN certificate via ACME/trusted CA).
2. With the Mac powered and awake, verify from mobile data (Wi-Fi and VPN off) that the public hostname presents a trusted certificate, fictional learner `student-1` signs in and opens `Database Design`, and PostgreSQL (`5432`), Gunicorn (`8100`), SSH (`22`) and T7 backups remain completely private.
3. Immediately after the discussion-day window closes, stop the outbound tunnel, remove the gateway forwarding rule/instance, expire demo accounts/sessions, and confirm externally that the hostname is unreachable.
