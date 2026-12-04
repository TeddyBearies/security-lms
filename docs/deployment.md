# Local Ubuntu deployment and recovery

This runbook targets a local Ubuntu service on the approved LAN. Configure Apache to terminate HTTPS and apply ModSecurity with the OWASP Core Rule Set (CRS), Gunicorn to listen on loopback, PostgreSQL to accept local connections and ClamAV to scan private uploads. Public assets and submitted work have separate directories.

## Instructor access

Use the internal HTTPS hostname from the approved LAN. For an off-campus demonstration, use an existing university-managed VPN only if its route to the LMS is authorised. Confirm certificate trust and reachability from the instructor’s device, then confirm that an ordinary internet connection cannot reach the LMS directly. A public cloud deployment changes the access boundary and custody of data. The [alignment assessment](proposal-alignment.md) records the conditions for that alternative.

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

Keep the encrypted restic repository on a separately mounted local backup device in Egypt. Keep an offline protected copy of the restic password and institution-managed secrets. Install the supplied backup service and timer next to the web service. In root-owned `/etc/campusshield/backup.env`, specify `CAMPUS_BACKUP_MOUNT`, `RESTIC_REPOSITORY`, `RESTIC_PASSWORD_FILE`, `CAMPUS_PRIVATE`, `PGDATABASE` and credentials for a backup reader. Initialise the repository once with `restic init`. Ensure the backup process can read every table and private file. Set retention and access policies with the university.

The script pauses Gunicorn while staging the dump and files on encrypted local storage. Suspend out-of-band administrative writes during that window. It restarts the app before archiving. Enable the timer with `systemctl enable --now campusshield-backup.timer`. Check the journal after the first run, monitor missed or failed backups and periodically run `restic check --read-data`.

For a drill, restore into an isolated empty directory and a newly created database.

```sh
restic restore latest --tag campusshield --target "$RESTORE_DIR"
pg_restore --exit-on-error --no-owner --no-acl -d campusshield_drill "$RESTORE_DIR/database.dump"
```

With the drill instance pointed at the restored database and files, confirm the submitted document matches its owner, assignment and reference. Check the required data retention decisions before returning a restored system to use. Restore the correct owners and runtime grants, expire restored sessions and invalidate outstanding recovery links before reopening a production instance. Preserve evidence, restrict affected accounts, inform the responsible data-protection contact and record the incident timeline.
