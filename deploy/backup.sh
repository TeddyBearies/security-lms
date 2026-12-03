#!/bin/sh
# Run from a systemd maintenance timer as root, with PG and restic credentials supplied privately.
set -eu
umask 077
: "${RESTIC_REPOSITORY:?Set the repository path on the separate backup device}"
: "${RESTIC_PASSWORD_FILE:?Set the protected restic password file}"
: "${CAMPUS_BACKUP_MOUNT:?Set the separate device mount point}"
mountpoint -q "$CAMPUS_BACKUP_MOUNT"
case "$(realpath "$RESTIC_REPOSITORY")/" in
    "$(realpath "$CAMPUS_BACKUP_MOUNT")/"*) ;;
    *) echo "Backup repository must be on the mounted device" >&2; exit 1 ;;
esac
# A lock prevents two timer runs from restarting the application under each other.
exec 9>/run/campusshield-backup.lock
flock -n 9
stage=$(mktemp -d /var/lib/campusshield/backup.XXXXXX)
stopped=0
cleanup() {
    if [ "$stopped" = 1 ]; then systemctl start campusshield.service; fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
systemctl is-active --quiet campusshield.service
stopped=1
systemctl stop campusshield.service
pg_dump -Fc -f "$stage/database.dump" "${PGDATABASE:-campusshield}"
cp -a "${CAMPUS_PRIVATE:-/var/lib/campusshield/private}" "$stage/files"
systemctl start campusshield.service
stopped=0
cd "$stage"
restic backup --tag campusshield database.dump files
