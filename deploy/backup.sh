#!/bin/sh
# Normal runs use the mounted repository. Export writes an encrypted restic archive to stdout.
set -eu
umask 077
: "${RESTIC_PASSWORD_FILE:?Set the protected restic password file}"

case "${1:-}" in
    "") export_archive=0 ;;
    --export-encrypted) export_archive=1 ;;
    *) echo "Unsupported backup mode" >&2; exit 2 ;;
esac
exec 9>/run/campusshield-backup.lock
flock -n 9
if [ "$export_archive" = 0 ]; then
    : "${RESTIC_REPOSITORY:?Set the repository path on the separate backup device}"
    : "${CAMPUS_BACKUP_MOUNT:?Set the separate device mount point}"
    mountpoint -q "$CAMPUS_BACKUP_MOUNT"
    mount_path=$(realpath -e -- "$CAMPUS_BACKUP_MOUNT")
    repository_path=$(realpath -e -- "$RESTIC_REPOSITORY")
    if [ "$mount_path" = / ]; then
        echo "Choose the separate backup mount" >&2
        exit 1
    fi
    case "$repository_path/" in
        "$mount_path/"*) ;;
        *) echo "Backup repository must be on the mounted device" >&2; exit 1 ;;
    esac
    # A stale share can still appear in the mount table.
    (
        probe=$(mktemp -- "$repository_path/.campusshield-write.XXXXXXXX")
        trap 'rm -f -- "$probe"' EXIT
        printf 'backup preflight\n' > "$probe"
        sync -d "$probe"
        rm -- "$probe"
        trap - EXIT
    )
    restic --no-lock cat config >/dev/null
fi
install -d -o root -g root -m 0700 /var/backups/campusshield
stage=$(mktemp -d /var/backups/campusshield/stage.XXXXXXXX)
stopped=0
cleanup() {
    if [ "$stopped" = 1 ]; then systemctl start campusshield.service; fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$export_archive" = 1 ]; then
    export RESTIC_REPOSITORY="$stage/repository"
    restic init --quiet
fi
systemctl is-active --quiet campusshield.service
stopped=1
systemctl stop campusshield.service
pg_dump -Fc -f "$stage/database.dump" "${PGDATABASE:-campusshield}"
cp -a "${CAMPUS_PRIVATE:-/var/lib/campusshield/private}" "$stage/files"
systemctl start campusshield.service
stopped=0
cd "$stage"
restic backup --quiet --tag campusshield database.dump files
if [ "$export_archive" = 1 ]; then
    restic check --read-data --quiet >&2
    tar -C "$RESTIC_REPOSITORY" -cf - .
fi
