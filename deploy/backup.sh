#!/bin/sh
# Simpsons University 3-2-1 Encrypted Backup Script (SRS-KH6000CMD-ENT-v3.0 M09-01, M09-02)
#
# Copy 1: Live PostgreSQL 16/17 database + private 0700 document store.
# Copy 2: Local encrypted restic repository on a dedicated backup volume (RESTIC_REPOSITORY).
# Copy 3: Optional off-site immutable / WORM object-lock replica (RESTIC_OFFSITE_REPOSITORY)
#         or encrypted stdout archive (--export-encrypted) for air-gapped transfer.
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
    # Confirm the mounted backup device is actually writable before stopping the app.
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

# Brief service pause keeps PostgreSQL dump and private UUIDv4 files consistent (RPO <= 24h, RTO <= 4h).
systemctl is-active --quiet campusshield.service
stopped=1
systemctl stop campusshield.service
pg_dump -Fc -f "$stage/database.dump" "${PGDATABASE:-campusshield}"
cp -a "${CAMPUS_PRIVATE:-/var/lib/campusshield/private}" "$stage/files"
systemctl start campusshield.service
stopped=0

# Compute SHA-256 integrity manifest for the snapshot before encrypting with restic.
(
    cd "$stage"
    sha256sum database.dump > snapshot.sha256
    restic backup --quiet --tag campusshield database.dump snapshot.sha256 files
    restic check --read-data --quiet >&2
)

# Copy 3 (WORM / immutable off-site target): replicate encrypted blocks when configured.
if [ "$export_archive" = 0 ] && [ -n "${RESTIC_OFFSITE_REPOSITORY:-}" ]; then
    restic -r "$RESTIC_OFFSITE_REPOSITORY" copy --from-repo "$RESTIC_REPOSITORY" --quiet
fi

if [ "$export_archive" = 1 ]; then
    tar -C "$RESTIC_REPOSITORY" -cf - .
fi
