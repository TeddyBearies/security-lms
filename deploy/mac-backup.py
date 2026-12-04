"""Save one encrypted Ubuntu snapshot to the enrolled external volume on macOS."""
import argparse
import hashlib
import os
import plistlib
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def verify_volume(volume, expected_uuid):
    info = plistlib.loads(subprocess.check_output(
        ["/usr/sbin/diskutil", "info", "-plist", str(volume)]
    ))
    if not (
        info.get("VolumeUUID") == expected_uuid
        and info.get("MountPoint") == str(volume)
        and info.get("Internal") is False
        and info.get("FileVault") is True
        and info.get("Writable") is True
    ):
        raise RuntimeError("The enrolled encrypted external volume is unavailable.")


def save_backup(volume, volume_uuid, limactl):
    verify_volume(volume, volume_uuid)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(volume, flags)
    try:
        device = os.fstat(directory).st_dev
        for name in ("CampusShield", "Ubuntu"):
            child = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = child
            if os.fstat(directory).st_dev != device:
                raise RuntimeError("The backup folder is outside the enrolled volume.")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"CampusShield-Ubuntu-{stamp}-{uuid4().hex[:8]}.restic.tar"
        partial = "." + name + ".partial"
        fd = os.open(partial, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w+b") as archive:
                subprocess.run([
                    limactl, "shell", "--workdir", "/", "campusshield", "--",
                    "sudo", "-n", "env", "PGUSER=campusshield_backup",
                    "RESTIC_PASSWORD_FILE=/etc/campusshield/restic-offline.password",
                    "/srv/campusshield/deploy/backup.sh", "--export-encrypted",
                ], check=True, stdout=archive)
                archive.flush()
                os.fsync(archive.fileno())
                if archive.tell() == 0:
                    raise RuntimeError("Ubuntu returned an empty archive.")
                archive.seek(0)
                checksum = hashlib.sha256()
                for block in iter(lambda: archive.read(1024 * 1024), b""):
                    checksum.update(block)
            verify_volume(volume, volume_uuid)
            os.link(partial, name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
            print(f"{checksum.hexdigest()}  {name}", flush=True)
        finally:
            os.unlink(partial, dir_fd=directory)
    finally:
        os.close(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volume", type=Path)
    parser.add_argument("volume_uuid")
    parser.add_argument("limactl", type=Path)
    args = parser.parse_args()
    try:
        save_backup(args.volume, args.volume_uuid, args.limactl)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"CampusShield backup failed: {error}")
