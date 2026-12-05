"""Secure private file ingestion for PDF, DOCX and ZIP coursework up to 10 MB (M02)."""

import hashlib
import os
import subprocess
import zipfile
from io import BytesIO
from uuid import uuid4

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db.models import Sum

from .models import Account, Document

MAX_FILE = 10 * 1024 * 1024  # 10 MB per submission (M02-01)
QUOTA = 100 * 1024 * 1024  # 100 MB per owner
MAX_ARCHIVE_UNCOMPRESSED = 50 * 1024 * 1024  # Anti zip-bomb cap

ALLOWED_FORMATS = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".zip": "application/zip",
}


def _inspect_zip_safety(data, require_docx=False):
    """Validate zip structure, block path traversal ('../') and cap uncompressed size."""
    if not data.startswith(b"PK\x03\x04"):
        raise ValidationError("Choose a valid PDF, DOCX, or ZIP document.")
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            names = archive.namelist()
            if not names:
                raise ValidationError("Uploaded archive is empty.")
            total_uncompressed = 0
            for info in archive.infolist():
                member = info.filename
                if member.startswith("/") or ".." in member.split("/") or "\\" in member:
                    raise ValidationError("Archive contains an unsafe file path.")
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED:
                    raise ValidationError("Archive expands beyond the safe size limit.")
            if require_docx and "[Content_Types].xml" not in names:
                raise ValidationError("Choose a valid DOCX document.")
    except zipfile.BadZipFile as exc:
        raise ValidationError("Choose a valid PDF, DOCX, or ZIP document.") from exc


def _detect_and_validate_upload(upload, data):
    """Verify extension allowlist, magic bytes, and archive safety."""
    name = getattr(upload, "name", "") or ""
    ext = os.path.splitext(name.lower())[1]
    if ext not in ALLOWED_FORMATS:
        raise ValidationError("Choose a PDF, DOCX, or ZIP document.")

    if ext == ".pdf":
        if not data.startswith(b"%PDF-") or not data.rstrip().endswith(b"%%EOF"):
            raise ValidationError("Choose a PDF document.")
        return ALLOWED_FORMATS[".pdf"]

    if ext == ".docx":
        _inspect_zip_safety(data, require_docx=True)
        return ALLOWED_FORMATS[".docx"]

    _inspect_zip_safety(data, require_docx=False)
    return ALLOWED_FORMATS[".zip"]


def store_upload(user, upload, replacing=None):
    """Validate, virus-scan, and store a coursework file (PDF, DOCX, or ZIP) privately.

    Caller holds a database transaction. We scan the exact bytes that will be written.
    """
    Account.objects.select_for_update().get(pk=user.pk)
    used = (
        Document.objects.filter(owner=user).aggregate(total=Sum("size"))["total"] or 0
    )
    if replacing and replacing.owner_id == user.pk:
        used -= replacing.size
    if upload.size > MAX_FILE or used + upload.size > QUOTA:
        raise ValidationError("The file exceeds the file or account storage limit.")

    data = upload.read(MAX_FILE + 1)
    if len(data) > MAX_FILE or used + len(data) > QUOTA:
        raise ValidationError("The file exceeds the file or account storage limit.")

    file_type = _detect_and_validate_upload(upload, data)

    # Stream raw bytes directly to clamdscan over stdin so no shell is ever invoked.
    try:
        result = subprocess.run(
            [settings.CLAMDSCAN, "--no-summary", "-"],
            input=data,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError(
            "Upload scanning is unavailable. Try again later."
        ) from exc
    if result.returncode:
        raise ValidationError("The scanner could not approve this upload.")

    location = uuid4()
    root = settings.PRIVATE_ROOT
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    target_path = root / location.hex
    with target_path.open("xb") as target:
        target.write(data)
    try:
        return Document.objects.create(
            owner=user,
            location=location,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            file_type=file_type,
            scan_status=Document.CLEAN,
        )
    except Exception:
        target_path.unlink(missing_ok=True)
        raise


def verify_stored_file(document):
    """Re-hash stored bytes before every download to catch silent tampering."""
    with (settings.PRIVATE_ROOT / document.location.hex).open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if (
        len(data) > MAX_FILE
        or len(data) != document.size
        or hashlib.sha256(data).hexdigest() != document.sha256
    ):
        raise ValidationError("Document integrity check failed.")
    return BytesIO(data)


def download_filename(document):
    """Return a safe, fixed download filename matching the verified MIME type."""
    if document.file_type == ALLOWED_FORMATS[".docx"]:
        return "document.docx"
    if document.file_type == ALLOWED_FORMATS[".zip"]:
        return "document.zip"
    return "document.pdf"


def discard(document):
    (settings.PRIVATE_ROOT / document.location.hex).unlink(missing_ok=True)
