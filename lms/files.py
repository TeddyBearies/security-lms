import hashlib
import subprocess
from io import BytesIO
from uuid import uuid4

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db.models import Sum

from .models import Account, Document

MAX_FILE = 5 * 1024 * 1024
QUOTA = 50 * 1024 * 1024


def store_pdf(user, upload, replacing=None):
    """Caller holds a database transaction. Scan the same bytes that will be stored."""
    Account.objects.select_for_update().get(pk=user.pk)
    used = (
        Document.objects.filter(owner=user).aggregate(total=Sum("size"))["total"] or 0
    )
    if replacing and replacing.owner_id == user.pk:
        used -= replacing.size
    if upload.size > MAX_FILE or used + upload.size > QUOTA:
        raise ValidationError("The PDF exceeds the file or account storage limit.")
    data = upload.read(MAX_FILE + 1)
    if len(data) > MAX_FILE or used + len(data) > QUOTA:
        raise ValidationError("The PDF exceeds the file or account storage limit.")
    if not data.startswith(b"%PDF-") or not data.rstrip().endswith(b"%%EOF"):
        raise ValidationError("Choose a PDF document.")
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
            file_type="application/pdf",
            scan_status=Document.CLEAN,
        )
    except Exception:
        target_path.unlink(missing_ok=True)
        raise


def verified_pdf(document):
    """Return the exact bytes checked, including when storage changes during a request."""
    with (settings.PRIVATE_ROOT / document.location.hex).open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if (
        len(data) > MAX_FILE
        or len(data) != document.size
        or hashlib.sha256(data).hexdigest() != document.sha256
    ):
        raise ValidationError("Document integrity check failed.")
    return BytesIO(data)


def discard(document):
    (settings.PRIVATE_ROOT / document.location.hex).unlink(missing_ok=True)
