"""Shared helpers and sample file builders for the LMS test suite."""

import io
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase
from django_otp.plugins.otp_totp.models import TOTPDevice


def make_minimal_pdf(label="Submission"):
    """Build a tiny, valid PDF byte stream for upload and download tests."""
    return (
        b"%PDF-1.4\n% "
        + label.encode("ascii")
        + b"\n"
        b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
        b"%%EOF\n"
    )


def make_valid_docx():
    """Build a minimal ZIP-based DOCX file with the required [Content_Types].xml entry."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types></Types>")
        archive.writestr("word/document.xml", "<w:document>Hello</w:document>")
    return buf.getvalue()


def make_zip(entries):
    """Build an in-memory ZIP archive from a dict of `{filename: contents}`."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buf.getvalue()


class LMSTestCase(TestCase):
    """Base test case with an isolated PRIVATE_ROOT folder, mock scanner, and login helper."""

    mock_clamav = True

    def setUp(self):
        super().setUp()
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.private = Path(root.name)
        self.enterContext(self.settings(PRIVATE_ROOT=self.private))
        if self.mock_clamav:
            self.scanner = self.enterContext(patch("lms.security.uploads.subprocess.run"))
            self.scanner.return_value.returncode = 0

    def sign_in(self, user, verified=False, client=None):
        """Log a test user in and optionally mark their session TOTP-verified."""
        target = client or self.client
        target.force_login(user, backend="django.contrib.auth.backends.ModelBackend")
        if verified:
            device, _ = TOTPDevice.objects.get_or_create(
                user=user, name="test authenticator", defaults={"confirmed": True}
            )
            session = target.session
            session["otp_device_id"] = device.persistent_id
            session.save()
        return target
