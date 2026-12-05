"""Security test suite covering CampusShield's hardened web, database, upload,
encryption, privacy, session, and audit controls.
"""

import hashlib
import io
import tempfile
import zipfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from lms.files import store_upload
from lms.models import (
    Account,
    Assignment,
    Audit,
    BackupStatus,
    Course,
    Department,
    Grade,
    Membership,
    Offering,
    Submission,
)
from lms.security import HIBPPasswordValidator, encrypt_value


def make_minimal_pdf(label="Submission"):
    return (
        b"%PDF-1.4\n% " + label.encode("ascii") + b"\n"
        b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
        b"%%EOF\n"
    )


def make_valid_docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types></Types>")
        archive.writestr("word/document.xml", "<w:document>Hello</w:document>")
    return buf.getvalue()


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buf.getvalue()


class CampusShieldHardeningTests(TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self._private_override = override_settings(PRIVATE_ROOT=Path(self._tmpdir.name))
        self._private_override.enable()
        self.addCleanup(self._private_override.disable)

        self.dept = Department.objects.create(name="Computer Science")
        self.password = "CampusShield-Strong-Pass-2026!"

        self.student = Account.objects.create_user(
            username="student-1",
            password=self.password,
            first_name="Nadia",
            last_name="Hassan",
            email="student-1@campusshield.internal",
            department=self.dept,
            role=Account.ROLE_STUDENT,
        )
        self.faculty = Account.objects.create_user(
            username="instructor-1",
            password=self.password,
            first_name="Karim",
            last_name="Mansour",
            email="instructor-1@campusshield.internal",
            department=self.dept,
            role=Account.ROLE_FACULTY,
        )
        self.manager = Account.objects.create_user(
            username="manager-1",
            password=self.password,
            first_name="Salma",
            last_name="El-Sayed",
            email="manager-1@campusshield.internal",
            department=self.dept,
            role=Account.ROLE_APPROVER,
            manager=True,
        )
        self.admin = Account.objects.create_user(
            username="admin-1",
            password=self.password,
            first_name="Tarek",
            last_name="Nabil",
            email="admin-1@campusshield.internal",
            department=self.dept,
            role=Account.ROLE_ADMIN,
            administrator=True,
            audit_reader=True,
        )

        # Register confirmed TOTP authenticators so staff can pass MFA middleware cleanly.
        self.devices = {}
        for staff_user in (self.faculty, self.manager, self.admin):
            self.devices[staff_user.username] = TOTPDevice.objects.create(
                user=staff_user, name="Authenticator", confirmed=True
            )

        self.course = Course.objects.create(
            department=self.dept, code="KH6000CMD", title="Security of Systems"
        )
        self.offering = Offering.objects.create(course=self.course, section="Fall 2026")
        Membership.objects.create(
            account=self.student, offering=self.offering, role=Membership.STUDENT
        )
        Membership.objects.create(
            account=self.faculty, offering=self.offering, role=Membership.TEACHER
        )
        self.assignment = Assignment.objects.create(
            offering=self.offering,
            title="Coursework 1",
            instructions="Upload your security report.",
            deadline=timezone.now() + timedelta(days=7),
            maximum=100,
        )

    def _login_verified_staff(self, user):
        """Log a staff user in and mark their session TOTP-verified for web view tests."""
        client = Client()
        client.force_login(user)
        session = client.session
        session["otp_device_id"] = self.devices[user.username].persistent_id
        session.save()
        return client

    def test_argon2id_tuning_and_optional_hibp_k_anonymity(self):
        # TunedArgon2PasswordHasher should store t=3, m=65536 (64 MiB), p=4.
        self.assertIn("m=65536,t=3,p=4", self.student.password)

        validator = HIBPPasswordValidator()
        # By default (offline campus LAN), HIBP is disabled so zero outbound HTTP calls occur.
        with patch("lms.security.passwords.urllib.request.urlopen") as mock_open:
            validator.validate("Any-Offline-Password-2026!")
            mock_open.assert_not_called()

        # When explicitly opted in, only the first 5 SHA-1 hex characters are sent.
        digest = hashlib.sha1(b"Breached-Example-2026!").hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]

        class FakeResponse:
            def __init__(self, text):
                self._text = text

            def read(self):
                return self._text.encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with override_settings(HIBP_CHECK_ENABLED=True):
            with patch(
                "lms.security.passwords.urllib.request.urlopen",
                return_value=FakeResponse(f"{suffix}:42\r\n"),
            ) as mock_open:
                with self.assertRaises(ValidationError):
                    validator.validate("Breached-Example-2026!")
                called_url = mock_open.call_args[0][0].full_url
                self.assertTrue(called_url.endswith(f"/range/{prefix}"))
                self.assertNotIn(suffix, called_url)

            with patch(
                "lms.security.passwords.urllib.request.urlopen",
                return_value=FakeResponse("00000000000000000000000000000000000:1\r\n"),
            ):
                validator.validate("Unseen-Unique-Passphrase-9988!")

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_web_grade_approval_workflow_and_admin_separation(self, _mock_av):
        doc = store_upload(
            self.student,
            SimpleUploadedFile("work.pdf", make_minimal_pdf(), content_type="application/pdf"),
        )
        sub = Submission.objects.create(
            student=self.student, assignment=self.assignment, document=doc
        )

        teacher_client = self._login_verified_staff(self.faculty)
        manager_client = self._login_verified_staff(self.manager)
        admin_client = self._login_verified_staff(self.admin)

        mark_url = reverse("mark", kwargs={"pk": sub.pk})

        # 1. Pure IT Admin cannot mark academic submissions.
        self.assertEqual(
            admin_client.post(mark_url, {"mark": 99, "feedback": "Nope", "version": doc.pk}).status_code,
            404,
        )

        # 2. Teacher saves a DRAFT mark first.
        resp_draft = teacher_client.post(
            mark_url,
            {"mark": 84, "feedback": "Good threat model.", "version": doc.pk, "grade_version": 0},
        )
        self.assertEqual(resp_draft.status_code, 302)
        grade = Grade.objects.get(submission=sub)
        self.assertEqual(grade.status, Grade.DRAFT)
        self.assertFalse(grade.published)

        # 3. Stale optimistic grade_version is rejected cleanly.
        stale = teacher_client.post(
            mark_url,
            {"mark": 86, "feedback": "Stale edit", "version": doc.pk, "grade_version": 99},
        )
        self.assertEqual(stale.status_code, 200)
        grade.refresh_from_db()
        self.assertEqual(grade.mark, 84)

        # 4. Teacher submits the grade to the Department Manager (DRAFT -> SUBMITTED).
        resp_sub = teacher_client.post(
            mark_url,
            {
                "mark": 88,
                "feedback": "Ready for approval.",
                "version": doc.pk,
                "grade_version": grade.version,
                "submit_for_approval": "on",
            },
        )
        self.assertEqual(resp_sub.status_code, 302)
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.SUBMITTED)

        # 5. Once SUBMITTED, faculty can no longer edit the grade (HTTP 409 Conflict).
        locked_edit = teacher_client.post(
            mark_url,
            {"mark": 100, "feedback": "Tamper attempt", "version": doc.pk, "grade_version": grade.version},
        )
        self.assertEqual(locked_edit.status_code, 409)

        approve_url = reverse("approve_grade", kwargs={"pk": grade.pk})

        # 6. Neither the teacher nor pure IT Admin can approve/lock grades.
        self.assertEqual(teacher_client.post(approve_url, {"action": "approve_lock"}).status_code, 404)
        self.assertEqual(admin_client.post(approve_url, {"action": "approve_lock"}).status_code, 404)

        # 7. Department Manager locks (SUBMITTED -> APPROVED_LOCKED) and publishes (PUBLISHED).
        self.assertEqual(manager_client.post(approve_url, {"action": "approve_lock"}).status_code, 302)
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.APPROVED_LOCKED)
        self.assertEqual(grade.approved_by, self.manager)
        self.assertFalse(grade.published)

        self.assertEqual(manager_client.post(approve_url, {"action": "publish"}).status_code, 302)
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.PUBLISHED)
        self.assertTrue(grade.published)

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_multiformat_uploads_and_malware_traversal_rejections(self, _mock_av):
        # Valid DOCX and clean ZIP up to 10 MB are accepted.
        docx_doc = store_upload(
            self.student,
            SimpleUploadedFile(
                "essay.docx",
                make_valid_docx(),
                content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
        )
        self.assertEqual(
            docx_doc.file_type,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )

        zip_doc = store_upload(
            self.student,
            SimpleUploadedFile(
                "project.zip", make_zip({"src/main.py": "print('ok')"}), content_type="application/zip"
            ),
        )
        self.assertEqual(zip_doc.file_type, "application/zip")

        # Spoofed DOCX missing [Content_Types].xml is rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student, SimpleUploadedFile("fake.docx", make_zip({"hello.txt": "hi"}))
            )

        # ZIP containing path traversal (../evil.sh) is rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student, SimpleUploadedFile("evil.zip", make_zip({"../evil.sh": "rm -rf /"}))
            )

        # Executable extensions are rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student, SimpleUploadedFile("shell.php", b"<?php system($_GET['c']); ?>")
            )

        # Fail-closed ClamAV rejection when malware is detected (returncode=1).
        with patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=1)):
            with self.assertRaises(ValidationError):
                store_upload(self.student, SimpleUploadedFile("infected.pdf", make_minimal_pdf()))

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_aes_256_gcm_field_encryption_on_grade_feedback_in_postgres(self, _mock_av):
        doc = store_upload(
            self.student, SimpleUploadedFile("work.pdf", make_minimal_pdf())
        )
        sub = Submission.objects.create(
            student=self.student, assignment=self.assignment, document=doc
        )
        secret_feedback = "Private marking note: strong threat model, minor APA citation fix."
        grade = Grade.objects.create(
            submission=sub, marker=self.faculty, mark=91, feedback=secret_feedback
        )

        # Inspect PostgreSQL directly: raw column must store gcm1:... ciphertext, NEVER plaintext.
        with connection.cursor() as cursor:
            cursor.execute("SELECT feedback FROM lms_grade WHERE id = %s", [grade.pk])
            (raw_feedback,) = cursor.fetchone()

        self.assertTrue(raw_feedback.startswith("gcm1:"))
        self.assertNotIn("Private marking note", raw_feedback)

        # Django ORM decrypts it transparently back to the exact original string.
        reloaded = Grade.objects.get(pk=grade.pk)
        self.assertEqual(reloaded.feedback, secret_feedback)

        # Fresh 96-bit random nonce per write guarantees identical plaintexts yield different ciphertexts.
        self.assertNotEqual(encrypt_value("same-text"), encrypt_value("same-text"))

    def test_privacy_export_erasure_and_immediate_session_revocation(self):
        stu_client = Client()
        stu_client.force_login(self.student)
        # Visit profile so a live Session row exists for the student.
        self.assertEqual(stu_client.get(reverse("profile")).status_code, 200)

        # Student exports their own data as JSON and PDF.
        json_resp = stu_client.get(reverse("privacy_export") + "?format=json")
        self.assertEqual(json_resp.status_code, 200)
        self.assertIn("student-1@campusshield.internal", json_resp.content.decode("utf-8"))

        pdf_resp = stu_client.get(reverse("privacy_export") + "?format=pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-1.4"))

        # Student submits an erasure request.
        req_resp = stu_client.post(reverse("privacy_portal"), {"action": "request_erasure"})
        self.assertEqual(req_resp.status_code, 302)
        self.student.refresh_from_db()
        self.assertIsNotNone(self.student.erasure_requested_at)

        # IT Admin executes audited anonymisation -> PII scrubbed, account disabled, session killed.
        admin_client = self._login_verified_staff(self.admin)
        exec_resp = admin_client.post(
            reverse("privacy_portal"),
            {"action": "execute_erasure", "account_id": self.student.pk},
        )
        self.assertEqual(exec_resp.status_code, 302)

        self.student.refresh_from_db()
        self.assertFalse(self.student.is_active)
        self.assertEqual(self.student.first_name, "Anonymized")
        self.assertIsNotNone(self.student.anonymized_at)
        # Student's previously active browser session must now be dead.
        self.assertEqual(stu_client.get(reverse("profile")).status_code, 302)

    def test_security_headers_session_drift_recovery_rate_limit_and_audit_dashboard(self):
        BackupStatus.objects.create(
            status="VERIFIED",
            archive_sha256="a" * 64,
            rpo_hours=24,
            rto_seconds=2.15,
            notes="Encrypted Samsung T7 snapshot verified.",
        )

        # Hardened HTTP response headers on public homepage.
        home = self.client.get(reverse("home"))
        self.assertEqual(home.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(home.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("script-src 'self'", home.headers["Content-Security-Policy"])

        # Browser session device/subnet drift invalidation.
        stu_client = Client()
        stu_client.force_login(self.student)
        ok = stu_client.get(
            reverse("profile"), HTTP_USER_AGENT="Mozilla/5.0 Chrome/120.0", REMOTE_ADDR="10.0.0.10"
        )
        self.assertEqual(ok.status_code, 200)
        drifted = stu_client.get(
            reverse("profile"), HTTP_USER_AGENT="curl/8.0", REMOTE_ADDR="198.51.100.22"
        )
        self.assertEqual(drifted.status_code, 302)
        self.assertTrue(
            Audit.objects.filter(actor=self.student.username, event="session.device_drift").exists()
        )

        # Repeated invalid recovery URL probes trigger HTTP 429 rate limiting.
        bad_recovery = reverse("recovery", kwargs={"uidb64": "MQ", "token": "bad-token-123"})
        for _ in range(3):
            r = self.client.get(bad_recovery, REMOTE_ADDR="203.0.113.88")
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)

        # Student is denied (403) access to /audit/, logged as access.denied.
        stu_client2 = Client()
        stu_client2.force_login(self.student)
        denied = stu_client2.get(reverse("audit"))
        self.assertEqual(denied.status_code, 403)
        self.assertTrue(
            Audit.objects.filter(
                actor=self.student.username, event="access.denied", outcome="DENIED"
            ).exists()
        )

        # IT Admin loads HTML dashboard and structured JSON audit export cleanly.
        admin_client = self._login_verified_staff(self.admin)
        dash = admin_client.get(reverse("audit"))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, "Security &amp; Audit Dashboard")
        self.assertContains(dash, "VERIFIED")

        json_audit = admin_client.get(reverse("audit") + "?format=json")
        self.assertEqual(json_audit.status_code, 200)
        self.assertIn("events", json_audit.json())
