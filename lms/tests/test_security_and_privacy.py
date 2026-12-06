"""Tests for Argon2id, HIBP, AES-256-GCM encryption, privacy portal, drift, rate limit, and audit."""

import hashlib
import os
from datetime import timedelta
from unittest.mock import patch

from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone

from lms.security.uploads import store_upload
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
from lms.pdf import build_simple_pdf
from lms.security import HIBPPasswordValidator, encrypt_value

from .helpers import LMSTestCase, make_minimal_pdf


class SecurityAndPrivacyTests(LMSTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Computer Science")
        cls.password = "CampusShield-Strong-Pass-2026!"
        cls.student = Account.objects.create_user(
            username="student-1",
            password=cls.password,
            first_name="Nadia",
            last_name="Hassan",
            email="student-1@campusshield.internal",
            department=cls.dept,
            role=Account.ROLE_STUDENT,
        )
        cls.faculty = Account.objects.create_user(
            username="instructor-1",
            password=cls.password,
            first_name="Karim",
            last_name="Mansour",
            email="instructor-1@campusshield.internal",
            department=cls.dept,
            role=Account.ROLE_FACULTY,
        )
        cls.admin = Account.objects.create_user(
            username="admin-1",
            password=cls.password,
            first_name="Tarek",
            last_name="Nabil",
            email="admin-1@campusshield.internal",
            department=cls.dept,
            role=Account.ROLE_ADMIN,
            administrator=True,
            audit_reader=True,
        )
        cls.course = Course.objects.create(
            department=cls.dept, code="KH6000CMD", title="Security of Systems"
        )
        cls.offering = Offering.objects.create(course=cls.course, section="Fall 2026")
        Membership.objects.create(
            account=cls.student, offering=cls.offering, role=Membership.STUDENT
        )
        Membership.objects.create(
            account=cls.faculty, offering=cls.offering, role=Membership.TEACHER
        )
        cls.assignment = Assignment.objects.create(
            offering=cls.offering,
            title="Coursework 1",
            instructions="Upload your security report.",
            deadline=timezone.now() + timedelta(days=7),
            maximum=100,
        )

    def test_argon2id_parameters_and_optional_hibp_check(self):
        self.assertIn("m=65536,t=3,p=4", self.student.password)

        validator = HIBPPasswordValidator()
        with patch("lms.security.passwords.urllib.request.urlopen") as mock_open:
            validator.validate("Any-Offline-Password-2026!")
            mock_open.assert_not_called()

        digest = hashlib.sha1(b"Breached-Example-2026!", usedforsecurity=False).hexdigest().upper()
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

    def test_aes_256_gcm_encrypts_grade_feedback_at_rest(self):
        doc = store_upload(
            self.student, SimpleUploadedFile("work.pdf", make_minimal_pdf())
        )
        sub = Submission.objects.create(
            student=self.student, assignment=self.assignment, document=doc
        )
        secret_feedback = "Private marking note: strong threat model."
        grade = Grade.objects.create(
            submission=sub, marker=self.faculty, mark=91, feedback=secret_feedback
        )

        with connection.cursor() as cursor:
            cursor.execute("SELECT feedback FROM lms_grade WHERE id = %s", [grade.pk])
            (raw_feedback,) = cursor.fetchone()

        self.assertTrue(raw_feedback.startswith("gcm1:"))
        self.assertNotIn("Private marking note", raw_feedback)
        self.assertEqual(Grade.objects.get(pk=grade.pk).feedback, secret_feedback)
        # Fresh random 96-bit nonce produces distinct ciphertext on each call.
        self.assertNotEqual(encrypt_value("same-text"), encrypt_value("same-text"))

    def test_malformed_pii_key_fails_loudly_in_production(self):
        with (
            override_settings(LOCAL=False),
            patch.dict(os.environ, {"LMS_PII_KEY": "not-a-valid-32-byte-key"}),
        ):
            with self.assertRaises(ImproperlyConfigured):
                encrypt_value("secret")

    def test_privacy_export_includes_enrolments_supports_multipage_and_anonymises(self):
        stu_client = Client()
        self.sign_in(self.student, client=stu_client)
        self.assertEqual(stu_client.get(reverse("profile")).status_code, 200)

        json_resp = stu_client.get(reverse("privacy_export") + "?format=json")
        self.assertEqual(json_resp.status_code, 200)
        self.assertIn("student-1@campusshield.internal", json_resp.content.decode("utf-8"))

        pdf_resp = stu_client.get(reverse("privacy_export") + "?format=pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-1.4"))
        self.assertIn(b"KH6000CMD", pdf_resp.content)

        # Multi-page PDF writer paginates cleanly instead of dropping lines past 45.
        big_pdf = build_simple_pdf("Export", [f"Line {i}" for i in range(60)])
        self.assertIn(b"/Count 2", big_pdf)
        self.assertIn(b"Line 59", big_pdf)

        # Request erasure, then let IT admin anonymise and kill active sessions.
        req_resp = stu_client.post(reverse("privacy_portal"), {"action": "request_erasure"})
        self.assertEqual(req_resp.status_code, 302)
        self.student.refresh_from_db()
        self.assertIsNotNone(self.student.erasure_requested_at)

        admin_client = Client()
        self.sign_in(self.admin, verified=True, client=admin_client)
        exec_resp = admin_client.post(
            reverse("privacy_portal"),
            {"action": "execute_erasure", "account_id": self.student.pk},
        )
        self.assertEqual(exec_resp.status_code, 302)

        self.student.refresh_from_db()
        self.assertFalse(self.student.is_active)
        self.assertEqual(self.student.first_name, "Anonymized")
        self.assertIsNotNone(self.student.anonymized_at)
        self.assertEqual(stu_client.get(reverse("profile")).status_code, 302)

    def test_security_headers_session_drift_recovery_rate_limit_and_audit_dashboard(self):
        BackupStatus.objects.create(
            status="VERIFIED",
            archive_sha256="a" * 64,
            rpo_hours=24,
            rto_seconds=2.15,
            notes="Encrypted Samsung T7 snapshot verified.",
        )

        home = self.client.get(reverse("home"))
        self.assertEqual(home.headers["Referrer-Policy"], "same-origin")
        self.assertEqual(home.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("script-src 'self'", home.headers["Content-Security-Policy"])

        # Changing browser family + subnet ends the browser session.
        stu_client = Client()
        self.sign_in(self.student, client=stu_client)
        ok = stu_client.get(
            reverse("profile"),
            HTTP_USER_AGENT="Mozilla/5.0 Chrome/120.0",
            REMOTE_ADDR="10.0.0.10",
        )
        self.assertEqual(ok.status_code, 200)
        drifted = stu_client.get(
            reverse("profile"),
            HTTP_USER_AGENT="curl/8.0",
            REMOTE_ADDR="198.51.100.22",
        )
        self.assertEqual(drifted.status_code, 302)
        self.assertTrue(
            Audit.objects.filter(
                actor=self.student.username, event="session.device_drift"
            ).exists()
        )

        # Repeated invalid recovery probes hit HTTP 429 + Retry-After.
        bad_recovery = reverse(
            "recovery", kwargs={"uidb64": "MQ", "token": "bad-token-123"}
        )
        for _ in range(3):
            resp = self.client.get(bad_recovery, REMOTE_ADDR="203.0.113.88")
        self.assertEqual(resp.status_code, 429)
        self.assertIn("Retry-After", resp.headers)

        # Student hitting /audit/ gets 403 and logs access.denied.
        stu_client2 = Client()
        self.sign_in(self.student, client=stu_client2)
        denied = stu_client2.get(reverse("audit"))
        self.assertEqual(denied.status_code, 403)
        self.assertTrue(
            Audit.objects.filter(
                actor=self.student.username, event="access.denied", outcome="DENIED"
            ).exists()
        )

        # IT admin sees dashboard HTML and structured JSON export.
        admin_client = Client()
        self.sign_in(self.admin, verified=True, client=admin_client)
        dash = admin_client.get(reverse("audit"))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, "Security &amp; Audit Dashboard")
        self.assertContains(dash, "VERIFIED")

        json_audit = admin_client.get(reverse("audit") + "?format=json")
        self.assertEqual(json_audit.status_code, 200)
        self.assertIn("events", json_audit.json())
