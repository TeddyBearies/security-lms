"""Security test suite covering CampusShield hardening controls:
Argon2id, optional HIBP k-anonymity, RBAC, grade locking, RS256 JWT replay defence,
multi-format upload scanning, AES-256-GCM encryption, PDPL/GDPR rights, and Ed25519 transcripts.
"""

import io
import json
import tempfile
import zipfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django_otp.oath import totp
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
    RefreshTokenFamily,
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
        self.approver = Account.objects.create_user(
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

        # Register confirmed TOTP authenticators for all privileged staff roles.
        self.staff_devices = {}
        for staff_user in (self.faculty, self.approver, self.admin):
            device = TOTPDevice.objects.create(
                user=staff_user, name="Authenticator", confirmed=True
            )
            self.staff_devices[staff_user.username] = device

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

    def _fresh_otp(self, user):
        device = self.staff_devices[user.username]
        device.last_t = -1
        device.throttling_failure_count = 0
        device.throttling_failure_timestamp = None
        device.save()
        return f"{totp(device.bin_key):06d}"

    def _api_login(self, user, extra_headers=None, otp=None):
        body = {"username": user.username, "password": self.password}
        if otp is not None:
            body["otp_token"] = otp
        headers = extra_headers or {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        return self.client.post(
            reverse("api_login"),
            data=json.dumps(body),
            content_type="application/json",
            **headers,
        )

    # --- M01-02 & M07-02: Argon2id tuning & HIBP k-anonymity ---

    @override_settings(HIBP_CHECK_ENABLED=True)
    def test_argon2id_tuning_and_hibp_k_anonymity_validator(self):
        # TunedArgon2PasswordHasher should encode t=3, m=65536, p=4 in every hash.
        self.assertIn("m=65536,t=3,p=4", self.student.password)

        validator = HIBPPasswordValidator()
        # SHA-1 of "P@ssw0rd123!" starts with a known prefix; mock the suffix response.
        import hashlib

        digest = hashlib.sha1(b"Breached-Example-2026!").hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]

        class FakeHTTPResponse:
            def __init__(self, text):
                self._text = text

            def read(self):
                return self._text.encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        # Verify only the 5-char prefix is sent over the wire, and a match fails validation.
        with patch("lms.security.passwords.urllib.request.urlopen", return_value=FakeHTTPResponse(f"{suffix}:42\r\n")) as mock_open:
            with self.assertRaises(ValidationError):
                validator.validate("Breached-Example-2026!")
            called_url = mock_open.call_args[0][0].full_url
            self.assertTrue(called_url.endswith(f"/range/{prefix}"))
            self.assertNotIn(suffix, called_url)

        # Clean password not in returned suffix list passes cleanly.
        with patch("lms.security.passwords.urllib.request.urlopen", return_value=FakeHTTPResponse("00000000000000000000000000000000000:1\r\n")):
            validator.validate("Unseen-Unique-Passphrase-9988!")

    # --- M05-02, M06-03, M06-04: Strict Pydantic, RS256 JWT, Refresh Rotation & Replay Detection ---

    def test_strict_pydantic_rejects_unknown_fields_and_forged_jwt_algorithms(self):
        # Extra field like "role" or "administrator" must be rejected with HTTP 400.
        bad = self.client.post(
            reverse("api_login"),
            data=json.dumps({
                "username": self.student.username,
                "password": self.password,
                "administrator": True,
            }),
            content_type="application/json",
        )
        self.assertEqual(bad.status_code, 400)

        # Forged alg=none JWT must be rejected with HTTP 401.
        none_token = jwt.encode(
            {"sub": str(self.student.pk), "role": "ROLE_ADMIN"}, key="", algorithm="none"
        )
        resp_none = self.client.get(
            reverse("api_courses"), HTTP_AUTHORIZATION=f"Bearer {none_token}"
        )
        self.assertEqual(resp_none.status_code, 401)

        # Forged HS256 JWT signed with Django's SECRET_KEY must also be rejected (RS256 only).
        hs_token = jwt.encode(
            {"sub": str(self.student.pk), "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE},
            key=settings.SECRET_KEY,
            algorithm="HS256",
        )
        resp_hs = self.client.get(
            reverse("api_courses"), HTTP_AUTHORIZATION=f"Bearer {hs_token}"
        )
        self.assertEqual(resp_hs.status_code, 401)

    def test_jwt_refresh_rotation_replay_detection_and_device_drift(self):
        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        login_resp = self._api_login(self.student, extra_headers=headers)
        self.assertEqual(login_resp.status_code, 200)
        body = login_resp.json()

        # Refresh token must NEVER be in the JSON body; it belongs strictly in the HttpOnly cookie.
        self.assertIn("access_token", body)
        self.assertNotIn("refresh_token", body)
        cookie_name = settings.JWT_REFRESH_COOKIE_NAME
        self.assertIn(cookie_name, login_resp.cookies)
        first_cookie = login_resp.cookies[cookie_name]
        self.assertTrue(first_cookie["httponly"])
        self.assertEqual(first_cookie["samesite"], "Strict")
        first_refresh_value = first_cookie.value

        # Access token works from matching browser + /24 subnet.
        courses_ok = self.client.get(
            reverse("api_courses"),
            HTTP_AUTHORIZATION=f"Bearer {body['access_token']}",
            **headers,
        )
        self.assertEqual(courses_ok.status_code, 200)

        # Device/subnet drift: presenting the same access token from another subnet & browser fails.
        drift_resp = self.client.get(
            reverse("api_courses"),
            HTTP_AUTHORIZATION=f"Bearer {body['access_token']}",
            HTTP_USER_AGENT="curl/8.4.0",
            REMOTE_ADDR="198.51.100.77",
        )
        self.assertEqual(drift_resp.status_code, 401)

        # Normal rotation succeeds and yields a brand new refresh cookie + access token.
        rot_resp = self.client.post(reverse("api_refresh"), **headers)
        self.assertEqual(rot_resp.status_code, 200)
        second_access = rot_resp.json()["access_token"]
        second_refresh_value = rot_resp.cookies[cookie_name].value
        self.assertNotEqual(first_refresh_value, second_refresh_value)

        # REPLAY ATTACK: attacker replays the already-spent first refresh cookie!
        self.client.cookies[cookie_name] = first_refresh_value
        replay_resp = self.client.post(reverse("api_refresh"), **headers)
        self.assertEqual(replay_resp.status_code, 401)

        # The entire family must now be revoked, an audit alert logged, and the legitimate
        # second access token immediately denied via the jti deny-list!
        self.assertTrue(
            Audit.objects.filter(actor=self.student.username, event="token.replay_detected").exists()
        )
        self.assertFalse(
            RefreshTokenFamily.objects.filter(account=self.student, revoked=False).exists()
        )
        revoked_check = self.client.get(
            reverse("api_courses"),
            HTTP_AUTHORIZATION=f"Bearer {second_access}",
            **headers,
        )
        self.assertEqual(revoked_check.status_code, 401)

    def test_api_logout_and_rate_limiting_backoff(self):
        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        # Staff MFA enforcement on API login: without OTP -> 401, with OTP -> 200.
        no_otp = self._api_login(self.admin, extra_headers=headers)
        self.assertEqual(no_otp.status_code, 401)

        with_otp = self._api_login(self.admin, extra_headers=headers, otp=self._fresh_otp(self.admin))
        self.assertEqual(with_otp.status_code, 200)
        token = with_otp.json()["access_token"]

        # Logout immediately revokes the access token jti.
        out = self.client.post(
            reverse("api_logout"), HTTP_AUTHORIZATION=f"Bearer {token}", **headers
        )
        self.assertEqual(out.status_code, 200)
        after_out = self.client.get(
            reverse("api_ciso_metrics"), HTTP_AUTHORIZATION=f"Bearer {token}", **headers
        )
        self.assertEqual(after_out.status_code, 401)

        # Brute-force rate limiter triggers HTTP 429 with Retry-After header.
        for _ in range(3):
            r = self.client.post(
                reverse("api_login"),
                data=json.dumps({"username": "student-1", "password": "wrong-password"}),
                content_type="application/json",
                REMOTE_ADDR="203.0.113.55",
            )
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)

    # --- M01-01, M03-03, M03-04: Multi-stage Grade Workflow & Optimistic Concurrency ---

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_grade_workflow_separation_of_duties_and_version_conflict(self, _mock_av):
        doc = store_upload(
            self.student,
            SimpleUploadedFile("work.pdf", make_minimal_pdf(), content_type="application/pdf"),
        )
        sub = Submission.objects.create(student=self.student, assignment=self.assignment, document=doc)
        grade = Grade.objects.create(
            submission=sub, marker=self.faculty, mark=84, feedback="Solid threat model."
        )
        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}

        fac_tok = self._api_login(self.faculty, extra_headers=headers, otp=self._fresh_otp(self.faculty)).json()["access_token"]
        app_tok = self._api_login(self.approver, extra_headers=headers, otp=self._fresh_otp(self.approver)).json()["access_token"]
        adm_tok = self._api_login(self.admin, extra_headers=headers, otp=self._fresh_otp(self.admin)).json()["access_token"]

        url = reverse("api_grade_transition", kwargs={"pk": grade.pk})

        # 1. Pure ROLE_ADMIN is strictly blocked from mutating academic grades (M01-01).
        adm_try = self.client.post(
            url,
            data=json.dumps({"action": "submit", "version": 1}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {adm_tok}",
            **headers,
        )
        self.assertEqual(adm_try.status_code, 403)

        # 2. Faculty transitions DRAFT -> SUBMITTED (version 1 -> 2).
        r_sub = self.client.post(
            url,
            data=json.dumps({"action": "submit", "version": 1, "mark": 88}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {fac_tok}",
            **headers,
        )
        self.assertEqual(r_sub.status_code, 200)
        self.assertEqual(r_sub.json()["status"], Grade.SUBMITTED)
        self.assertEqual(r_sub.json()["version"], 2)

        # 3. Stale optimistic version returns 409 Conflict (M03-04).
        stale = self.client.post(
            url,
            data=json.dumps({"action": "approve_lock", "version": 1}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {app_tok}",
            **headers,
        )
        self.assertEqual(stale.status_code, 409)

        # 4. Faculty cannot self-approve a SUBMITTED grade.
        fac_lock = self.client.post(
            url,
            data=json.dumps({"action": "approve_lock", "version": 2}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {fac_tok}",
            **headers,
        )
        self.assertEqual(fac_lock.status_code, 403)

        # 5. Approver locks SUBMITTED -> APPROVED_LOCKED (version 2 -> 3).
        r_lock = self.client.post(
            url,
            data=json.dumps({"action": "approve_lock", "version": 2}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {app_tok}",
            **headers,
        )
        self.assertEqual(r_lock.status_code, 200)
        self.assertEqual(r_lock.json()["status"], Grade.APPROVED_LOCKED)

        # 6. Locked grade cannot be reverted to draft (409).
        r_rev = self.client.post(
            url,
            data=json.dumps({"action": "return_draft", "version": 3}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {app_tok}",
            **headers,
        )
        self.assertEqual(r_rev.status_code, 409)

        # 7. Approver publishes APPROVED_LOCKED -> PUBLISHED (version 3 -> 4).
        r_pub = self.client.post(
            url,
            data=json.dumps({"action": "publish", "version": 3}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {app_tok}",
            **headers,
        )
        self.assertEqual(r_pub.status_code, 200)
        self.assertTrue(r_pub.json()["published"])

    # --- M02-01..M02-04: Multi-format secure uploads (PDF, DOCX, ZIP) ---

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_multiformat_uploads_and_malware_traversal_rejections(self, _mock_av):
        # Valid DOCX and clean ZIP succeed up to 10 MB.
        docx_doc = store_upload(
            self.student,
            SimpleUploadedFile("essay.docx", make_valid_docx(), content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        )
        self.assertEqual(docx_doc.file_type, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")

        zip_doc = store_upload(
            self.student,
            SimpleUploadedFile("project.zip", make_zip({"src/main.py": "print('ok')"}), content_type="application/zip"),
        )
        self.assertEqual(zip_doc.file_type, "application/zip")

        # Spoofed DOCX missing [Content_Types].xml is rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student,
                SimpleUploadedFile("fake.docx", make_zip({"hello.txt": "hi"})),
            )

        # ZIP with path traversal (../evil.sh) is rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student,
                SimpleUploadedFile("evil.zip", make_zip({"../evil.sh": "rm -rf /"})),
            )

        # Unsupported executable extension is rejected.
        with self.assertRaises(ValidationError):
            store_upload(
                self.student,
                SimpleUploadedFile("shell.php", b"<?php system($_GET['c']); ?>"),
            )

        # Fail-closed ClamAV rejection when malware is detected (returncode=1).
        with patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=1)):
            with self.assertRaises(ValidationError):
                store_upload(
                    self.student,
                    SimpleUploadedFile("infected.pdf", make_minimal_pdf()),
                )

    # --- M07-01: AES-256-GCM Field-Level PII Encryption ---

    def test_aes_256_gcm_field_level_pii_encryption_in_postgres(self):
        self.student.national_id = "EG-29901011234567"
        self.student.phone_number = "+20-100-555-0199"
        self.student.disciplinary_notes = "Confidential note 42"
        self.student.save()

        # Verify raw database columns contain AES-256-GCM ciphertext, NEVER plaintext!
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT national_id, phone_number, disciplinary_notes FROM lms_account WHERE id = %s",
                [self.student.pk],
            )
            raw_nid, raw_phone, raw_notes = cursor.fetchone()

        self.assertTrue(raw_nid.startswith("gcm1:"))
        self.assertNotIn("29901011234567", raw_nid)
        self.assertTrue(raw_phone.startswith("gcm1:"))
        self.assertNotIn("0199", raw_phone)
        self.assertTrue(raw_notes.startswith("gcm1:"))
        self.assertNotIn("Confidential", raw_notes)

        # ORM transparently decrypts the fields back to the exact original strings.
        reloaded = Account.objects.get(pk=self.student.pk)
        self.assertEqual(reloaded.national_id, "EG-29901011234567")
        self.assertEqual(reloaded.phone_number, "+20-100-555-0199")
        self.assertEqual(reloaded.disciplinary_notes, "Confidential note 42")

        # Fresh 96-bit random nonce per write: encrypting identical plaintext yields distinct ciphertexts.
        self.assertNotEqual(encrypt_value("same-secret"), encrypt_value("same-secret"))

    # --- M04-01, M04-02 (P3), M07-04: Signed Transcripts & GDPR Rights ---

    @patch("lms.files.subprocess.run", return_value=SimpleNamespace(returncode=0))
    def test_signed_ed25519_transcript_and_tamper_detection(self, _mock_av):
        doc = store_upload(
            self.student,
            SimpleUploadedFile("report.pdf", make_minimal_pdf()),
        )
        sub = Submission.objects.create(student=self.student, assignment=self.assignment, document=doc)
        Grade.objects.create(
            submission=sub,
            marker=self.faculty,
            mark=95,
            feedback="Excellent.",
            status=Grade.PUBLISHED,
            published=True,
        )

        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        stu_tok = self._api_login(self.student, extra_headers=headers).json()["access_token"]

        exp = self.client.get(
            reverse("api_transcript_export"),
            HTTP_AUTHORIZATION=f"Bearer {stu_tok}",
            **headers,
        )
        self.assertEqual(exp.status_code, 200)
        data = exp.json()
        self.assertEqual(data["algorithm"], "Ed25519")
        self.assertEqual(len(data["payload"]["grades"]), 1)
        self.assertEqual(data["payload"]["grades"][0]["mark"], 95)

        # Authentic transcript verifies as valid=True.
        ok = self.client.post(
            reverse("api_transcript_verify"),
            data=json.dumps({
                "verification_id": data["payload"]["verification_id"],
                "payload": data["payload"],
                "signature": data["signature"],
            }),
            content_type="application/json",
        )
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(ok.json()["valid"])

        # Tampering a single grade mark invalidates the cryptographic signature!
        tampered = json.loads(json.dumps(data["payload"]))
        tampered["grades"][0]["mark"] = 100
        bad = self.client.post(
            reverse("api_transcript_verify"),
            data=json.dumps({
                "verification_id": tampered["verification_id"],
                "payload": tampered,
                "signature": data["signature"],
            }),
            content_type="application/json",
        )
        self.assertEqual(bad.status_code, 200)
        self.assertFalse(bad.json()["valid"])

        # Web CSV and PDF transcript exports work for logged-in students.
        self.client.force_login(self.student)
        self.assertEqual(self.client.get(reverse("transcript_export") + "?format=csv").status_code, 200)
        pdf_resp = self.client.get(reverse("transcript_export") + "?format=pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-1.4"))

    def test_gdpr_export_and_erasure_anonymization(self):
        self.student.national_id = "ID-998877"
        self.student.save()
        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        stu_tok = self._api_login(self.student, extra_headers=headers).json()["access_token"]
        adm_tok = self._api_login(self.admin, extra_headers=headers, otp=self._fresh_otp(self.admin)).json()["access_token"]

        # Student downloads their personal data via API and web PDF.
        api_exp = self.client.get(
            reverse("api_privacy_export"), HTTP_AUTHORIZATION=f"Bearer {stu_tok}", **headers
        )
        self.assertEqual(api_exp.status_code, 200)
        self.assertEqual(api_exp.json()["national_id"], "ID-998877")

        # Admin executes audited GDPR erasure -> PII scrubbed, account disabled, tokens revoked.
        erase = self.client.post(
            reverse("api_privacy_erasure"),
            data=json.dumps({"account_id": self.student.pk, "confirm": True}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {adm_tok}",
            **headers,
        )
        self.assertEqual(erase.status_code, 200)
        self.student.refresh_from_db()
        self.assertFalse(self.student.is_active)
        self.assertEqual(self.student.national_id, "")
        self.assertEqual(self.student.first_name, "Anonymized")
        self.assertIsNotNone(self.student.anonymized_at)
        self.assertFalse(RefreshTokenFamily.objects.filter(account=self.student, revoked=False).exists())

    # --- M05-03, M06-01, M06-02, M10-01, M10-02: Security Headers, Session Drift, CISO Telemetry ---

    def test_security_headers_session_drift_and_ciso_dashboard(self):
        BackupStatus.objects.create(
            status="VERIFIED",
            archive_sha256="a" * 64,
            rpo_hours=24,
            rto_seconds=45,
            notes="Verified local + offsite WORM copy.",
        )

        # Verify hardened HTTP security headers on every response.
        home = self.client.get(reverse("home"))
        self.assertEqual(home.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(home.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("script-src 'self'", home.headers["Content-Security-Policy"])

        # Browser session device drift invalidation.
        self.client.force_login(self.student)
        first = self.client.get(
            reverse("profile"), HTTP_USER_AGENT="Mozilla/5.0 Chrome/120.0", REMOTE_ADDR="10.0.0.10"
        )
        self.assertEqual(first.status_code, 200)
        # Suddenly coming from a totally different subnet + user-agent invalidates the session.
        drifted = self.client.get(
            reverse("profile"), HTTP_USER_AGENT="curl/8.0", REMOTE_ADDR="198.51.100.22"
        )
        self.assertEqual(drifted.status_code, 302)
        self.assertTrue(
            Audit.objects.filter(actor=self.student.username, event="session.device_drift").exists()
        )

        # CISO metrics API & HTML dashboard require ROLE_ADMIN/audit_reader and log denials.
        headers = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0", "REMOTE_ADDR": "10.20.30.40"}
        stu_tok = self._api_login(self.student, extra_headers=headers).json()["access_token"]
        denied = self.client.get(
            reverse("api_ciso_metrics"), HTTP_AUTHORIZATION=f"Bearer {stu_tok}", **headers
        )
        self.assertEqual(denied.status_code, 403)
        self.assertTrue(
            Audit.objects.filter(actor=self.student.username, event="access.denied", outcome="DENIED").exists()
        )

        adm_tok = self._api_login(self.admin, extra_headers=headers, otp=self._fresh_otp(self.admin)).json()["access_token"]
        metrics = self.client.get(
            reverse("api_ciso_metrics"), HTTP_AUTHORIZATION=f"Bearer {adm_tok}", **headers
        )
        self.assertEqual(metrics.status_code, 200)
        self.assertEqual(metrics.json()["latest_backup"]["status"], "VERIFIED")
        self.assertGreaterEqual(metrics.json()["rbac_denials_24h"], 1)

    @override_settings(LOCAL=False, JWT_REFRESH_COOKIE_NAME="__Host-refresh_token")
    def test_production_refresh_cookie_uses_host_prefix_and_secure_flag(self):
        resp = self.client.post(
            reverse("api_login"),
            data=json.dumps({"username": self.student.username, "password": self.password}),
            content_type="application/json",
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("__Host-refresh_token", resp.cookies)
        c = resp.cookies["__Host-refresh_token"]
        self.assertTrue(c["httponly"])
        self.assertTrue(c["secure"])
        self.assertEqual(c["samesite"], "Strict")
        self.assertEqual(c["path"], "/")

    @patch("lms.files.subprocess.run")
    def test_web_ui_enforces_approver_signoff_and_full_pdf_signature(self, mock_scan):
        mock_scan.return_value.returncode = 0
        doc = store_upload(
            self.student,
            SimpleUploadedFile("work.pdf", b"%PDF-1.4\nhello\n%%EOF", content_type="application/pdf"),
        )
        sub = Submission.objects.create(student=self.student, assignment=self.assignment, document=doc)
        mark_url = reverse("mark", args=[sub.pk])

        # Faculty submits via web UI, trying to sneak in published="on" directly.
        self.client.force_login(self.faculty)
        device = TOTPDevice.objects.get(user=self.faculty)
        session = self.client.session
        session["otp_device_id"] = device.persistent_id
        session.save()

        resp = self.client.post(
            mark_url,
            {
                "mark": 88,
                "feedback": "Solid write-up.",
                "published": "on",
                "submit_for_approval": "on",
                "version": sub.document_id,
                "grade_version": 0,
            },
        )
        self.assertEqual(resp.status_code, 302)
        grade = Grade.objects.get(submission=sub)
        self.assertEqual(grade.status, Grade.SUBMITTED)
        self.assertFalse(grade.published)

        # Once submitted, faculty can no longer edit it (HTTP 409).
        blocked = self.client.post(
            mark_url,
            {
                "mark": 99,
                "feedback": "Tampered after submit.",
                "version": sub.document_id,
                "grade_version": grade.version,
            },
        )
        self.assertEqual(blocked.status_code, 409)

        # Approver returns to draft -> faculty can edit again -> re-submits -> approver locks & publishes.
        self.client.force_login(self.approver)
        app_dev = TOTPDevice.objects.get(user=self.approver)
        session = self.client.session
        session["otp_device_id"] = app_dev.persistent_id
        session.save()
        approve_url = reverse("approve_grade", args=[grade.pk])
        self.client.post(approve_url, {"action": "return_draft"})
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.DRAFT)

        # Re-submit via faculty, then approver locks and publishes.
        self.client.force_login(self.faculty)
        session = self.client.session
        session["otp_device_id"] = device.persistent_id
        session.save()
        self.client.post(
            mark_url,
            {
                "mark": 90,
                "feedback": "Finalized.",
                "submit_for_approval": "on",
                "version": sub.document_id,
                "grade_version": grade.version,
            },
        )
        self.client.force_login(self.approver)
        session = self.client.session
        session["otp_device_id"] = app_dev.persistent_id
        session.save()
        self.client.post(approve_url, {"action": "approve_lock"})
        self.client.post(approve_url, {"action": "publish"})
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.PUBLISHED)
        self.assertTrue(grade.published)

        # Verify PDF transcript includes both halves of the full Ed25519 signature (no truncation).
        self.client.force_login(self.student)
        pdf_resp = self.client.get(reverse("transcript_export") + "?format=pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertIn(b"Ed25519 Signature \\(1/2\\):", pdf_resp.content)
        self.assertIn(b"Ed25519 Signature \\(2/2\\):", pdf_resp.content)
