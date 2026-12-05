from datetime import timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import (
    Account,
    Assignment,
    Audit,
    Content,
    Course,
    Department,
    Membership,
    Offering,
    Submission,
)


class PermissionsFormProtectionAndAuditTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Computing")
        cls.other_dept = Department.objects.create(name="Law")
        cls.course = Course.objects.create(
            department=cls.dept, code="SEC101", title="Security Engineering"
        )
        cls.section = Offering.objects.create(course=cls.course, section="Autumn / A")
        cls.task = Assignment.objects.create(
            offering=cls.section,
            title="Threat Model",
            instructions="Submit PDF.",
            maximum=20,
            deadline=timezone.now() + timedelta(hours=3),
        )
        cls.student = Account.objects.create_user("student.one", department=cls.dept)
        cls.teacher = Account.objects.create_user("teacher.one", department=cls.dept)
        cls.manager = Account.objects.create_user(
            "manager.one", department=cls.dept, manager=True
        )
        cls.it_admin = Account.objects.create_user(
            "it.one", department=cls.dept, administrator=True
        )
        cls.examiner = Account.objects.create_user("examiner.one", department=cls.dept)
        cls.summary = Account.objects.create_user("summary.one", department=cls.dept)
        cls.auditor = Account.objects.create_user(
            "auditor.one", department=cls.dept, audit_reader=True
        )
        cls.other_manager = Account.objects.create_user(
            "manager.law", department=cls.other_dept, manager=True
        )
        for user, role in [
            (cls.student, Membership.STUDENT),
            (cls.teacher, Membership.TEACHER),
            (cls.examiner, Membership.EXAMINER),
            (cls.summary, Membership.SUMMARY),
        ]:
            Membership.objects.create(account=user, offering=cls.section, role=role)

    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.private = Path(root.name)
        self.enterContext(self.settings(PRIVATE_ROOT=self.private))
        self.scanner = self.enterContext(patch("lms.files.subprocess.run"))
        self.scanner.return_value.returncode = 0

    def sign_in(self, user, staff=False, client=None):
        c = client or self.client
        c.force_login(user, backend="django.contrib.auth.backends.ModelBackend")
        if staff:
            device, _ = TOTPDevice.objects.get_or_create(user=user, name="test")
            session = c.session
            session["otp_device_id"] = device.persistent_id
            session.save()

    def test_b4_complete_role_permission_matrix(self):
        course_url = reverse("course", args=[self.section.pk])
        roster_url = reverse("roster", args=[self.section.pk])
        task_url = reverse("assignment", args=[self.task.pk])
        registry_url = reverse("registry")
        staff_url = reverse("registry_staff")
        corrections_url = reverse("corrections")
        audit_url = reverse("audit")

        matrix = [
            # (user, staff_mfa, course, roster, task, registry, staff_priv, corrections, audit)
            (self.student, False, 200, 403, 200, 403, 403, 403, 403),
            (self.teacher, True, 200, 200, 200, 403, 403, 403, 403),
            (self.manager, True, 200, 200, 200, 200, 403, 200, 403),
            (self.it_admin, True, 404, 404, 404, 200, 200, 403, 200),
            (self.examiner, True, 200, 403, 200, 403, 403, 403, 403),
            (self.summary, True, 200, 403, 404, 403, 403, 403, 403),
            (self.auditor, True, 404, 404, 404, 403, 403, 403, 200),
            (self.other_manager, True, 404, 404, 404, 200, 403, 200, 403),
        ]
        for (
            user,
            mfa,
            st_course,
            st_roster,
            st_task,
            st_reg,
            st_staff,
            st_corr,
            st_audit,
        ) in matrix:
            with self.subTest(role=user.username):
                self.sign_in(user, staff=mfa)
                self.assertEqual(self.client.get(course_url).status_code, st_course)
                self.assertEqual(self.client.get(roster_url).status_code, st_roster)
                self.assertEqual(self.client.get(task_url).status_code, st_task)
                self.assertEqual(self.client.get(registry_url).status_code, st_reg)
                self.assertEqual(self.client.get(staff_url).status_code, st_staff)
                self.assertEqual(self.client.get(corrections_url).status_code, st_corr)
                self.assertEqual(self.client.get(audit_url).status_code, st_audit)

    def test_b5_csrf_escaping_security_headers_and_private_errors(self):
        self.assertFalse(settings.DEBUG)
        csrf_client = Client(enforce_csrf_checks=True)
        self.sign_in(self.teacher, staff=True, client=csrf_client)

        # State-changing POSTs without CSRF token are rejected with 403.
        for url, payload in [
            (
                reverse("content_add", args=[self.section.pk]),
                {"kind": "announcement", "title": "Notice", "body": "Hi"},
            ),
            (
                reverse("assignment_add", args=[self.section.pk]),
                {
                    "title": "X",
                    "instructions": "Y",
                    "deadline": "2027-01-01T12:00",
                    "maximum": 10,
                },
            ),
            (reverse("logout"), {}),
        ]:
            with self.subTest(csrf_url=url):
                self.assertEqual(csrf_client.post(url, payload).status_code, 403)

        # Untrusted script tags in announcements and feedback render escaped.
        xss = '<script>alert("xss")</script>'
        self.sign_in(self.teacher, staff=True)
        self.client.post(
            reverse("content_add", args=[self.section.pk]),
            {
                "kind": "announcement",
                "title": xss,
                "body": xss,
                "published": "on",
            },
        )
        self.sign_in(self.student)
        course_page = self.client.get(reverse("course", args=[self.section.pk]))
        self.assertNotContains(course_page, xss)
        self.assertContains(course_page, "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;")
        self.assertIn("default-src 'self'", course_page["Content-Security-Policy"])
        self.assertIn("no-store", course_page["Cache-Control"])

        # Private 404/403 responses never leak settings or tracebacks.
        missing = self.client.get("/courses/999999/")
        self.assertEqual(missing.status_code, 404)
        self.assertNotContains(missing, "DJANGO_SECRET_KEY", status_code=404)
        self.assertNotContains(missing, "Traceback", status_code=404)

    def test_b7_end_to_end_sanitised_audit_trail(self):
        secret_pw = "CampusShield-Audit-Secret-2026!"
        pdf_payload_v1 = b"%PDF-1.4\nCONFIDENTIAL-SUBMISSION-BODY-V1\n%%EOF"
        pdf_payload_v2 = b"%PDF-1.4\nCONFIDENTIAL-SUBMISSION-BODY-V2\n%%EOF"

        # 1. Recovery issued & completed
        out = StringIO()
        with (
            patch(
                "lms.management.commands.recovery_link.authenticated_operator",
                return_value="it.operator",
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command("recovery_link", self.student.username, stdout=out)
        form_url = self.client.get(out.getvalue().strip()).url
        self.client.post(
            form_url, {"new_password1": secret_pw, "new_password2": secret_pw}
        )

        # 2. Failed login then accepted login
        login_url = reverse("two_factor:login")
        self.client.get(login_url)
        self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.student.username,
                "auth-password": "wrong-password-val",
            },
        )
        self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.student.username,
                "auth-password": secret_pw,
            },
        )

        # 3. Profile correction request -> Manager verified correction
        self.client.post(reverse("profile"))
        self.sign_in(self.manager, staff=True)
        corr_url = reverse("correct_account", args=[self.student.pk])
        version = self.client.get(corr_url).context["form"]["version"].value()
        self.client.post(
            corr_url,
            {
                "version": version,
                "first_name": "Nadia",
                "last_name": "Hassan",
                "email": "nadia@example.test",
                "identity_verified": "on",
            },
        )

        # 4. Grant & revoke membership + IT staff privilege grant
        new_student = Account.objects.create_user("student.two", department=self.dept)
        self.client.post(
            reverse("registry_membership"),
            {
                "account": new_student.pk,
                "offering": self.section.pk,
                "role": Membership.STUDENT,
                "action": "grant",
            },
        )
        self.sign_in(self.it_admin, staff=True)
        self.client.post(
            reverse("registry_staff"),
            {
                "account": new_student.pk,
                "privilege": "audit_reader",
                "action": "grant",
            },
        )

        # 5. Upload -> mark -> replace (clears grade) -> denied upload
        self.student.refresh_from_db()
        self.sign_in(self.student)
        task_url = reverse("assignment", args=[self.task.pk])
        self.client.post(
            task_url, {"document": SimpleUploadedFile("v1.pdf", pdf_payload_v1)}
        )
        sub = Submission.objects.get(student=self.student, assignment=self.task)
        self.sign_in(self.teacher, staff=True)
        self.client.post(
            reverse("mark", args=[sub.pk]),
            {
                "mark": 16,
                "feedback": "Good start.",
                "published": "on",
                "version": sub.document_id,
            },
        )
        self.sign_in(self.student)
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(
                task_url, {"document": SimpleUploadedFile("v2.pdf", pdf_payload_v2)}
            )
        self.client.post(
            task_url, {"document": SimpleUploadedFile("bad.pdf", b"not-a-pdf")}
        )

        events = list(Audit.objects.order_by("id"))
        names = {e.event for e in events}
        for required in [
            "recovery.issued",
            "recovery.completed",
            "login.denied",
            "login.accepted",
            "profile.correction_requested",
            "account.corrected",
            "account.identity_verified",
            "profile.correction_closed",
            f"student.grant.account.{new_student.pk}",
            "audit_reader.grant",
            "submission.saved",
            "grade.saved",
            "grade.cleared_on_replacement",
            "upload.denied",
        ]:
            self.assertIn(required, names, f"Missing audit event: {required}")

        # Verify every row has timestamp & actor, and zero sensitive values leak.
        for e in events:
            self.assertIsNotNone(e.created)
            self.assertTrue(bool(e.actor))
            blob = f"{e.actor} {e.event} {e.record}"
            for forbidden in (
                secret_pw,
                "wrong-password-val",
                "CONFIDENTIAL-SUBMISSION-BODY",
                "/recovery/",
            ):
                self.assertNotIn(forbidden, blob)
