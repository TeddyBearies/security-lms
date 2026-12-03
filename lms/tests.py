from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth.tokens import default_token_generator
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import (
    Account,
    Assignment,
    Audit,
    Content,
    Course,
    Department,
    Document,
    Grade,
    Membership,
    Offering,
    Submission,
)


class CampusAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.unit = Department.objects.create(name="Computing")
        cls.other_unit = Department.objects.create(name="Engineering")
        course = Course.objects.create(
            department=cls.unit, code="SEC", title="Security"
        )
        cls.section = Offering.objects.create(course=course, section="Autumn / A")
        cls.task = Assignment.objects.create(
            offering=cls.section,
            title="Review",
            instructions="Upload your report.",
            maximum=20,
            deadline=timezone.now() + timedelta(hours=1),
        )
        for name in [
            "learner",
            "peer",
            "teacher",
            "observer",
            "outsider",
            "manager",
            "admin",
        ]:
            account = Account.objects.create_user(
                name,
                department=cls.unit,
                manager=name == "manager",
                administrator=name == "admin",
            )
            setattr(cls, name, account)
        for person, role in [
            (cls.teacher, "teacher"),
            (cls.learner, "student"),
            (cls.peer, "student"),
            (cls.observer, "examiner"),
        ]:
            Membership.objects.create(account=person, offering=cls.section, role=role)

    def sign_in(self, user, verified=False):
        self.client.force_login(
            user, backend="django.contrib.auth.backends.ModelBackend"
        )
        if verified:
            device, _ = TOTPDevice.objects.get_or_create(
                user=user, name="test authenticator"
            )
            session = self.client.session
            session["otp_device_id"] = device.persistent_id
            session.save()

    def submit(self, data=b"%PDF-1.4\nexample\n%%EOF"):
        return self.client.post(
            reverse("assignment", args=[self.task.pk]),
            {"document": SimpleUploadedFile("work.pdf", data)},
        )

    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.private = Path(root.name)
        self.enterContext(self.settings(PRIVATE_ROOT=self.private))
        self.scanner = self.enterContext(patch("lms.files.subprocess.run"))
        self.scanner.return_value.returncode = 0

    def test_public_entry_and_sign_in(self):
        self.assertContains(self.client.get("/"), "Sign in")
        self.assertContains(
            self.client.get(reverse("two_factor:login")), 'name="auth-username"'
        )
        self.assertEqual(
            self.client.get(reverse("assignment", args=[self.task.pk])).status_code, 302
        )

    def test_default_staff_session_requires_mfa(self):
        self.sign_in(self.teacher)
        self.assertRedirects(
            self.client.get("/"),
            reverse("two_factor:setup"),
            fetch_redirect_response=False,
        )
        self.assertContains(
            self.client.get(reverse("two_factor:setup")),
            "Enable Two-Factor Authentication",
        )

    def test_csrf_for_form_writes(self):
        self.client = Client(enforce_csrf_checks=True)
        self.sign_in(self.learner)
        self.assertEqual(self.submit().status_code, 403)

    def test_submission_marking_and_visibility(self):
        self.sign_in(self.learner)
        self.assertEqual(self.submit().status_code, 302)
        sub = Submission.objects.get()
        mark = reverse("mark", args=[sub.pk])
        file_url = reverse("work_file", args=[sub.pk])
        self.sign_in(self.peer)
        self.assertEqual(self.client.get(file_url).status_code, 404)
        self.sign_in(self.teacher, True)
        payload = {
            "mark": 18,
            "feedback": "Strong evidence",
            "version": sub.document_id,
        }
        self.assertEqual(self.client.post(mark, payload).status_code, 302)
        self.sign_in(self.learner)
        task_url = reverse("assignment", args=[self.task.pk])
        self.assertNotContains(self.client.get(task_url), payload["feedback"])
        self.sign_in(self.teacher, True)
        self.client.post(mark, {**payload, "published": "on"})
        self.sign_in(self.learner)
        self.assertContains(self.client.get(task_url), payload["feedback"])
        with self.captureOnCommitCallbacks(execute=True):
            self.submit()
        self.assertEqual(Document.objects.count(), 1)
        self.assertEqual(len(list(self.private.iterdir())), 1)
        self.assertFalse(Grade.objects.exists())
        self.sign_in(self.teacher, True)
        self.assertContains(self.client.post(mark, payload), "replaced this submission")
        self.assertTrue(Audit.objects.filter(event="grade.saved").exists())

    def test_marker_scope_and_mark_bound(self):
        self.sign_in(self.learner)
        self.submit()
        sub = Submission.objects.get()
        url = reverse("mark", args=[sub.pk])
        for user in [self.admin, self.observer, self.manager, self.outsider]:
            self.sign_in(user, True)
            self.assertEqual(self.client.get(url).status_code, 404)
        self.sign_in(self.teacher, True)
        self.assertContains(
            self.client.post(
                url, {"mark": 21, "version": sub.document_id, "feedback": "Reviewed"}
            ),
            "exceeds the assignment maximum",
        )
        self.assertFalse(Grade.objects.exists())

    def test_upload_rejections_and_deadline(self):
        self.sign_in(self.learner)
        self.assertContains(self.submit(b"text"), "Choose a PDF")
        self.scanner.return_value.returncode = 1
        self.assertContains(self.submit(), "could not approve")
        self.scanner.side_effect = FileNotFoundError()
        self.assertContains(self.submit(), "scanning is unavailable")
        self.task.deadline = timezone.now() - timedelta(seconds=1)
        self.task.save()
        self.assertEqual(self.submit().status_code, 404)
        self.assertFalse(Document.objects.exists())

    def test_content_publication_and_escaping(self):
        self.sign_in(self.teacher, True)
        form = {"kind": "announcement", "title": "Deadline", "body": "<b>Tomorrow</b>"}
        self.client.post(reverse("content_add", args=[self.section.pk]), form)
        content = Content.objects.get()
        self.sign_in(self.learner)
        url = reverse("course", args=[self.section.pk])
        self.assertNotContains(self.client.get(url), "Tomorrow")
        self.sign_in(self.teacher, True)
        self.client.post(
            reverse("content_edit", args=[content.pk]), {**form, "published": True}
        )
        self.sign_in(self.learner)
        self.assertContains(self.client.get(url), "&lt;b&gt;Tomorrow&lt;/b&gt;")

    def test_manager_cannot_grant_outside_department_or_to_self(self):
        self.sign_in(self.manager, True)
        external = Account.objects.create_user("outside", department=self.other_unit)
        url = reverse("registry_membership")
        for account in [external, self.manager]:
            self.client.post(
                url,
                {
                    "account": account.pk,
                    "offering": self.section.pk,
                    "role": "teacher",
                    "action": "grant",
                },
            )
            self.assertFalse(account.membership_set.exists())
        self.assertEqual(self.client.get(reverse("registry_staff")).status_code, 403)

    def test_recovery_and_password_hash(self):
        uid = urlsafe_base64_encode(force_bytes(self.learner.pk))
        token = default_token_generator.make_token(self.learner)
        redirect_to = self.client.get(reverse("recovery", args=[uid, token])).url
        password = "Practice recovery with fictional records 23"
        self.assertEqual(
            self.client.post(
                redirect_to, {"new_password1": password, "new_password2": password}
            ).status_code,
            302,
        )
        self.learner.refresh_from_db()
        self.assertTrue(self.learner.password.startswith("argon2$"))
        self.assertFalse(default_token_generator.check_token(self.learner, token))

    def test_teacher_sign_in_requires_correct_authenticator_code(self):
        from django_otp.oath import totp

        password = "Teaching account for this test only"
        self.teacher.set_password(password)
        self.teacher.save()
        device = TOTPDevice.objects.create(user=self.teacher, name="default")
        url = reverse("two_factor:login")
        self.client.get(url)
        challenge = self.client.post(
            url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.assertContains(challenge, "token-otp_token")
        self.assertNotIn("_auth_user_id", self.client.session)
        code = str(totp(device.bin_key)).zfill(6)
        success = self.client.post(
            url, {"login_view-current_step": "token", "token-otp_token": code}
        )
        self.assertEqual(success.status_code, 302)
        self.assertContains(self.client.get("/"), self.section.course.title)

    def test_repeated_failed_login_is_throttled(self):
        url = reverse("two_factor:login")
        self.client.get(url)
        for _ in range(5):
            response = self.client.post(
                url,
                {
                    "login_view-current_step": "auth",
                    "auth-username": self.learner.username,
                    "auth-password": "wrong password",
                },
            )
        self.assertEqual(response.status_code, 429)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_course_scoping_and_summary_grant(self):
        second = Offering.objects.create(
            course=self.section.course, section="Spring / B"
        )
        Membership.objects.create(
            account=self.outsider, offering=second, role=Membership.TEACHER
        )
        self.sign_in(self.outsider, True)
        self.assertEqual(
            self.client.get(reverse("assignment", args=[self.task.pk])).status_code, 404
        )
        Membership.objects.create(
            account=self.outsider, offering=self.section, role=Membership.SUMMARY
        )
        self.assertContains(
            self.client.get(reverse("course", args=[self.section.pk])), "2 enrolled"
        )
        self.assertEqual(
            self.client.get(reverse("roster", args=[self.section.pk])).status_code, 403
        )
        self.assertEqual(
            self.client.get(reverse("assignment", args=[self.task.pk])).status_code, 404
        )

    def test_private_download_checks_same_length_file_changes(self):
        self.sign_in(self.learner)
        original = b"%PDF-1.4\nGrade A\n%%EOF"
        self.assertEqual(self.submit(original).status_code, 302)
        sub = Submission.objects.get()
        url = reverse("work_file", args=[sub.pk])
        response = self.client.get(url)
        self.assertEqual(b"".join(response.streaming_content), original)
        (self.private / sub.document.location.hex).write_bytes(
            original.replace(b"Grade A", b"Grade F")
        )
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertTrue(
            Audit.objects.filter(
                event="document.verification_failed",
                record=f"document/{sub.document_id}",
            ).exists()
        )
