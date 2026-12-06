"""Tests for role permissions, department Registry, verified corrections, and audit hygiene."""

from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from lms.models import (
    Account,
    Assignment,
    Audit,
    Course,
    Department,
    Membership,
    Offering,
    Submission,
)

from .helpers import LMSTestCase, make_minimal_pdf


class PermissionsAndRegistryTests(LMSTestCase):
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

    def test_role_permission_matrix(self):
        urls = [
            reverse("course", args=[self.section.pk]),
            reverse("roster", args=[self.section.pk]),
            reverse("assignment", args=[self.task.pk]),
            reverse("registry"),
            reverse("registry_staff"),
            reverse("corrections"),
            reverse("audit"),
        ]
        matrix = [
            # user, mfa, course, roster, task, registry, staff, corrections, audit
            (self.student, False, [200, 403, 200, 403, 403, 403, 403]),
            (self.teacher, True, [200, 200, 200, 403, 403, 403, 403]),
            (self.manager, True, [200, 200, 200, 200, 403, 200, 403]),
            (self.it_admin, True, [404, 404, 404, 200, 200, 403, 200]),
            (self.examiner, True, [200, 403, 200, 403, 403, 403, 403]),
            (self.summary, True, [200, 403, 404, 403, 403, 403, 403]),
            (self.auditor, True, [404, 404, 404, 403, 403, 403, 200]),
            (self.other_manager, True, [404, 404, 404, 200, 403, 200, 403]),
        ]
        for user, mfa, expected_statuses in matrix:
            with self.subTest(role=user.username):
                self.sign_in(user, verified=mfa)
                actual = [self.client.get(url).status_code for url in urls]
                self.assertEqual(actual, expected_statuses)

    def test_csrf_xss_escaping_and_safe_errors(self):
        self.assertFalse(settings.DEBUG)
        csrf_client = Client(enforce_csrf_checks=True)
        self.sign_in(self.teacher, verified=True, client=csrf_client)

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

        xss = '<script>alert("xss")</script>'
        self.sign_in(self.teacher, verified=True)
        self.client.post(
            reverse("content_add", args=[self.section.pk]),
            {"kind": "announcement", "title": xss, "body": xss, "published": "on"},
        )
        self.sign_in(self.student)
        page = self.client.get(reverse("course", args=[self.section.pk]))
        self.assertNotContains(page, xss)
        self.assertContains(page, "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;")
        self.assertIn("default-src 'self'", page["Content-Security-Policy"])
        self.assertIn("no-store", page["Cache-Control"])

        missing = self.client.get("/courses/999999/")
        self.assertEqual(missing.status_code, 404)
        self.assertNotContains(missing, "DJANGO_SECRET_KEY", status_code=404)
        self.assertNotContains(missing, "Traceback", status_code=404)

    def test_it_and_department_manager_boundaries(self):
        create_course = reverse("registry_courses")
        open_section = reverse("registry_offerings")
        external = Course.objects.create(
            code="LAW101", title="Legal Systems", department=self.other_dept
        )

        # IT admin cannot create academic courses or grant teaching roles.
        self.sign_in(self.it_admin, verified=True)
        self.assertNotContains(self.client.get(reverse("registry")), create_course)
        self.assertEqual(self.client.post(create_course, {"code": "IT", "title": "New"}).status_code, 403)
        self.assertEqual(
            self.client.post(
                reverse("registry_membership"),
                {
                    "account": self.student.pk,
                    "offering": self.section.pk,
                    "role": Membership.TEACHER,
                    "action": "grant",
                },
            ).status_code,
            403,
        )
        # IT admin can assign read-only examiner/summary roles.
        self.assertRedirects(
            self.client.post(
                reverse("registry_read_only"),
                {
                    "account": self.student.pk,
                    "offering": self.section.pk,
                    "role": Membership.EXAMINER,
                    "action": "grant",
                },
            ),
            reverse("registry"),
        )

        # Department manager can create courses/sections in own dept, never outside.
        self.sign_in(self.manager, verified=True)
        for protected in (self.examiner, self.summary, self.it_admin, self.other_manager):
            activation = reverse("registry_activate", args=[protected.pk])
            self.assertEqual(self.client.post(activation, {"identity_verified": "on"}).status_code, 403)
        activation = reverse("registry_activate", args=[self.teacher.pk])
        self.assertNotContains(self.client.post(activation), 'aria-label="Account activation link"')
        issued = self.client.post(activation, {"identity_verified": "on"})
        self.assertContains(issued, 'aria-label="Account activation link"')
        self.assertTrue(issued.context["activation_url"].startswith("http://testserver/recovery/"))
        self.assertTrue(Audit.objects.filter(event="recovery.issued").exists())
        self.assertRedirects(
            self.client.post(
                create_course,
                {"code": "NET201", "title": "Networks", "department": self.other_dept.pk},
            ),
            reverse("registry"),
        )
        created = Course.objects.get(code="NET201")
        self.assertEqual(created.department, self.dept)
        denied = self.client.post(
            open_section, {"course": external.pk, "section": "Winter"}
        )
        self.assertIn("course", denied.context["form"].errors)

    def test_revoking_staff_privilege_syncs_role_and_kills_sessions(self):
        # Promote a user to IT admin, log them in, then revoke the role.
        target = Account.objects.create_user("promoted.staff", department=self.dept)
        self.sign_in(self.it_admin, verified=True)
        self.assertRedirects(
            self.client.post(
                reverse("registry_staff"),
                {"account": target.pk, "privilege": "administrator", "action": "grant"},
            ),
            reverse("registry"),
        )
        target.refresh_from_db()
        self.assertTrue(target.administrator)
        self.assertEqual(target.role, Account.ROLE_ADMIN)
        self.assertEqual(target.effective_role, Account.ROLE_ADMIN)

        target_client = Client()
        self.sign_in(target, verified=True, client=target_client)
        self.assertEqual(target_client.get(reverse("audit")).status_code, 200)

        # Revoking administrator must clear role back to ROLE_STUDENT and end their session.
        self.assertRedirects(
            self.client.post(
                reverse("registry_staff"),
                {"account": target.pk, "privilege": "administrator", "action": "revoke"},
            ),
            reverse("registry"),
        )
        target.refresh_from_db()
        self.assertFalse(target.administrator)
        self.assertEqual(target.role, Account.ROLE_STUDENT)
        self.assertEqual(target.effective_role, Account.ROLE_STUDENT)
        self.assertEqual(target_client.get(reverse("audit")).status_code, 302)

    def test_profile_correction_request_and_verified_manager_update(self):
        self.sign_in(self.student)
        profile_url = reverse("profile")
        edit_url = reverse("correct_account", args=[self.student.pk])

        self.assertContains(self.client.get(profile_url), self.student.username)
        self.assertRedirects(
            self.client.post(profile_url, {"email": "ignored@example.edu", "manager": "on"}),
            profile_url,
        )
        self.student.refresh_from_db()
        self.assertFalse(self.student.manager)
        self.assertIsNotNone(self.student.correction_requested_at)
        self.assertEqual(self.client.post(edit_url).status_code, 403)

        self.sign_in(self.manager, verified=True)
        edit_page = self.client.get(edit_url)
        # Registry tab stays highlighted on nested correction pages.
        self.assertContains(edit_page, 'href="/registry/" aria-current="page"')

        data = {
            "version": edit_page.context["form"]["version"].value(),
            "first_name": "Ada",
            "last_name": "King",
            "email": "ada@example.edu",
            "manager": "on",
        }
        unverified = self.client.post(edit_url, data)
        self.assertIn("identity_verified", unverified.context["form"].errors)

        data["identity_verified"] = "on"
        self.assertRedirects(self.client.post(edit_url, data), reverse("corrections"))
        stale = self.client.post(edit_url, {**data, "first_name": "Stale"})
        self.assertIn("version", stale.context["form"].errors)

        self.student.refresh_from_db()
        self.assertEqual(self.student.get_full_name(), "Ada King")
        self.assertIsNone(self.student.correction_requested_at)
        self.assertFalse(self.student.manager)

    def test_corrections_exclude_staff_and_other_departments(self):
        outside_student = Account.objects.create_user(
            "law.student", department=self.other_dept
        )
        outside_course = Course.objects.create(
            code="OTHER", title="Elsewhere", department=self.other_dept
        )
        self.sign_in(self.manager, verified=True)
        directory = self.client.get(reverse("corrections"))

        targets = [
            ("account", acc.pk)
            for acc in (
                self.manager,
                self.teacher,
                self.examiner,
                self.it_admin,
                outside_student,
            )
        ] + [("course", outside_course.pk)]
        for kind, pk in targets:
            with self.subTest(kind=kind, pk=pk):
                url = reverse("correct_" + kind, args=[pk])
                self.assertNotContains(directory, url)
                self.assertEqual(self.client.get(url).status_code, 404)
                self.assertEqual(self.client.post(url, {"title": "Changed"}).status_code, 404)
                self.assertTrue(
                    Audit.objects.filter(
                        actor=self.manager.username,
                        record=f"{kind}/{pk}",
                        event=f"{kind}.correction_denied",
                        outcome="DENIED",
                    ).exists()
                )

    def test_withdrawal_and_reenrolment_preserve_history(self):
        self.sign_in(self.student)
        self.client.post(
            reverse("assignment", args=[self.task.pk]),
            {"document": SimpleUploadedFile("work.pdf", make_minimal_pdf())},
        )
        sub = Submission.objects.get(student=self.student)
        course_url = reverse("course", args=[self.section.pk])
        dl_url = reverse("work_file", args=[sub.pk])

        change = {
            "account": self.student.pk,
            "offering": self.section.pk,
            "role": Membership.STUDENT,
        }
        for action, expected in [("revoke", 404), ("grant", 200)]:
            self.sign_in(self.manager, verified=True)
            self.client.post(reverse("registry_membership"), {**change, "action": action})
            self.sign_in(self.student)
            self.assertEqual(self.client.get(course_url).status_code, expected)
            self.assertEqual(self.client.get(dl_url).status_code, expected)

        grants = Membership.objects.filter(account=self.student, offering=self.section)
        self.assertEqual(grants.count(), 2)
        self.assertIsNotNone(grants.get(status=Membership.WITHDRAWN).ended_at)
        self.assertTrue(Audit.objects.filter(event="membership.revoked").exists())
        self.assertTrue(Audit.objects.filter(event="membership.granted").exists())

    def test_bootstrap_creates_unprivileged_first_registry_account(self):
        Account.objects.filter(administrator=True).delete()
        call_command(
            "initialize_campus",
            "first.it",
            "Computing",
            registry_user="first.registry",
            stdout=StringIO(),
        )
        registry_acc = Account.objects.get(username="first.registry")
        self.assertFalse(registry_acc.manager)
        self.assertFalse(registry_acc.administrator)
        self.assertFalse(registry_acc.has_usable_password())

        admin = Account.objects.get(username="first.it")
        self.sign_in(admin, verified=True)
        self.assertRedirects(
            self.client.post(
                reverse("registry_staff"),
                {"account": registry_acc.pk, "privilege": "manager", "action": "grant"},
            ),
            reverse("registry"),
        )
        registry_acc.refresh_from_db()
        self.assertTrue(registry_acc.manager)
        self.assertEqual(registry_acc.role, Account.ROLE_APPROVER)

    def test_sanitised_audit_trail_records_key_events_without_secrets(self):
        secret_pw = "CampusShield-Audit-Secret-2026!"
        pdf_v1 = make_minimal_pdf("CONFIDENTIAL-SUBMISSION-BODY-V1")
        pdf_v2 = make_minimal_pdf("CONFIDENTIAL-SUBMISSION-BODY-V2")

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

        self.student.refresh_from_db()
        self.client.post(reverse("profile"))
        self.sign_in(self.student)
        task_url = reverse("assignment", args=[self.task.pk])
        self.client.post(task_url, {"document": SimpleUploadedFile("v1.pdf", pdf_v1)})
        sub = Submission.objects.get(student=self.student, assignment=self.task)
        self.sign_in(self.teacher, verified=True)
        self.client.post(
            reverse("mark", args=[sub.pk]),
            {
                "mark": 16,
                "feedback": "Good start.",
                "submission_document_id": sub.document_id,
            },
        )
        self.sign_in(self.student)
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(task_url, {"document": SimpleUploadedFile("v2.pdf", pdf_v2)})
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
            "submission.saved",
            "grade.saved",
            "grade.cleared_on_replacement",
            "upload.denied",
        ]:
            self.assertIn(required, names)

        for entry in events:
            blob = f"{entry.actor} {entry.event} {entry.record} {entry.details}"
            for forbidden in (
                secret_pw,
                "wrong-password-val",
                "CONFIDENTIAL-SUBMISSION-BODY",
                "/recovery/",
            ):
                self.assertNotIn(forbidden, blob)
