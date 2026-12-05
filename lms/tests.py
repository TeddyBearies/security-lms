from datetime import timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth.tokens import default_token_generator
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import CommandError, call_command
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from django_otp.plugins.otp_static.models import StaticDevice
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

    def test_dashboard_lists_active_sections_in_course_order(self):
        databases = Course.objects.create(department=self.unit, code="DB", title="Databases")
        morning = Offering.objects.create(course=databases, section="Morning")
        evening = Offering.objects.create(course=databases, section="Evening")
        for section in (morning, evening):
            Membership.objects.create(account=self.learner, offering=section, role=Membership.STUDENT)
        # A peer still takes Security after this student withdraws.
        self.learner.membership_set.filter(offering=self.section).update(
            status=Membership.WITHDRAWN, ended_at=timezone.now()
        )
        self.sign_in(self.learner)
        page = self.client.get(reverse("home"))
        self.assertQuerySetEqual(page.context["offerings"], [evening, morning])
        for section in (evening, morning):
            link = reverse("course", args=[section.pk])
            self.assertContains(page, f'href="{link}"', count=1)
            self.assertContains(self.client.get(link), databases.title)
        withdrawn_link = reverse("course", args=[self.section.pk])
        self.assertNotContains(page, f'href="{withdrawn_link}"')
        self.assertEqual(self.client.get(withdrawn_link).status_code, 404)

    def test_dashboard_handles_mixed_roles_and_accounts_without_courses(self):
        other_course = Course.objects.create(department=self.other_unit, code="ENG", title="Design")
        Offering.objects.create(course=other_course, section="Autumn")
        managed_section = Offering.objects.create(course=self.section.course, section="Spring")
        # This Manager also studies in the department they manage.
        Membership.objects.create(account=self.manager, offering=self.section, role=Membership.STUDENT)
        self.sign_in(self.manager, verified=True)
        page = self.client.get(reverse("home"))
        link = reverse("course", args=[self.section.pk])
        self.assertContains(page, f'href="{link}"', count=1)
        self.assertContains(page, reverse("course", args=[managed_section.pk]))
        self.assertNotContains(page, other_course.title)
        self.sign_in(self.outsider)
        empty = self.client.get(reverse("home"))
        self.assertContains(empty, "No courses are assigned to your account yet.")
        self.assertNotContains(empty, f'href="{link}"')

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
        # Faculty cannot bypass the approver by posting published="on" directly.
        self.client.post(mark, {**payload, "published": "on", "submit_for_approval": "on"})
        grade = Grade.objects.get(submission=sub)
        self.assertEqual(grade.status, Grade.SUBMITTED)
        self.assertFalse(grade.published)
        self.sign_in(self.learner)
        self.assertNotContains(self.client.get(task_url), payload["feedback"])
        # Department approver locks and then publishes the grade.
        self.sign_in(self.manager, True)
        approve_url = reverse("approve_grade", args=[grade.pk])
        self.client.post(approve_url, {"action": "approve_lock"})
        self.client.post(approve_url, {"action": "publish"})
        self.sign_in(self.learner)
        self.assertContains(self.client.get(task_url), payload["feedback"])
        with self.captureOnCommitCallbacks(execute=True):
            self.submit()
        self.assertTrue(Audit.objects.filter(
            event="grade.cleared_on_replacement", actor=self.learner.username,
            record=f"submission/{sub.pk}",
        ).exists())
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

    def test_reviewers_only_receive_their_own_grade_after_publication(self):
        for student in (self.learner, self.peer):
            self.sign_in(student)
            self.submit()
            Grade.objects.create(
                submission=Submission.objects.get(student=student),
                marker=self.teacher,
                mark=16,
                feedback=f"Draft for {student.username}",
            )
        url = reverse("assignment", args=[self.task.pk])
        for role in (Membership.EXAMINER, Membership.TEACHER, "manager"):
            with self.subTest(role=role):
                if role == "manager":
                    self.learner.manager = True
                    self.learner.save()
                else:
                    grant = Membership.objects.create(
                        account=self.learner, offering=self.section, role=role
                    )
                self.sign_in(self.learner, True)
                page = self.client.get(url)
                self.assertNotContains(page, "Draft for learner")
                self.assertContains(page, "Draft for peer")
                own = next(
                    s for s in page.context["work"] if s.student_id == self.learner.pk
                )
                self.assertIsNone(own.visible_grade)
                self.assertEqual(
                    self.client.get(reverse("mark", args=[own.pk])).status_code, 404
                )
                if role != "manager":
                    grant.delete()
        Grade.objects.filter(submission__student=self.learner).update(published=True)
        self.assertContains(self.client.get(url), "Draft for learner")

    def test_academic_management_requires_a_department_manager(self):
        create_course = reverse("registry_courses")
        open_section = reverse("registry_offerings")
        external = Course.objects.create(
            code="ENG", title="Design", department=self.other_unit
        )
        self.sign_in(self.admin, True)
        self.assertNotContains(self.client.get(reverse("registry")), create_course)
        for url, payload in [
            (create_course, {"code": "IT", "title": "New course"}),
            (open_section, {"course": self.section.course_id, "section": "Winter"}),
        ]:
            self.assertEqual(self.client.get(url).status_code, 403)
            self.assertEqual(self.client.post(url, payload).status_code, 403)
        self.assertFalse(Course.objects.filter(code="IT").exists())
        self.assertEqual(Offering.objects.count(), 1)
        self.assertEqual(
            self.client.post(
                reverse("registry_staff"),
                {
                    "account": self.outsider.pk,
                    "privilege": "audit_reader",
                    "action": "grant",
                },
            ).status_code,
            302,
        )
        self.outsider.refresh_from_db()
        self.assertTrue(self.outsider.audit_reader)

        for combined in (False, True):
            with self.subTest(combined=combined):
                self.manager.administrator = combined
                self.manager.save()
                self.sign_in(self.manager, True)
                code = f"DEPT{int(combined)}"
                self.assertContains(self.client.get(reverse("registry")), create_course)
                self.assertEqual(
                    self.client.post(
                        create_course,
                        {
                            "code": code,
                            "title": "Networks",
                            "department": self.other_unit.pk,
                        },
                    ).status_code,
                    302,
                )
                course = Course.objects.get(code=code)
                self.assertEqual(course.department, self.unit)
                self.assertEqual(
                    self.client.post(
                        open_section,
                        {
                            "course": course.pk,
                            "section": "Winter",
                        },
                    ).status_code,
                    302,
                )
                denied = self.client.post(
                    open_section, {"course": external.pk, "section": "Winter"}
                )
                self.assertFormError(
                    denied.context["form"],
                    "course",
                    "Select a valid choice. That choice is not one of the available choices.",
                )
                self.assertFalse(external.offering_set.exists())

    def test_profile_request_and_verified_department_correction(self):
        self.sign_in(self.learner)
        profile = reverse("profile")
        edit = reverse("correct_account", args=[self.learner.pk])
        self.assertContains(self.client.get(profile), self.learner.username)
        self.assertNotContains(self.client.get(profile), self.peer.username)
        for _ in range(2):
            self.assertRedirects(
                self.client.post(profile, {"email": "ignored@example.edu", "manager": "on"}),
                profile,
            )
        self.learner.refresh_from_db()
        self.assertFalse(self.learner.manager)
        self.assertEqual(self.learner.email, "")
        self.assertIsNotNone(self.learner.correction_requested_at)
        self.assertEqual(Audit.objects.filter(event="profile.correction_requested").count(), 1)
        self.assertEqual(self.client.post(edit).status_code, 403)

        self.sign_in(self.manager, True)
        self.assertContains(self.client.get(reverse("corrections")), edit)
        data = {
            "version": self.client.get(edit).context["form"]["version"].value(),
            "first_name": "Ada", "last_name": "King", "email": "ada@example.edu",
            "manager": "on", "department": self.other_unit.pk, "username": "changed",
        }
        unverified = self.client.post(edit, data)
        self.assertIn("identity_verified", unverified.context["form"].errors)
        self.learner.refresh_from_db()
        self.assertIsNotNone(self.learner.correction_requested_at)
        self.assertEqual(self.learner.first_name, "")
        data["identity_verified"] = "on"
        self.assertRedirects(self.client.post(edit, data), reverse("corrections"))
        stale = self.client.post(edit, {**data, "first_name": "Stale"})
        self.assertIn("version", stale.context["form"].errors)
        self.learner.refresh_from_db()
        self.assertEqual(self.learner.get_full_name(), "Ada King")
        self.assertEqual(self.learner.email, "ada@example.edu")
        self.assertEqual(self.learner.username, "learner")
        self.assertEqual(self.learner.department, self.unit)
        self.assertFalse(self.learner.manager)
        self.assertIsNone(self.learner.correction_requested_at)
        events = Audit.objects.filter(actor=self.manager.username, record=f"account/{self.learner.pk}")
        self.assertEqual(events.filter(event="account.corrected").count(), 1)
        self.assertEqual(events.filter(event="profile.correction_closed").count(), 1)
        self.sign_in(self.learner)
        self.assertContains(self.client.get(profile), "ada@example.edu")

    def test_corrections_exclude_staff_and_other_departments_even_for_combined_roles(self):
        self.outsider.department = self.other_unit
        self.outsider.save(update_fields=["department"])
        self.manager.administrator = True
        self.manager.save(update_fields=["administrator"])
        course = Course.objects.create(code="OTHER", title="Elsewhere", department=self.other_unit)
        self.sign_in(self.manager, True)
        directory = self.client.get(reverse("corrections"))
        targets = [("account", account.pk) for account in (
            self.manager, self.teacher, self.observer, self.admin, self.outsider
        )] + [("course", course.pk)]
        for kind, pk in targets:
            with self.subTest(kind=kind, pk=pk):
                url = reverse("correct_" + kind, args=[pk])
                self.assertNotContains(directory, url)
                self.assertEqual(self.client.get(url).status_code, 404)
                self.assertEqual(self.client.post(url, {"title": "Changed"}).status_code, 404)
                self.assertTrue(Audit.objects.filter(
                    actor=self.manager.username, record=f"{kind}/{pk}",
                    event=f"{kind}.correction_denied",
                ).exists())
        self.sign_in(self.admin, True)
        self.assertEqual(self.client.get(reverse("corrections")).status_code, 403)
        self.assertEqual(self.client.post(reverse("profile")).status_code, 403)
        self.assertEqual(self.client.post(reverse("correct_course", args=[self.section.course_id])).status_code, 403)

    def test_read_only_grants_do_not_extend_registry_or_assessment_access(self):
        summary = self.peer
        summary.membership_set.all().delete()
        Membership.objects.create(account=summary, offering=self.section, role=Membership.SUMMARY)
        self.admin.administrator = False
        self.admin.audit_reader = True
        self.admin.save(update_fields=["administrator", "audit_reader"])
        for person, course_status, assignment_status, audit_status in [
            (self.outsider, 404, 404, 403),
            (self.observer, 200, 200, 403),
            (summary, 200, 404, 403),
            (self.admin, 404, 404, 200),
        ]:
            with self.subTest(account=person.username):
                self.sign_in(person, True)
                self.assertContains(self.client.get(reverse("profile")), person.username)
                self.assertEqual(self.client.get(reverse("course", args=[self.section.pk])).status_code, course_status)
                self.assertEqual(self.client.get(reverse("assignment", args=[self.task.pk])).status_code, assignment_status)
                self.assertEqual(self.client.get(reverse("audit")).status_code, audit_status)
                self.assertEqual(self.client.get(reverse("corrections")).status_code, 403)

    def test_correcting_a_record_requires_csrf(self):
        self.client = Client(enforce_csrf_checks=True)
        self.sign_in(self.manager, True)
        url = reverse("correct_account", args=[self.learner.pk])
        version = self.client.get(url).context["form"]["version"].value()
        response = self.client.post(url, {
            "version": version, "identity_verified": "on", "first_name": "Unexpected"
        })
        self.assertEqual(response.status_code, 403)
        self.learner.refresh_from_db()
        self.assertEqual(self.learner.first_name, "")

    def test_course_correction_requires_mfa_and_preserves_enrolments(self):
        self.sign_in(self.manager)
        url = reverse("correct_course", args=[self.section.course_id])
        self.assertEqual(self.client.get(url).status_code, 302)
        self.sign_in(self.manager, True)
        course = self.section.course
        grant_count = self.section.membership_set.count()
        data = {"code": course.code, "title": "Applied Security", "description": "New outline",
                "department": self.other_unit.pk,
                "version": self.client.get(url).context["form"]["version"].value()}
        self.assertRedirects(self.client.post(url, data), reverse("corrections"))
        self.assertIn("version", self.client.post(url, data).context["form"].errors)
        course.refresh_from_db()
        self.assertEqual(course.department, self.unit)
        self.assertEqual(course.title, "Applied Security")
        self.assertEqual(self.section.membership_set.count(), grant_count)
        self.assertTrue(Audit.objects.filter(actor=self.manager.username, event="course.corrected",
                                             record=f"course/{course.pk}").exists())
        self.sign_in(self.learner)
        self.assertContains(self.client.get(reverse("course", args=[self.section.pk])), "New outline")

    def test_withdrawal_and_reenrolment_preserve_work_and_access_history(self):
        self.sign_in(self.learner)
        self.assertEqual(self.submit().status_code, 302)
        submission = Submission.objects.get(student=self.learner)
        self.assertEqual(submission.document.scan_status, Document.CLEAN)
        self.assertEqual(submission.document.file_type, "application/pdf")
        self.section.course.description = "Secure coursework"
        self.section.course.save()
        course = reverse("course", args=[self.section.pk])
        download = reverse("work_file", args=[submission.pk])
        self.assertContains(self.client.get(course), "Secure coursework")
        change = {"account": self.learner.pk, "offering": self.section.pk, "role": "student"}
        for action, expected in [("revoke", 404), ("grant", 200)]:
            self.sign_in(self.manager, True)
            for _ in range(2):
                response = self.client.post(reverse("registry_membership"), {**change, "action": action})
                self.assertEqual(response.status_code, 302)
            self.sign_in(self.learner)
            self.assertEqual(self.client.get(course).status_code, expected)
            self.assertEqual(self.client.get(download).status_code, expected)
        grants = Membership.objects.filter(account=self.learner, offering=self.section)
        self.assertEqual(grants.count(), 2)
        self.assertIsNotNone(grants.get(status=Membership.WITHDRAWN).ended_at)
        self.assertIsNotNone(grants.get(status=Membership.ACTIVE).started_at)
        self.assertEqual(Submission.objects.get(student=self.learner).pk, submission.pk)

    def test_revoking_teaching_preserves_only_the_independent_read_grant(self):
        Membership.objects.create(
            account=self.teacher, offering=self.section, role=Membership.SUMMARY
        )
        self.sign_in(self.manager, True)
        self.assertEqual(
            self.client.post(
                reverse("registry_membership"),
                {
                    "account": self.teacher.pk,
                    "offering": self.section.pk,
                    "role": Membership.TEACHER,
                    "action": "revoke",
                },
            ).status_code,
            302,
        )
        self.sign_in(self.teacher, True)
        self.assertContains(
            self.client.get(reverse("course", args=[self.section.pk])), "2 enrolled"
        )
        self.assertEqual(
            self.client.get(reverse("assignment", args=[self.task.pk])).status_code, 404
        )
        self.assertEqual(
            self.client.post(
                reverse("content_add", args=[self.section.pk]),
                {
                    "kind": "material",
                    "title": "New",
                    "body": "Course material",
                },
            ).status_code,
            404,
        )
        self.assertFalse(Content.objects.exists())

    def test_teacher_edits_assignment_with_marked_work(self):
        self.sign_in(self.learner)
        self.submit()
        work = Submission.objects.get()
        original_file = work.document_id
        grade = Grade.objects.create(submission=work, marker=self.teacher, mark=17)
        url = reverse("assignment_edit", args=[self.task.pk])
        self.sign_in(self.teacher, True)
        self.assertContains(self.client.get(reverse("assignment", args=[self.task.pk])), url)
        changes = {
            "title": "Review and reflection", "instructions": "Explain your findings.",
            "maximum": 18, "deadline": self.task.deadline + timedelta(days=1),
        }
        too_low = self.client.post(url, {**changes, "maximum": 16})
        self.assertContains(too_low, "An existing mark is higher")
        too_early = self.client.post(url, {**changes, "deadline": work.updated - timedelta(minutes=1)})
        self.assertContains(too_early, "A submission was already received")
        self.task.refresh_from_db()
        self.assertEqual(self.task.title, "Review")
        self.assertRedirects(self.client.post(url, changes), reverse("assignment", args=[self.task.pk]))
        self.task.refresh_from_db()
        work.refresh_from_db()
        grade.refresh_from_db()
        self.assertEqual(self.task.maximum, 18)
        self.assertEqual(self.task.deadline, changes["deadline"])
        self.assertEqual(work.document_id, original_file)
        self.assertEqual(grade.mark, 17)
        self.assertTrue(Audit.objects.filter(event="assignment.updated", actor="teacher").exists())

    def test_teacher_material_replacement_preserves_original_until_approved(self):
        self.sign_in(self.teacher, True)
        fields = {"kind": "material", "title": "Reading", "body": "Read chapter one.", "published": "on"}
        original = b"%PDF-1.4\noriginal reading\n%%EOF"
        updated = b"%PDF-1.4\nrevised reading\n%%EOF"
        self.client.post(reverse("content_add", args=[self.section.pk]), {
            **fields, "attachment": SimpleUploadedFile("reading.pdf", original),
        })
        item = Content.objects.get()
        url = reverse("content_edit", args=[item.pk])
        old_path = self.private / item.document.location.hex
        self.client.post(url, {**fields, "body": "Read both chapters."})
        self.scanner.return_value.returncode = 1
        rejected = self.client.post(url, {
            **fields, "attachment": SimpleUploadedFile("revision.pdf", updated),
        })
        self.assertContains(rejected, "could not approve")
        item.refresh_from_db()
        self.assertEqual(item.body, "Read both chapters.")
        self.assertEqual(old_path.read_bytes(), original)
        self.assertEqual(Document.objects.count(), 1)
        self.scanner.return_value.returncode = 0
        with self.captureOnCommitCallbacks(execute=True):
            saved = self.client.post(url, {
                **fields, "attachment": SimpleUploadedFile("revision.pdf", updated),
            })
        self.assertRedirects(saved, reverse("course", args=[self.section.pk]))
        self.assertFalse(old_path.exists())
        self.assertEqual(Document.objects.count(), 1)
        item.refresh_from_db()
        self.assertEqual(item.document.scan_status, Document.CLEAN)
        self.assertTrue(Audit.objects.filter(event="content.attachment_saved", record=f"content/{item.pk}").exists())
        self.sign_in(self.learner)
        download = self.client.get(reverse("material_file", args=[item.pk]))
        self.assertEqual(b"".join(download.streaming_content), updated)

    def test_course_edits_require_the_active_teacher_for_this_section(self):
        other_section = Offering.objects.create(course=self.section.course, section="B")
        Membership.objects.create(account=self.outsider, offering=other_section, role=Membership.TEACHER)
        item = Content.objects.create(offering=self.section, kind="material", title="Reading")
        for person in (self.outsider, self.manager, self.observer, self.learner):
            self.sign_in(person, True)
            for route, pk in [("assignment_edit", self.task.pk), ("content_edit", item.pk)]:
                with self.subTest(person=person.username, route=route):
                    url = reverse(route, args=[pk])
                    self.assertEqual(self.client.get(url).status_code, 404)
                    self.assertEqual(self.client.post(url, {"title": "Changed"}).status_code, 404)
        self.assertFalse(Audit.objects.filter(event="assignment.updated").exists())

    def test_teacher_replacement_respects_shared_files_and_owner_quota(self):
        self.sign_in(self.learner)
        self.submit()
        work = Submission.objects.get()
        item = Content.objects.create(offering=self.section, kind="material", document=work.document)
        url = reverse("content_edit", args=[item.pk])
        fields = {"kind": "material", "title": "Handout", "body": "Revised handout"}
        pdf = b"%PDF-1.4\nupdated\n%%EOF"
        self.sign_in(self.teacher, True)

        def replace():
            return self.client.post(url, {**fields, "attachment": SimpleUploadedFile("handout.pdf", pdf)})

        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(replace().status_code, 302)
        self.assertTrue((self.private / work.document.location.hex).exists())
        self.assertEqual(Document.objects.count(), 2)
        Membership.objects.create(account=self.outsider, offering=self.section, role=Membership.TEACHER)
        self.sign_in(self.outsider, True)
        with patch("lms.files.QUOTA", len(pdf) - 1):
            self.assertContains(replace(), "storage limit")
        self.sign_in(self.teacher, True)
        with patch("lms.files.QUOTA", len(pdf)):
            self.assertEqual(replace().status_code, 302)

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

    def test_recovery_requires_a_named_authorised_operator(self):
        command = "lms.management.commands.recovery_link"
        os_credentials = self.enterContext(patch(command + ".os"))
        os_credentials.getuid.return_value = os_credentials.geteuid.return_value = 501
        os_credentials.getgid.return_value = 20
        os_credentials.getgroups.return_value = [20]
        self.enterContext(patch(command + ".grp.getgrnam")).return_value.gr_gid = 81
        self.enterContext(
            patch(command + ".pwd.getpwuid")
        ).return_value.pw_name = "named.operator"
        output = StringIO()
        with self.assertRaises(CommandError):
            call_command("recovery_link", self.teacher.username, stdout=output)
        self.assertEqual(output.getvalue(), "")
        self.assertFalse(Audit.objects.filter(event="recovery.issued").exists())
        os_credentials.getgroups.return_value = [20, 81]
        TOTPDevice.objects.create(user=self.teacher, name="registered")
        with self.captureOnCommitCallbacks(execute=True):
            call_command("recovery_link", self.teacher.username, stdout=output)
        url = output.getvalue().strip()
        self.assertTrue(url.startswith("/recovery/"))
        self.assertTrue(TOTPDevice.objects.filter(user=self.teacher).exists())
        event = Audit.objects.get(event="recovery.issued")
        self.assertEqual(
            (event.actor, event.record),
            ("named.operator", f"account/{self.teacher.pk}"),
        )
        token = url.rstrip("/").rsplit("/", 1)[1]
        with patch.object(
            default_token_generator,
            "_now",
            return_value=default_token_generator._now() + timedelta(minutes=16),
        ):
            self.assertFalse(default_token_generator.check_token(self.teacher, token))

    def test_lost_authenticator_recovery_invalidates_the_previous_session_and_factors(
        self,
    ):
        self.sign_in(self.teacher, True)
        StaticDevice.objects.create(user=self.teacher, name="backup codes")
        earlier_link = default_token_generator.make_token(self.teacher)
        output = StringIO()
        with (
            patch(
                "lms.management.commands.recovery_link.authenticated_operator",
                return_value="named.operator",
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command(
                "recovery_link",
                self.teacher.username,
                lost_authenticator=True,
                stdout=output,
            )
        self.teacher.refresh_from_db()
        self.assertFalse(
            default_token_generator.check_token(self.teacher, earlier_link)
        )
        self.assertNotIn("_auth_user_id", self.client.get("/").wsgi_request.session)
        self.assertFalse(TOTPDevice.objects.filter(user=self.teacher).exists())
        self.assertFalse(StaticDevice.objects.filter(user=self.teacher).exists())
        self.assertTrue(
            Audit.objects.filter(
                actor="named.operator",
                event="recovery.factors_revoked",
                record=f"account/{self.teacher.pk}",
            ).exists()
        )
        url = output.getvalue().strip()
        form_url = self.client.get(url).url
        password = "Recovered fictional staff password for this test"
        self.assertEqual(
            self.client.post(
                form_url, {"new_password1": password, "new_password2": password}
            ).status_code,
            302,
        )
        self.teacher.refresh_from_db()
        self.assertFalse(
            default_token_generator.check_token(
                self.teacher, url.rstrip("/").rsplit("/", 1)[1]
            )
        )
        self.assertTrue(
            self.client.login(
                username=self.teacher.username,
                password=password,
                request=self.client.get("/").wsgi_request,
            )
        )
        self.assertRedirects(
            self.client.get("/"),
            reverse("two_factor:setup"),
            fetch_redirect_response=False,
        )

    def test_student_sign_in_returns_to_the_requested_course(self):
        self.client = Client(enforce_csrf_checks=True)
        course = reverse("course", args=[self.section.pk])
        login = self.client.get(course).url
        page = self.client.get(login)
        self.assertContains(page, "Your username is your university code.")
        password = "Student password for this test"
        self.learner.set_password(password)
        self.learner.save()
        fields = {
            "login_view-current_step": "auth",
            "auth-username": self.learner.username,
            "auth-password": password,
        }
        self.assertEqual(self.client.post(login, fields).status_code, 403)
        fields["csrfmiddlewaretoken"] = self.client.cookies["csrftoken"].value
        invalid = self.client.post(login, {**fields, "auth-password": "mistyped"})
        error = invalid.context["wizard"]["form"].non_field_errors()[0]
        self.assertContains(invalid, error)
        self.assertRedirects(self.client.post(login, fields), course)

    def test_sign_in_offers_a_saved_backup_code(self):
        password = "Teacher password for this test"
        self.teacher.set_password(password)
        self.teacher.save()
        TOTPDevice.objects.create(user=self.teacher, name="default")
        backup = StaticDevice.objects.create(user=self.teacher, name="backup codes")
        code = backup.token_set.create(token="samplecode")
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
        self.assertContains(challenge, "Use a backup code")
        page = self.client.post(
            url, {"login_view-current_step": "token", "wizard_goto_step": "backup"}
        )
        self.assertContains(page, 'name="backup-otp_token"')
        self.assertNotIn("_auth_user_id", self.client.session)
        success = self.client.post(
            url, {"login_view-current_step": "backup", "backup-otp_token": code.token}
        )
        self.assertRedirects(success, reverse("home"))
        self.assertFalse(backup.token_set.exists())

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
        self.assertContains(challenge, "Check your authenticator")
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
