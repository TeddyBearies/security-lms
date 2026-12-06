"""Tests for dashboards, course modules, materials, content publication, and rosters."""

from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from lms.models import (
    Account,
    Assignment,
    Audit,
    Content,
    Course,
    CourseModule,
    Department,
    Document,
    Membership,
    Offering,
    Submission,
)

from .helpers import LMSTestCase, make_minimal_pdf


class CourseAndModuleTests(LMSTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.unit = Department.objects.create(name="Computing")
        cls.other_unit = Department.objects.create(name="Engineering")
        cls.course = Course.objects.create(
            department=cls.unit, code="D1", title="Database Design"
        )
        cls.section = Offering.objects.create(course=cls.course, section="Autumn / A")
        cls.other_section = Offering.objects.create(course=cls.course, section="Spring / B")
        cls.learner = Account.objects.create_user("learner", department=cls.unit)
        cls.teacher = Account.objects.create_user("teacher", department=cls.unit)
        cls.outsider = Account.objects.create_user("outsider", department=cls.unit)
        cls.manager = Account.objects.create_user(
            "manager", department=cls.unit, manager=True
        )
        Membership.objects.create(
            account=cls.learner, offering=cls.section, role=Membership.STUDENT
        )
        Membership.objects.create(
            account=cls.teacher, offering=cls.section, role=Membership.TEACHER
        )

    def test_dashboard_lists_active_sections_and_hides_withdrawn_ones(self):
        databases = Course.objects.create(
            department=self.unit, code="DB", title="Applied Databases"
        )
        morning = Offering.objects.create(course=databases, section="Morning")
        evening = Offering.objects.create(course=databases, section="Evening")
        for sec in (morning, evening):
            Membership.objects.create(
                account=self.learner, offering=sec, role=Membership.STUDENT
            )
        self.learner.membership_set.filter(offering=self.section).update(
            status=Membership.WITHDRAWN, ended_at=timezone.now()
        )

        self.sign_in(self.learner)
        page = self.client.get(reverse("home"))
        self.assertQuerySetEqual(page.context["offerings"], [evening, morning])
        withdrawn_link = reverse("course", args=[self.section.pk])
        self.assertNotContains(page, f'href="{withdrawn_link}"')
        self.assertEqual(self.client.get(withdrawn_link).status_code, 404)

    def test_dashboard_handles_mixed_roles_and_empty_accounts(self):
        other_course = Course.objects.create(
            department=self.other_unit, code="ENG", title="Thermodynamics"
        )
        Offering.objects.create(course=other_course, section="Autumn")
        managed_section = Offering.objects.create(course=self.course, section="Winter")
        Membership.objects.create(
            account=self.manager, offering=self.section, role=Membership.STUDENT
        )

        self.sign_in(self.manager, verified=True)
        page = self.client.get(reverse("home"))
        self.assertContains(page, reverse("course", args=[self.section.pk]), count=1)
        self.assertContains(page, reverse("course", args=[managed_section.pk]))
        self.assertNotContains(page, other_course.title)

        self.sign_in(self.outsider)
        empty = self.client.get(reverse("home"))
        self.assertContains(empty, "No courses are assigned to your account yet.")

    def test_draft_module_content_stays_hidden_until_teacher_publishes(self):
        module = CourseModule.objects.create(
            offering=self.section, source_id=1, title="Relational models"
        )
        lesson = Content.objects.create(
            offering=self.section,
            module=module,
            kind="material",
            title="Keys",
            body="One key per row.",
            published=False,
        )
        Content.objects.create(
            offering=self.section,
            module=module,
            kind="material",
            title="Reference",
            external_url="https://example.org/reference",
            published=False,
        )

        self.sign_in(self.learner)
        url = reverse("course", args=[self.section.pk])
        self.assertNotContains(self.client.get(url), "Relational models")

        self.sign_in(self.teacher, verified=True)
        response = self.client.post(
            reverse("content_edit", args=[lesson.pk]),
            {
                "module": lesson.module_id,
                "kind": "material",
                "title": "Reviewed keys",
                "body": lesson.body,
                "published": "on",
            },
        )
        self.assertRedirects(response, url)

        self.sign_in(self.learner)
        page = self.client.get(url)
        self.assertTemplateUsed(page, "courses/module_card.html")
        self.assertContains(page, "Reviewed keys")
        self.assertNotContains(page, "https://example.org/reference")

    def test_teacher_cannot_attach_module_from_another_section(self):
        other_module = CourseModule.objects.create(
            offering=self.other_section, source_id=1, title="Other"
        )
        self.sign_in(self.teacher, verified=True)
        for route, data in [
            (
                "assignment_add",
                {
                    "instructions": "Explain a key",
                    "deadline": "2027-01-01T18:00",
                    "maximum": 10,
                },
            ),
            ("content_add", {"kind": "announcement", "body": "Reminder"}),
        ]:
            url = reverse(route, args=[self.section.pk])
            self.assertNotContains(self.client.get(url), ">Other<")
            response = self.client.post(
                url, {**data, "module": other_module.pk, "title": "Keys"}
            )
            self.assertIn("module", response.context["form"].errors)
        self.assertFalse(Assignment.objects.exists())
        self.assertFalse(Content.objects.exists())

    def test_content_publication_escapes_html(self):
        self.sign_in(self.teacher, verified=True)
        form = {"kind": "announcement", "title": "Deadline", "body": "<b>Tomorrow</b>"}
        self.client.post(reverse("content_add", args=[self.section.pk]), form)
        item = Content.objects.get()

        self.sign_in(self.learner)
        url = reverse("course", args=[self.section.pk])
        self.assertNotContains(self.client.get(url), "Tomorrow")

        self.sign_in(self.teacher, verified=True)
        self.client.post(
            reverse("content_edit", args=[item.pk]), {**form, "published": True}
        )
        self.sign_in(self.learner)
        self.assertContains(self.client.get(url), "&lt;b&gt;Tomorrow&lt;/b&gt;")

    def test_material_replacement_keeps_original_until_scan_passes(self):
        self.sign_in(self.teacher, verified=True)
        fields = {
            "kind": "material",
            "title": "Reading",
            "body": "Read chapter one.",
            "published": "on",
        }
        original = make_minimal_pdf("original")
        updated = make_minimal_pdf("revised")
        self.client.post(
            reverse("content_add", args=[self.section.pk]),
            {**fields, "attachment": SimpleUploadedFile("reading.pdf", original)},
        )
        item = Content.objects.get()
        url = reverse("content_edit", args=[item.pk])
        old_path = self.private / item.document.location.hex

        # Edit form help text matches the 10 MB multi-format upload limit.
        edit_page = self.client.get(url)
        self.assertContains(edit_page, "PDF, DOCX, or ZIP (up to 10 MB)")

        # Failed scan preserves the existing attachment intact.
        self.scanner.return_value.returncode = 1
        rejected = self.client.post(
            url, {**fields, "attachment": SimpleUploadedFile("revision.pdf", updated)}
        )
        self.assertContains(rejected, "could not approve")
        self.assertEqual(old_path.read_bytes(), original)

        # Clean replacement swaps the file and removes old bytes after commit.
        self.scanner.return_value.returncode = 0
        with self.captureOnCommitCallbacks(execute=True):
            saved = self.client.post(
                url, {**fields, "attachment": SimpleUploadedFile("revision.pdf", updated)}
            )
        self.assertRedirects(saved, reverse("course", args=[self.section.pk]))
        self.assertFalse(old_path.exists())
        self.assertEqual(Document.objects.count(), 1)
        self.assertTrue(
            Audit.objects.filter(
                event="content.attachment_saved", record=f"content/{item.pk}"
            ).exists()
        )
        self.sign_in(self.learner)
        download = self.client.get(reverse("material_file", args=[item.pk]))
        self.assertEqual(b"".join(download.streaming_content), updated)

    def test_material_replacement_respects_shared_files_and_owner_quota(self):
        task = Assignment.objects.create(
            offering=self.section,
            title="Handout Task",
            instructions="Submit PDF.",
            maximum=10,
            deadline=timezone.now() + timezone.timedelta(hours=2),
        )
        self.sign_in(self.learner)
        self.client.post(
            reverse("assignment", args=[task.pk]),
            {"document": SimpleUploadedFile("work.pdf", make_minimal_pdf("shared"))},
        )
        work = Submission.objects.get()
        item = Content.objects.create(
            offering=self.section, kind="material", document=work.document
        )
        url = reverse("content_edit", args=[item.pk])
        fields = {"kind": "material", "title": "Handout", "body": "Revised handout"}
        pdf = make_minimal_pdf("updated")

        self.sign_in(self.teacher, verified=True)
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post(
                url, {**fields, "attachment": SimpleUploadedFile("handout.pdf", pdf)}
            )
        self.assertEqual(resp.status_code, 302)
        # Shared document referenced by a student submission must remain on disk.
        self.assertTrue((self.private / work.document.location.hex).exists())
        self.assertEqual(Document.objects.count(), 2)

        Membership.objects.create(
            account=self.outsider, offering=self.section, role=Membership.TEACHER
        )
        self.sign_in(self.outsider, verified=True)
        with patch("lms.security.uploads.QUOTA", len(pdf) - 1):
            over = self.client.post(
                url, {**fields, "attachment": SimpleUploadedFile("handout.pdf", pdf)}
            )
            self.assertContains(over, "storage limit")

    def test_roster_view_shows_enrolled_students_for_teachers_and_managers(self):
        roster_url = reverse("roster", args=[self.section.pk])
        self.sign_in(self.learner)
        self.assertEqual(self.client.get(roster_url).status_code, 403)

        self.sign_in(self.teacher, verified=True)
        page = self.client.get(roster_url)
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, self.learner.username)
        self.assertNotContains(page, "Enroll a Student")
