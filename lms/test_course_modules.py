from io import StringIO

from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import (
    Account, Assignment, Content, Course, CourseModule, Department,
    Membership, Offering,
)


class ModuleJourneyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        dept = Department.objects.create(name="Computing")
        course = Course.objects.create(department=dept, code="D1", title="Design")
        cls.section = Offering.objects.create(course=course, section="A")
        cls.other = Offering.objects.create(course=course, section="B")
        cls.learner = Account.objects.create_user("learner", department=dept)
        cls.teacher = Account.objects.create_user("teacher", department=dept)
        Membership.objects.create(account=cls.learner, offering=cls.section, role="student")
        Membership.objects.create(account=cls.teacher, offering=cls.section, role="teacher")

    def sign_in(self, account, staff=False):
        self.client.force_login(account, backend="django.contrib.auth.backends.ModelBackend")
        if staff:
            device, _ = TOTPDevice.objects.get_or_create(user=account, name="test")
            session = self.client.session
            session["otp_device_id"] = device.persistent_id
            session.save()

    def test_module_draft_content_is_reviewed_by_teacher_before_learner_sees_it(self):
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
        self.sign_in(self.teacher, staff=True)
        response = self.client.post(reverse("content_edit", args=[lesson.pk]), {
            "module": lesson.module_id, "kind": "material", "title": "Reviewed keys",
            "body": lesson.body, "published": "on",
        })
        self.assertRedirects(response, url)
        self.sign_in(self.learner)
        page = self.client.get(url)
        self.assertTemplateUsed(page, "student/module_card.html")
        self.assertContains(page, "Reviewed keys")
        self.assertNotContains(page, "https://example.org/reference")

    def test_teacher_cannot_attach_another_sections_module(self):
        other_module = CourseModule.objects.create(offering=self.other, source_id=1, title="Other")
        self.sign_in(self.teacher, staff=True)
        for route, data in [
            ("assignment_add", {"instructions": "Explain a key", "deadline": "2027-01-01T18:00", "maximum": 10}),
            ("content_add", {"kind": "announcement", "body": "Reminder"}),
        ]:
            url = reverse(route, args=[self.section.pk])
            self.assertNotContains(self.client.get(url), ">Other<")
            response = self.client.post(url, {**data, "module": other_module.pk, "title": "Keys"})
            self.assertIn("module", response.context["form"].errors)
        self.assertFalse(Assignment.objects.exists())
        self.assertFalse(Content.objects.exists())

    def test_it_can_assign_read_access_without_owning_academic_grants(self):
        user = Account.objects.create_user("it", administrator=True)
        self.sign_in(user, staff=True)
        data = {"account": self.learner.pk, "offering": self.section.pk, "role": "teacher", "action": "grant"}
        self.assertEqual(self.client.post(reverse("registry_membership"), data).status_code, 403)
        url = reverse("registry_read_only")
        self.assertIn("role", self.client.post(url, data).context["form"].errors)
        self.assertRedirects(self.client.post(url, {**data, "role": "examiner"}), reverse("registry"))
        self.assertFalse(Membership.objects.filter(account=self.learner, role="teacher").exists())

    def test_visitor_cannot_register_or_open_the_managed_form(self):
        self.assertTemplateUsed(self.client.get("/"), "public/home.html")
        self.assertNotContains(self.client.get("/"), "/register")
        count = Account.objects.count()
        for url in ("/register", "/register/"):
            self.assertEqual(self.client.post(url, {"username": "new"}).status_code, 404)
        response = self.client.post(reverse("registry_accounts"), {"username": "new"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Account.objects.count(), count)

    def test_first_registry_account_needs_a_separate_grant(self):
        call_command("initialize_campus", "first.it", "Computing", registry_user="registry",
                     stdout=StringIO())
        account = Account.objects.get(username="registry")
        self.assertFalse(account.manager)
        self.assertFalse(account.administrator)
        self.assertFalse(account.has_usable_password())
        admin = Account.objects.get(username="first.it")
        self.sign_in(admin, staff=True)
        response = self.client.post(reverse("registry_staff"), {
            "account": account.pk, "privilege": "manager", "action": "grant",
        })
        self.assertRedirects(response, reverse("registry"))
        account.refresh_from_db()
        self.assertTrue(account.manager)
