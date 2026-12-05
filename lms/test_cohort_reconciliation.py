import json
from datetime import timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import (
    Account,
    Assignment,
    Content,
    Course,
    CourseModule,
    Grade,
    ImportedEnrolment,
    Membership,
    Offering,
    Submission,
)


SAMPLE_COHORT = {
    "admins": [
        {
            "AdminID": 1,
            "FName": "Alex",
            "LName": "Morgan",
            "Email": "admin@example.test",
            "JoinDate": "2025-08-01T00:00:00",
        }
    ],
    "instructors": [
        {
            "InstructorID": 1,
            "FName": "Sam",
            "LName": "Lee",
            "Email": "instructor@example.test",
            "Expertise": "Computing",
            "HireDate": "2025-08-01",
        }
    ],
    "students": [
        {
            "StudentID": 1,
            "FName": "Ada",
            "LName": "Brooks",
            "Email": "student@example.test",
            "JoinDate": "2025-09-01T00:00:00",
        },
        {
            "StudentID": 2,
            "FName": "Leo",
            "LName": "Reed",
            "Email": "leo@example.test",
            "JoinDate": "2025-09-01T00:00:00",
        },
    ],
    "courses": [
        {
            "CourseID": 1,
            "Title": "Database Design",
            "Description": "Model a relational database.",
            "StartDate": "2025-09-01",
            "EndDate": "2025-12-15",
            "InstructorID": 1,
        },
        {
            "CourseID": 2,
            "Title": "Web Development",
            "Description": "Build accessible pages.",
            "StartDate": "2025-09-01",
            "EndDate": "2025-12-15",
            "InstructorID": 1,
        },
        {
            "CourseID": 3,
            "Title": "Introduction to Programming",
            "Description": "Practice problem solving.",
            "StartDate": "2025-09-01",
            "EndDate": "2025-12-15",
            "InstructorID": None,
        },
    ],
    "enrolments": [
        {
            "EnrollmentID": 1,
            "EnrollmentDate": "2025-09-01",
            "Status": "Enrolled",
            "Role": "Student",
            "StudentID": 1,
            "CourseID": 1,
        },
        {
            "EnrollmentID": 2,
            "EnrollmentDate": "2025-09-01",
            "Status": "Enrolled",
            "Role": "Student",
            "StudentID": 1,
            "CourseID": 2,
        },
    ],
    "modules": [
        {
            "ModuleID": 1,
            "CourseID": 1,
            "Title": "Module 1: Entities and Relationships",
            "Description": "Identify entities.",
            "InstructorID": None,
        },
        {
            "ModuleID": 2,
            "CourseID": 1,
            "Title": "Module 2: Working with SQL",
            "Description": "Read related tables.",
            "InstructorID": None,
        },
        {
            "ModuleID": 3,
            "CourseID": 2,
            "Title": "Module 1: Structuring a Page",
            "Description": "Use semantic HTML.",
            "InstructorID": None,
        },
    ],
    "contents": [
        {
            "Title": "Choosing a primary key",
            "ContentType": "Reading",
            "FilePath": "A primary key identifies one record.",
            "ModuleID": 1,
        },
        {
            "Title": "Relational database concepts",
            "ContentType": "Link",
            "FilePath": "https://www.postgresql.org/docs/current/tutorial-concepts.html",
            "ModuleID": 1,
        },
        {
            "Title": "Joining two tables",
            "ContentType": "Reading",
            "FilePath": "Match each enrollment using CourseID.",
            "ModuleID": 2,
        },
        {
            "Title": "Headings and landmarks",
            "ContentType": "Text",
            "FilePath": "Use a descriptive main heading.",
            "ModuleID": 3,
        },
    ],
    "assignments": [],
    "submissions": [],
    "grades": [],
}


class CohortReconciliationTests(TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.private = Path(root.name)
        self.enterContext(self.settings(PRIVATE_ROOT=self.private))
        self.scanner = self.enterContext(patch("lms.files.subprocess.run"))
        self.scanner.return_value.returncode = 0

    def _run_import(self, data):
        folder = self.enterContext(TemporaryDirectory())
        export = Path(folder) / "cohort.json"
        export.write_text(json.dumps(data))
        out = StringIO()
        call_command(
            "import_skillsphere_cohort",
            export,
            department="Computing",
            section="Autumn 2025 / A",
            stdout=out,
        )
        return json.loads(out.getvalue())

    def test_a11_full_cohort_reconciliation_idempotency_and_enrolment_to_feedback(self):
        first = self._run_import(SAMPLE_COHORT)

        # Counts reconcile and zero orphan links exist.
        self.assertEqual(first["destination_counts"]["accounts"], 4)
        self.assertEqual(first["destination_counts"]["courses"], 3)
        self.assertEqual(first["destination_counts"]["offerings"], 3)
        self.assertEqual(first["destination_counts"]["memberships_student"], 2)
        self.assertEqual(first["destination_counts"]["memberships_teacher"], 2)
        self.assertEqual(first["destination_counts"]["imported_enrolments"], 2)
        self.assertEqual(first["destination_counts"]["modules"], 3)
        self.assertEqual(first["destination_counts"]["contents"], 4)
        self.assertEqual(first["destination_counts"]["grades"], 0)
        self.assertTrue(all(v == 0 for v in first["orphan_checks"].values()))

        # Exceptions explicitly record unmatched owner / unassigned learner / missing department.
        joined_exc = "\n".join(first["exceptions"])
        self.assertIn("CourseID=3", joined_exc)
        self.assertIn("InstructorID is NULL", joined_exc)
        self.assertIn("StudentID=2", joined_exc)
        self.assertIn("AdminID=1", joined_exc)

        # All imported accounts start with unusable passwords and no invented teacher on C-3.
        for acc in Account.objects.all():
            self.assertFalse(acc.has_usable_password())
        c3_offering = Offering.objects.get(course__code="C-3")
        self.assertFalse(Membership.objects.filter(offering=c3_offering).exists())

        # Activate Ada, withdraw C-2, publish one item, then replay import: edits survive!
        ada = Account.objects.get(username="student-1")
        ada.set_password("CampusShield-Cohort-Ada-2026!")
        ada.save()
        c2_grant = Membership.objects.get(
            account=ada, offering__course__code="C-2", role=Membership.STUDENT
        )
        c2_grant.status = Membership.WITHDRAWN
        c2_grant.ended_at = timezone.now()
        c2_grant.save()
        reading = Content.objects.get(title="Choosing a primary key")
        reading.title = "Reviewed primary keys"
        reading.published = True
        reading.save()

        second = self._run_import(SAMPLE_COHORT)
        self.assertEqual(second["destination_counts"], first["destination_counts"])
        ada.refresh_from_db()
        self.assertTrue(ada.check_password("CampusShield-Cohort-Ada-2026!"))
        c2_grant.refresh_from_db()
        self.assertEqual(c2_grant.status, Membership.WITHDRAWN)
        reading.refresh_from_db()
        self.assertTrue(reading.published)
        self.assertEqual(reading.title, "Reviewed primary keys")
        self.assertFalse(Content.objects.filter(title="Choosing a primary key").exists())

        # Full enrolment-to-feedback journey on C-1 (Database Design).
        c1_offering = Offering.objects.get(course__code="C-1")
        module1 = CourseModule.objects.get(offering=c1_offering, source_id=1)
        teacher = Account.objects.get(username="instructor-1")
        self.client.force_login(
            teacher, backend="django.contrib.auth.backends.ModelBackend"
        )
        device = TOTPDevice.objects.create(user=teacher, name="test")
        session = self.client.session
        session["otp_device_id"] = device.persistent_id
        session.save()

        deadline = (timezone.now() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M")
        self.assertRedirects(
            self.client.post(
                reverse("assignment_add", args=[c1_offering.pk]),
                {
                    "module": module1.pk,
                    "title": "Entity Modelling Task",
                    "instructions": "Submit your ER diagram as PDF.",
                    "deadline": deadline,
                    "maximum": 20,
                },
            ),
            reverse("course", args=[c1_offering.pk]),
        )
        task = Assignment.objects.get(title="Entity Modelling Task")

        # Ada submits PDF.
        self.client.force_login(
            ada, backend="django.contrib.auth.backends.ModelBackend"
        )
        pdf = b"%PDF-1.4\nAda ER Diagram\n%%EOF"
        self.assertRedirects(
            self.client.post(
                reverse("assignment", args=[task.pk]),
                {"document": SimpleUploadedFile("er.pdf", pdf)},
            ),
            reverse("assignment", args=[task.pk]),
        )
        sub = Submission.objects.get(student=ada, assignment=task)

        # Teacher marks & publishes.
        self.client.force_login(
            teacher, backend="django.contrib.auth.backends.ModelBackend"
        )
        session = self.client.session
        session["otp_device_id"] = device.persistent_id
        session.save()
        self.assertRedirects(
            self.client.post(
                reverse("mark", args=[sub.pk]),
                {
                    "mark": 19,
                    "feedback": "Well-normalised schema.",
                    "published": "on",
                    "version": sub.document_id,
                },
            ),
            reverse("assignment", args=[task.pk]),
        )

        # Ada sees published mark; Leo (0 enrolments) receives 404.
        self.client.force_login(
            ada, backend="django.contrib.auth.backends.ModelBackend"
        )
        self.assertContains(
            self.client.get(reverse("assignment", args=[task.pk])),
            "Well-normalised schema.",
        )
        leo = Account.objects.get(username="student-2")
        self.client.force_login(
            leo, backend="django.contrib.auth.backends.ModelBackend"
        )
        self.assertEqual(
            self.client.get(reverse("course", args=[c1_offering.pk])).status_code, 404
        )
        self.assertEqual(
            self.client.get(reverse("assignment", args=[task.pk])).status_code, 404
        )
