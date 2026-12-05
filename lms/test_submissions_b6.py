import hashlib
import subprocess
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import (
    Account,
    Assignment,
    Audit,
    Course,
    CourseModule,
    Department,
    Document,
    Grade,
    Membership,
    Offering,
    Submission,
)


class SubmissionAndStorageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Pilot department")
        cls.course = Course.objects.create(
            department=cls.dept, code="C-1", title="Database Design"
        )
        cls.section = Offering.objects.create(
            course=cls.course, section="Pilot section"
        )
        cls.module = CourseModule.objects.create(
            offering=cls.section,
            source_id=1,
            title="Module 1: Entities and Relationships",
        )
        cls.assignment = Assignment.objects.create(
            offering=cls.section,
            module=cls.module,
            title="Identify an entity",
            instructions="Submit a short PDF diagram.",
            maximum=20,
            deadline=timezone.now() + timedelta(hours=2),
        )
        cls.ada = Account.objects.create_user("student-1", department=cls.dept)
        cls.leo = Account.objects.create_user("student-2", department=cls.dept)
        cls.teacher = Account.objects.create_user("teacher-1", department=cls.dept)
        cls.approver = Account.objects.create_user(
            "approver-1", department=cls.dept, role=Account.ROLE_APPROVER, manager=True
        )
        cls.other_teacher = Account.objects.create_user(
            "teacher-2", department=cls.dept
        )
        cls.other_section = Offering.objects.create(
            course=cls.course, section="Other section"
        )
        Membership.objects.create(
            account=cls.ada, offering=cls.section, role=Membership.STUDENT
        )
        Membership.objects.create(
            account=cls.leo, offering=cls.section, role=Membership.STUDENT
        )
        Membership.objects.create(
            account=cls.teacher, offering=cls.section, role=Membership.TEACHER
        )
        Membership.objects.create(
            account=cls.other_teacher,
            offering=cls.other_section,
            role=Membership.TEACHER,
        )

    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.private = Path(root.name)
        self.enterContext(self.settings(PRIVATE_ROOT=self.private))
        self.scanner = self.enterContext(patch("lms.files.subprocess.run"))
        self.scanner.return_value.returncode = 0

    def sign_in(self, user, staff=False):
        self.client.force_login(
            user, backend="django.contrib.auth.backends.ModelBackend"
        )
        if staff:
            device, _ = TOTPDevice.objects.get_or_create(user=user, name="test")
            session = self.client.session
            session["otp_device_id"] = device.persistent_id
            session.save()

    def test_a9_a10_b6_module_submission_replacement_marking_and_storage_controls(self):
        task_url = reverse("assignment", args=[self.assignment.pk])
        pdf_v1 = b"%PDF-1.4\nAda Brooks submission v1\n%%EOF"
        pdf_v2 = b"%PDF-1.4\nAda Brooks submission v2 revised\n%%EOF"

        # A9: Ada submits v1 on the module assignment.
        self.sign_in(self.ada)
        resp = self.client.post(
            task_url, {"document": SimpleUploadedFile("ada_v1.pdf", pdf_v1)}
        )
        self.assertRedirects(resp, task_url)
        sub = Submission.objects.get(student=self.ada, assignment=self.assignment)
        v1_doc = sub.document
        self.assertEqual(v1_doc.sha256, hashlib.sha256(pdf_v1).hexdigest())
        self.assertEqual(v1_doc.file_type, "application/pdf")
        self.assertEqual(v1_doc.scan_status, Document.CLEAN)
        v1_path = self.private / v1_doc.location.hex
        self.assertTrue(v1_path.exists())

        # B6: Owner downloads exact bytes; peer receives 404.
        dl_url = reverse("work_file", args=[sub.pk])
        dl = self.client.get(dl_url)
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl["Content-Type"], "application/pdf")
        self.assertIn("attachment", dl["Content-Disposition"])
        self.assertEqual(b"".join(dl.streaming_content), pdf_v1)

        self.sign_in(self.leo)
        self.assertEqual(self.client.get(dl_url).status_code, 404)

        # B6: Rejected replacements (non-PDF, oversized, quota, scanner reject, scanner timeout) preserve v1.
        self.sign_in(self.ada)
        bad_type = self.client.post(
            task_url, {"document": SimpleUploadedFile("fake.pdf", b"not a pdf")}
        )
        self.assertContains(bad_type, "Choose a PDF")

        with patch("lms.files.MAX_FILE", len(pdf_v2) - 1):
            too_big = self.client.post(
                task_url, {"document": SimpleUploadedFile("big.pdf", pdf_v2)}
            )
            self.assertContains(too_big, "storage limit")

        with patch("lms.files.QUOTA", len(pdf_v2) - 1):
            over_quota = self.client.post(
                task_url, {"document": SimpleUploadedFile("quota.pdf", pdf_v2)}
            )
            self.assertContains(over_quota, "storage limit")

        self.scanner.return_value.returncode = 1
        rejected_scan = self.client.post(
            task_url, {"document": SimpleUploadedFile("infected.pdf", pdf_v2)}
        )
        self.assertContains(rejected_scan, "could not approve")

        self.scanner.side_effect = subprocess.TimeoutExpired(cmd="clamdscan", timeout=30)
        outage = self.client.post(
            task_url, {"document": SimpleUploadedFile("outage.pdf", pdf_v2)}
        )
        self.assertContains(outage, "scanning is unavailable")
        self.scanner.side_effect = None
        self.scanner.return_value.returncode = 0

        # Prior file and record survived all rejected replacements intact.
        sub.refresh_from_db()
        self.assertEqual(sub.document_id, v1_doc.pk)
        self.assertEqual(v1_path.read_bytes(), pdf_v1)
        self.assertEqual(Document.objects.count(), 1)

        # A10: Unassigned teacher cannot mark; assigned teacher marks within bounds; draft stays hidden.
        mark_url = reverse("mark", args=[sub.pk])
        self.sign_in(self.other_teacher, staff=True)
        self.assertEqual(self.client.get(mark_url).status_code, 404)

        self.sign_in(self.teacher, staff=True)
        too_high = self.client.post(
            mark_url,
            {"mark": 25, "feedback": "Over max", "version": sub.document_id},
        )
        self.assertContains(too_high, "exceeds the assignment maximum")
        self.assertFalse(Grade.objects.exists())

        self.assertRedirects(
            self.client.post(
                mark_url,
                {
                    "mark": 17,
                    "feedback": "Clear entity model.",
                    "version": sub.document_id,
                },
            ),
            task_url,
        )
        self.sign_in(self.ada)
        self.assertNotContains(self.client.get(task_url), "Clear entity model.")

        # Submit for approval -> Approver locks & publishes -> Ada sees it; Leo does not.
        self.sign_in(self.teacher, staff=True)
        self.assertRedirects(
            self.client.post(
                mark_url,
                {
                    "mark": 17,
                    "feedback": "Clear entity model.",
                    "submit_for_approval": "on",
                    "version": sub.document_id,
                },
            ),
            task_url,
        )
        grade = Grade.objects.get(submission=sub)
        self.assertEqual(grade.status, Grade.SUBMITTED)
        self.sign_in(self.approver, staff=True)
        approve_url = reverse("approve_grade", args=[grade.pk])
        self.client.post(approve_url, {"action": "approve_lock"})
        self.client.post(approve_url, {"action": "publish"})
        self.sign_in(self.ada)
        self.assertContains(self.client.get(task_url), "Clear entity model.")
        self.sign_in(self.leo)
        self.assertNotContains(self.client.get(task_url), "Clear entity model.")

        # A9 + A10: Valid replacement before deadline keeps one submission, removes v1, clears grade.
        self.sign_in(self.ada)
        with self.captureOnCommitCallbacks(execute=True):
            replaced = self.client.post(
                task_url, {"document": SimpleUploadedFile("ada_v2.pdf", pdf_v2)}
            )
        self.assertRedirects(replaced, task_url)
        sub.refresh_from_db()
        self.assertEqual(Submission.objects.count(), 1)
        self.assertEqual(Document.objects.count(), 1)
        self.assertFalse(v1_path.exists())
        self.assertFalse(Grade.objects.exists())
        self.assertEqual(sub.document.sha256, hashlib.sha256(pdf_v2).hexdigest())
        self.assertTrue(
            Audit.objects.filter(
                actor=self.ada.username,
                event="grade.cleared_on_replacement",
                record=f"submission/{sub.pk}",
            ).exists()
        )

        # A9: Late replacement fails and preserves v2.
        self.assignment.deadline = timezone.now() - timedelta(minutes=1)
        self.assignment.save(update_fields=["deadline"])
        late = self.client.post(
            task_url, {"document": SimpleUploadedFile("late.pdf", pdf_v1)}
        )
        self.assertEqual(late.status_code, 404)
        v2_path = self.private / sub.document.location.hex
        self.assertEqual(v2_path.read_bytes(), pdf_v2)

        # B6: Tampering with stored bytes fails SHA-256 verification on download and audits failure.
        v2_path.write_bytes(pdf_v2.replace(b"revised", b"altered"))
        self.assertEqual(self.client.get(dl_url).status_code, 404)
        self.assertTrue(
            Audit.objects.filter(
                actor=self.ada.username,
                event="document.verification_failed",
                record=f"document/{sub.document_id}",
            ).exists()
        )
