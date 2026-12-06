"""Tests for coursework uploads, file validation, marking, and multi-stage grade approval."""

import hashlib
import subprocess
from datetime import timedelta
from unittest.mock import patch

from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from lms.security.uploads import store_upload
from lms.models import (
    Account,
    Assignment,
    Audit,
    Course,
    Department,
    Document,
    Grade,
    Membership,
    Offering,
    Submission,
)

from .helpers import LMSTestCase, make_minimal_pdf, make_valid_docx, make_zip


class SubmissionAndGradeTests(LMSTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Computer Science")
        cls.course = Course.objects.create(
            department=cls.dept, code="SEC101", title="Security of Systems"
        )
        cls.section = Offering.objects.create(course=cls.course, section="Fall 2026")
        cls.other_section = Offering.objects.create(course=cls.course, section="Spring 2026")
        cls.assignment = Assignment.objects.create(
            offering=cls.section,
            title="Coursework 1",
            instructions="Submit a PDF, DOCX, or ZIP.",
            maximum=100,
            deadline=timezone.now() + timedelta(days=2),
        )
        cls.student = Account.objects.create_user("student-1", department=cls.dept)
        cls.peer = Account.objects.create_user("student-2", department=cls.dept)
        cls.teacher = Account.objects.create_user("teacher-1", department=cls.dept)
        cls.other_teacher = Account.objects.create_user("teacher-2", department=cls.dept)
        cls.examiner = Account.objects.create_user("examiner-1", department=cls.dept)
        cls.manager = Account.objects.create_user(
            "manager-1", department=cls.dept, manager=True
        )
        cls.admin = Account.objects.create_user(
            "admin-1", department=cls.dept, administrator=True
        )
        for account, offering, role in [
            (cls.student, cls.section, Membership.STUDENT),
            (cls.peer, cls.section, Membership.STUDENT),
            (cls.teacher, cls.section, Membership.TEACHER),
            (cls.examiner, cls.section, Membership.EXAMINER),
            (cls.other_teacher, cls.other_section, Membership.TEACHER),
        ]:
            Membership.objects.create(account=account, offering=offering, role=role)

    def _upload(self, data=None, name="work.pdf"):
        payload = make_minimal_pdf() if data is None else data
        return self.client.post(
            reverse("assignment", args=[self.assignment.pk]),
            {"document": SimpleUploadedFile(name, payload)},
        )

    def test_upload_download_replacement_and_integrity_verification(self):
        task_url = reverse("assignment", args=[self.assignment.pk])
        pdf_v1 = make_minimal_pdf("v1")
        pdf_v2 = make_minimal_pdf("v2 revised")

        self.sign_in(self.student)
        self.assertRedirects(self._upload(pdf_v1, "v1.pdf"), task_url)
        sub = Submission.objects.get(student=self.student, assignment=self.assignment)
        v1_doc = sub.document
        v1_path = self.private / v1_doc.location.hex
        self.assertEqual(v1_doc.sha256, hashlib.sha256(pdf_v1).hexdigest())
        self.assertEqual(v1_doc.scan_status, Document.CLEAN)
        self.assertTrue(v1_path.exists())

        # Owner downloads exact bytes; classmate gets 404.
        dl_url = reverse("work_file", args=[sub.pk])
        dl = self.client.get(dl_url)
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(b"".join(dl.streaming_content), pdf_v1)

        self.sign_in(self.peer)
        self.assertEqual(self.client.get(dl_url).status_code, 404)

        # Rejected uploads preserve the original submission file.
        self.sign_in(self.student)
        self.assertContains(self._upload(b"not a pdf", "fake.pdf"), "Choose a PDF")
        with patch("lms.security.uploads.MAX_FILE", len(pdf_v2) - 1):
            self.assertContains(self._upload(pdf_v2, "big.pdf"), "storage limit")
        with patch("lms.security.uploads.QUOTA", len(pdf_v2) - 1):
            self.assertContains(self._upload(pdf_v2, "quota.pdf"), "storage limit")

        self.scanner.return_value.returncode = 1
        self.assertContains(self._upload(pdf_v2, "infected.pdf"), "could not approve")
        self.scanner.side_effect = subprocess.TimeoutExpired(cmd="clamdscan", timeout=30)
        self.assertContains(self._upload(pdf_v2, "timeout.pdf"), "scanning is unavailable")
        self.scanner.side_effect = None
        self.scanner.return_value.returncode = 0

        sub.refresh_from_db()
        self.assertEqual(sub.document_id, v1_doc.pk)
        self.assertEqual(v1_path.read_bytes(), pdf_v1)

        # Replacing a graded submission deletes the old file and clears the grade.
        Grade.objects.create(submission=sub, marker=self.teacher, mark=80, feedback="Draft")
        with self.captureOnCommitCallbacks(execute=True):
            self.assertRedirects(self._upload(pdf_v2, "v2.pdf"), task_url)
        sub.refresh_from_db()
        self.assertFalse(v1_path.exists())
        self.assertFalse(Grade.objects.exists())
        self.assertTrue(
            Audit.objects.filter(
                actor=self.student.username,
                event="grade.cleared_on_replacement",
                record=f"submission/{sub.pk}",
            ).exists()
        )

        # Tampering with stored bytes (even same length) fails SHA-256 verification.
        v2_path = self.private / sub.document.location.hex
        v2_path.write_bytes(pdf_v2.replace(b"revised", b"altered"))
        self.assertEqual(self.client.get(dl_url).status_code, 404)
        self.assertTrue(
            Audit.objects.filter(
                actor=self.student.username,
                event="document.verification_failed",
                record=f"document/{sub.document_id}",
            ).exists()
        )

        # Late uploads after the deadline are blocked.
        self.assignment.deadline = timezone.now() - timedelta(minutes=1)
        self.assignment.save(update_fields=["deadline"])
        self.assertEqual(self._upload(pdf_v1, "late.pdf").status_code, 404)

    def test_multiformat_upload_validation_blocks_spoofed_traversal_and_malware(self):
        docx_doc = store_upload(
            self.student,
            SimpleUploadedFile(
                "essay.docx",
                make_valid_docx(),
                content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
        )
        self.assertEqual(
            docx_doc.file_type,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )

        zip_doc = store_upload(
            self.student,
            SimpleUploadedFile("project.zip", make_zip({"src/main.py": "print('ok')"})),
        )
        self.assertEqual(zip_doc.file_type, "application/zip")

        with self.assertRaises(ValidationError):
            store_upload(
                self.student, SimpleUploadedFile("fake.docx", make_zip({"hello.txt": "hi"}))
            )
        with self.assertRaises(ValidationError):
            store_upload(
                self.student,
                SimpleUploadedFile("evil.zip", make_zip({"../evil.sh": "rm -rf /"})),
            )
        with self.assertRaises(ValidationError):
            store_upload(
                self.student,
                SimpleUploadedFile("shell.php", b"<?php system($_GET['c']); ?>"),
            )

        self.scanner.return_value.returncode = 1
        with self.assertRaises(ValidationError):
            store_upload(
                self.student, SimpleUploadedFile("infected.pdf", make_minimal_pdf())
            )

    def test_grade_approval_workflow_optimistic_lock_and_locked_notice(self):
        doc = store_upload(
            self.student, SimpleUploadedFile("work.pdf", make_minimal_pdf())
        )
        sub = Submission.objects.create(
            student=self.student, assignment=self.assignment, document=doc
        )
        mark_url = reverse("mark", args=[sub.pk])
        task_url = reverse("assignment", args=[self.assignment.pk])

        # Pure IT admin, examiner, manager, and other-section teacher cannot mark.
        for user in (self.admin, self.examiner, self.manager, self.other_teacher):
            self.sign_in(user, verified=True)
            self.assertEqual(self.client.get(mark_url).status_code, 404)

        # Mark above maximum is rejected.
        self.sign_in(self.teacher, verified=True)
        too_high = self.client.post(
            mark_url,
            {
                "mark": 105,
                "feedback": "Over max",
                "submission_document_id": doc.pk,
                "grade_version": 0,
            },
        )
        self.assertContains(too_high, "exceeds the assignment maximum")
        self.assertFalse(Grade.objects.exists())

        # Save a draft grade first.
        saved = self.client.post(
            mark_url,
            {
                "mark": 84,
                "feedback": "Good threat model.",
                "submission_document_id": doc.pk,
                "grade_version": 0,
            },
        )
        self.assertRedirects(saved, task_url)
        grade = Grade.objects.get(submission=sub)
        self.assertEqual(grade.status, Grade.DRAFT)
        self.assertFalse(grade.published)

        # Stale grade_version and stale submission_document_id are rejected.
        stale_ver = self.client.post(
            mark_url,
            {
                "mark": 86,
                "feedback": "Stale edit",
                "submission_document_id": doc.pk,
                "grade_version": 99,
            },
        )
        self.assertContains(stale_ver, "Another reviewer updated this grade")
        stale_doc = self.client.post(
            mark_url,
            {
                "mark": 86,
                "feedback": "Wrong file",
                "submission_document_id": doc.pk + 999,
                "grade_version": grade.version,
            },
        )
        self.assertContains(stale_doc, "replaced this submission")

        # Teacher submits for approval (cannot publish directly).
        submitted = self.client.post(
            mark_url,
            {
                "mark": 88,
                "feedback": "Ready for approval.",
                "submission_document_id": doc.pk,
                "grade_version": grade.version,
                "submit_for_approval": "on",
                "published": "on",
            },
        )
        self.assertRedirects(submitted, task_url)
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.SUBMITTED)
        self.assertFalse(grade.published)

        # Once submitted, teacher edits return HTTP 409 and render the locked notice cleanly.
        locked = self.client.post(
            mark_url,
            {
                "mark": 100,
                "feedback": "Tamper attempt",
                "submission_document_id": doc.pk,
                "grade_version": grade.version,
            },
        )
        self.assertEqual(locked.status_code, 409)
        self.assertContains(
            locked,
            "This grade has already been submitted for approval or locked.",
            status_code=409,
        )
        self.assertNotContains(locked, "btn-submit", status_code=409)

        # Neither teacher nor IT admin can lock/publish grades.
        approve_url = reverse("approve_grade", args=[grade.pk])
        self.assertEqual(
            self.client.post(approve_url, {"action": "approve_lock"}).status_code, 404
        )
        self.sign_in(self.admin, verified=True)
        self.assertEqual(
            self.client.post(approve_url, {"action": "approve_lock"}).status_code, 404
        )

        # Department manager locks and then publishes the grade.
        self.sign_in(self.manager, verified=True)
        self.assertRedirects(
            self.client.post(approve_url, {"action": "approve_lock"}), task_url
        )
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.APPROVED_LOCKED)
        self.assertEqual(grade.approved_by, self.manager)
        self.assertFalse(grade.published)

        self.assertRedirects(
            self.client.post(approve_url, {"action": "publish"}), task_url
        )
        grade.refresh_from_db()
        self.assertEqual(grade.status, Grade.PUBLISHED)
        self.assertTrue(grade.published)

        # Student sees the published feedback without internal revision numbers.
        self.sign_in(self.student)
        student_page = self.client.get(task_url)
        self.assertContains(student_page, "Ready for approval.")
        self.assertNotContains(student_page, "(rev ")

    def test_reviewers_cannot_see_their_own_unpublished_grade_or_mark_themselves(self):
        for person in (self.student, self.peer):
            self.sign_in(person)
            self._upload()
            Grade.objects.create(
                submission=Submission.objects.get(student=person),
                marker=self.teacher,
                mark=75,
                feedback=f"Draft for {person.username}",
            )

        url = reverse("assignment", args=[self.assignment.pk])
        for role in (Membership.EXAMINER, Membership.TEACHER, "manager"):
            with self.subTest(role=role):
                if role == "manager":
                    self.student.manager = True
                    self.student.save()
                else:
                    grant = Membership.objects.create(
                        account=self.student, offering=self.section, role=role
                    )
                self.sign_in(self.student, verified=True)
                page = self.client.get(url)
                self.assertNotContains(page, "Draft for student-1")
                self.assertContains(page, "Draft for student-2")
                own = next(
                    s for s in page.context["work"] if s.student_id == self.student.pk
                )
                self.assertIsNone(own.visible_grade)
                self.assertEqual(
                    self.client.get(reverse("mark", args=[own.pk])).status_code, 404
                )
                if role != "manager":
                    grant.delete()
                else:
                    self.student.manager = False
                    self.student.save()

    def test_teacher_editing_assignment_protects_existing_marks_and_submissions(self):
        self.sign_in(self.student)
        self._upload()
        work = Submission.objects.get()
        Grade.objects.create(submission=work, marker=self.teacher, mark=80)

        url = reverse("assignment_edit", args=[self.assignment.pk])
        self.sign_in(self.teacher, verified=True)
        changes = {
            "title": "Coursework 1 (Updated)",
            "instructions": "Explain your findings.",
            "maximum": 90,
            "deadline": self.assignment.deadline + timedelta(days=1),
        }
        too_low = self.client.post(url, {**changes, "maximum": 70})
        self.assertContains(too_low, "An existing mark is higher")
        too_early = self.client.post(
            url, {**changes, "deadline": work.updated - timedelta(minutes=1)}
        )
        self.assertContains(too_early, "A submission was already received")

        self.assertRedirects(
            self.client.post(url, changes),
            reverse("assignment", args=[self.assignment.pk]),
        )
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.maximum, 90)
        self.assertTrue(
            Audit.objects.filter(event="assignment.updated", actor="teacher-1").exists()
        )
