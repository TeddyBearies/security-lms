"""Seed fictional local demo data for testing and demonstrations."""

import hashlib
from datetime import timedelta
from uuid import uuid4

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from lms.models import (
    Account,
    Assignment,
    BackupStatus,
    Content,
    Course,
    CourseModule,
    Department,
    Document,
    Grade,
    Membership,
    Offering,
    Submission,
)

SEED_PASSWORD = "CampusShield-Demo-Pass-2026!"  # nosec B105


class Command(BaseCommand):
    help = "Populate repeatable fictional demo data (local/test environments only)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--force-demo",
            action="store_true",
            help="Allow running even when CAMPUS_LOCAL is not set (never use on real data).",
        )
        parser.add_argument(
            "--with-demo-backup",
            action="store_true",
            help="Also insert a sample DEMO backup row so the audit dashboard card isn't empty.",
        )

    @transaction.atomic
    def handle(self, *args, **options):
        if not settings.LOCAL and not options["force_demo"]:
            raise CommandError(
                "seed_lms only runs when CAMPUS_LOCAL=1 so production data is never touched."
            )

        cs_dept, _ = Department.objects.get_or_create(name="Computer Science")
        sec_dept, _ = Department.objects.get_or_create(name="Information Security")

        accounts_spec = [
            {
                "username": "student-1",
                "first_name": "Nadia",
                "last_name": "Hassan",
                "email": "student-1@campusshield.internal",
                "department": cs_dept,
                "role": Account.ROLE_STUDENT,
            },
            {
                "username": "student-2",
                "first_name": "Omar",
                "last_name": "Farouk",
                "email": "student-2@campusshield.internal",
                "department": cs_dept,
                "role": Account.ROLE_STUDENT,
            },
            {
                "username": "instructor-1",
                "first_name": "Karim",
                "last_name": "Mansour",
                "email": "instructor-1@campusshield.internal",
                "department": cs_dept,
                "role": Account.ROLE_FACULTY,
            },
            {
                "username": "manager-1",
                "first_name": "Salma",
                "last_name": "El-Sayed",
                "email": "manager-1@campusshield.internal",
                "department": cs_dept,
                "role": Account.ROLE_APPROVER,
                "manager": True,
            },
            {
                "username": "admin-1",
                "first_name": "Tarek",
                "last_name": "Nabil",
                "email": "admin-1@campusshield.internal",
                "department": sec_dept,
                "role": Account.ROLE_ADMIN,
                "administrator": True,
                "audit_reader": True,
            },
        ]

        created_users = {}
        for spec in accounts_spec:
            username = spec["username"]
            defaults = {k: v for k, v in spec.items() if k != "username"}
            user, created = Account.objects.get_or_create(
                username=username, defaults=defaults
            )
            if created:
                user.set_password(SEED_PASSWORD)
                user.save()
            created_users[username] = user

            # Give staff accounts a confirmed TOTP device so MFA flows are ready to test.
            if user.role in {
                Account.ROLE_FACULTY,
                Account.ROLE_APPROVER,
                Account.ROLE_ADMIN,
            }:
                TOTPDevice.objects.get_or_create(
                    user=user,
                    name="Demo Authenticator",
                    defaults={"confirmed": True},
                )

        course, _ = Course.objects.get_or_create(
            code="KH6000CMD",
            defaults={
                "department": cs_dept,
                "title": "Security of Systems",
                "description": "Application hardening, cryptography, access control, and risk management.",
            },
        )
        offering, _ = Offering.objects.get_or_create(course=course, section="Fall 2026")

        for username, role in [
            ("student-1", Membership.STUDENT),
            ("student-2", Membership.STUDENT),
            ("instructor-1", Membership.TEACHER),
        ]:
            Membership.objects.get_or_create(
                account=created_users[username],
                offering=offering,
                role=role,
                status=Membership.ACTIVE,
            )

        mod1, _ = CourseModule.objects.get_or_create(
            offering=offering,
            source_id=1,
            defaults={
                "title": "Week 1: Threat Modeling & STRIDE",
                "description": "Introduction to STRIDE threat modeling and secure web architecture.",
            },
        )
        Content.objects.get_or_create(
            offering=offering,
            module=mod1,
            title="STRIDE Lecture Notes",
            defaults={
                "kind": "material",
                "body": "Read through how authentication, session limits, and grade locks protect student records.",
                "published": True,
            },
        )

        # Create one assignment in each grade state so every step of the workflow is easy to demo.
        sample_labs = [
            (
                "Lab 1: Password Hashing",
                Grade.PUBLISHED,
                94,
                "Clear comparison of Argon2id memory costs vs. PBKDF2. Nice work.",
            ),
            (
                "Lab 2: TLS & Cookie Flags",
                Grade.APPROVED_LOCKED,
                89,
                "Good walkthrough of __Host- cookie rules; explain HSTS preload a bit more next time.",
            ),
            (
                "Lab 3: RBAC & Grade Workflow",
                Grade.SUBMITTED,
                86,
                "Solid role matrix. Ready for department manager sign-off.",
            ),
            (
                "Lab 4: Session Drift Defence",
                Grade.DRAFT,
                82,
                "Draft mark—need to double-check the subnet test results before submitting.",
            ),
        ]

        sample_pdf = (
            b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n%%EOF\n"
        )
        settings.PRIVATE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)

        learner = created_users["student-1"]
        teacher = created_users["instructor-1"]
        manager = created_users["manager-1"]

        for title, status_val, mark_val, feedback_text in sample_labs:
            asgn, _ = Assignment.objects.get_or_create(
                offering=offering,
                title=title,
                defaults={
                    "module": mod1,
                    "instructions": f"Upload a PDF, DOCX, or ZIP file for {title}.",
                    "deadline": timezone.now() + timedelta(days=14),
                    "maximum": 100,
                },
            )
            sub = Submission.objects.filter(student=learner, assignment=asgn).first()
            if not sub:
                loc = uuid4()
                (settings.PRIVATE_ROOT / loc.hex).write_bytes(sample_pdf)
                doc = Document.objects.create(
                    owner=learner,
                    location=loc,
                    size=len(sample_pdf),
                    sha256=hashlib.sha256(sample_pdf).hexdigest(),
                    file_type="application/pdf",
                    scan_status=Document.CLEAN,
                )
                sub = Submission.objects.create(
                    student=learner, assignment=asgn, document=doc
                )

            is_locked_state = status_val in {Grade.APPROVED_LOCKED, Grade.PUBLISHED}
            Grade.objects.get_or_create(
                submission=sub,
                defaults={
                    "marker": teacher,
                    "mark": mark_val,
                    "feedback": feedback_text,
                    "status": status_val,
                    "approved_by": manager if is_locked_state else None,
                    "approved_at": timezone.now() if is_locked_state else None,
                },
            )

        if options["with_demo_backup"] and not BackupStatus.objects.exists():
            BackupStatus.objects.create(
                status="DEMO",
                archive_sha256="0" * 64,
                rpo_hours=24.0,
                rto_seconds=0.0,
                notes="Sample local placeholder row (not a live T7 backup).",
            )

        self.stdout.write(
            self.style.SUCCESS(
                "Seeded fictional demo data (5 accounts, KH6000CMD section, 4 lab assignments)."
            )
        )
