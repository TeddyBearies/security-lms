"""Deterministic seed command for local CampusShield testing and demonstrations.

Creates fictional adult accounts matching the CampusShield role model, a sample
course offering with assignments across every grade workflow state, and a verified
BackupStatus record for the security audit dashboard.

Following CampusShield's data-minimisation policy, demo accounts do not collect
national IDs or phone numbers by default.
"""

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
    help = "Populate deterministic CampusShield fictional demo data (local/test only)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--force-demo",
            action="store_true",
            help="Allow running even when CAMPUS_LOCAL is not set (never use in production).",
        )

    @transaction.atomic
    def handle(self, *args, **options):
        if not settings.LOCAL and not options["force_demo"]:
            raise CommandError(
                "seed_lms only runs when CAMPUS_LOCAL=1 so production data is never touched."
            )

        cs_dept, _ = Department.objects.get_or_create(name="Computer Science")
        sec_dept, _ = Department.objects.get_or_create(name="Information Security")

        # Fictional adult accounts across CampusShield's student, teaching, department
        # approval, IT administration, and read-only audit roles.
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
            {
                "username": "svc-audit",
                "first_name": "Audit",
                "last_name": "Collector",
                "email": "svc-audit@campusshield.internal",
                "department": sec_dept,
                "role": Account.SERVICE_ACCOUNT,
                "audit_reader": True,
            },
        ]

        created_users = {}
        for spec in accounts_spec:
            username = spec["username"]
            defaults = {}
            for key, value in spec.items():
                if key != "username":
                    defaults[key] = value
            user, created = Account.objects.get_or_create(
                username=username,
                defaults=defaults,
            )
            if created:
                user.set_password(SEED_PASSWORD)
                user.save()
            created_users[username] = user

            # Privileged staff accounts receive a confirmed TOTP device for MFA testing.
            if user.role in {Account.ROLE_FACULTY, Account.ROLE_APPROVER, Account.ROLE_ADMIN}:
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

        Membership.objects.get_or_create(
            account=created_users["student-1"],
            offering=offering,
            role=Membership.STUDENT,
            status=Membership.ACTIVE,
        )
        Membership.objects.get_or_create(
            account=created_users["student-2"],
            offering=offering,
            role=Membership.STUDENT,
            status=Membership.ACTIVE,
        )
        Membership.objects.get_or_create(
            account=created_users["instructor-1"],
            offering=offering,
            role=Membership.TEACHER,
            status=Membership.ACTIVE,
        )

        mod1, _ = CourseModule.objects.get_or_create(
            offering=offering,
            source_id=1,
            defaults={
                "title": "Week 1: Threat Modeling & STRIDE",
                "description": "Core STRIDE threat modeling and secure architecture basics.",
            },
        )
        Content.objects.get_or_create(
            offering=offering,
            module=mod1,
            title="STRIDE Lecture Notes",
            defaults={
                "kind": "material",
                "body": "Review how authentication, session controls, and grade locks prevent tampering.",
                "published": True,
            },
        )

        # Seed 4 assignments so grades exist in DRAFT, SUBMITTED, APPROVED_LOCKED, and PUBLISHED.
        states = [
            ("Lab 1: Password Hashing", Grade.PUBLISHED, 94, True),
            ("Lab 2: TLS & Cookie Flags", Grade.APPROVED_LOCKED, 89, False),
            ("Lab 3: RBAC & Grade Workflow", Grade.SUBMITTED, 86, False),
            ("Lab 4: JWT Replay Defence", Grade.DRAFT, 82, False),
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

        for title, status_val, mark_val, is_pub in states:
            asgn, _ = Assignment.objects.get_or_create(
                offering=offering,
                title=title,
                defaults={
                    "module": mod1,
                    "instructions": f"Submit PDF, DOCX, or ZIP coursework for {title}.",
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
                sub = Submission.objects.create(student=learner, assignment=asgn, document=doc)

            is_locked_state = status_val in {Grade.APPROVED_LOCKED, Grade.PUBLISHED}
            Grade.objects.get_or_create(
                submission=sub,
                defaults={
                    "marker": teacher,
                    "mark": mark_val,
                    "feedback": f"Verified rubric alignment for {title}.",
                    "status": status_val,
                    "published": is_pub,
                    "approved_by": manager if is_locked_state else None,
                    "approved_at": timezone.now() if is_locked_state else None,
                },
            )

        if not BackupStatus.objects.exists():
            BackupStatus.objects.create(
                status="VERIFIED",
                archive_sha256=hashlib.sha256(b"campusshield-t7-verified-snapshot").hexdigest(),
                rpo_hours=24.0,
                rto_seconds=2.15,
                notes="Encrypted restic snapshot verified on separate encrypted Samsung T7 volume (2.15s restore drill).",
            )

        self.stdout.write(
            self.style.SUCCESS(
                "Seeded CampusShield fictional demo data (6 accounts, KH6000CMD offering, 4 grade workflow states)."
            )
        )
