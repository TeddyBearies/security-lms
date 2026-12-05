"""Deterministic seed command for local development and evaluation testing.

Creates sample accounts for all five SRS-KH6000CMD-ENT-v3.0 roles, departments,
courses, modules, assignments, submissions, grades in every workflow state, and
a verified BackupStatus telemetry record for the CISO dashboard.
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


SEED_PASSWORD = "Simpsons-Demo-Pass-2026!"  # nosec B105


class Command(BaseCommand):
    help = "Populate deterministic Simpsons University demo data (local/test only)."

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
                "seed_lms only runs when CAMPUS_LOCAL=1 to protect production environments."
            )

        cs_dept, _ = Department.objects.get_or_create(name="Computer Science")
        sec_dept, _ = Department.objects.get_or_create(name="Information Security")

        # Five SRS roles: Student, Faculty, Approver, Admin/CISO, and Service Account.
        accounts_spec = [
            {
                "username": "stu2400144",
                "first_name": "Lisa",
                "last_name": "Simpson",
                "email": "lisa.simpson@simpsons.edu",
                "department": cs_dept,
                "role": Account.ROLE_STUDENT,
                "national_id": "SU-STU-2400144",
                "phone_number": "+1-555-0101",
            },
            {
                "username": "stu2400145",
                "first_name": "Bart",
                "last_name": "Simpson",
                "email": "bart.simpson@simpsons.edu",
                "department": cs_dept,
                "role": Account.ROLE_STUDENT,
                "national_id": "SU-STU-2400145",
                "phone_number": "+1-555-0102",
            },
            {
                "username": "fac1001",
                "first_name": "John",
                "last_name": "Frink",
                "email": "john.frink@simpsons.edu",
                "department": cs_dept,
                "role": Account.ROLE_FACULTY,
            },
            {
                "username": "app2001",
                "first_name": "Seymour",
                "last_name": "Skinner",
                "email": "seymour.skinner@simpsons.edu",
                "department": cs_dept,
                "role": Account.ROLE_APPROVER,
                "manager": True,
            },
            {
                "username": "ciso9001",
                "first_name": "Waylon",
                "last_name": "Smithers",
                "email": "ciso@simpsons.edu",
                "department": sec_dept,
                "role": Account.ROLE_ADMIN,
                "administrator": True,
                "audit_reader": True,
            },
            {
                "username": "svc-siem-reader",
                "first_name": "SIEM",
                "last_name": "Collector",
                "email": "siem@simpsons.edu",
                "department": sec_dept,
                "role": Account.SERVICE_ACCOUNT,
                "audit_reader": True,
            },
        ]

        created_users = {}
        for spec in accounts_spec:
            username = spec["username"]
            user, created = Account.objects.get_or_create(
                username=username,
                defaults={k: v for k, v in spec.items() if k != "username"},
            )
            if created:
                user.set_password(SEED_PASSWORD)
                user.save()
            created_users[username] = user

            # Staff and service accounts get a confirmed TOTP device for MFA testing.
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
                "description": "Enterprise application security, cryptography, and threat modeling.",
            },
        )
        offering, _ = Offering.objects.get_or_create(course=course, section="Fall 2026")

        Membership.objects.get_or_create(
            account=created_users["stu2400144"],
            offering=offering,
            role=Membership.STUDENT,
            status=Membership.ACTIVE,
        )
        Membership.objects.get_or_create(
            account=created_users["stu2400145"],
            offering=offering,
            role=Membership.STUDENT,
            status=Membership.ACTIVE,
        )
        Membership.objects.get_or_create(
            account=created_users["fac1001"],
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
                "body": "Review how authentication, session handling, and grade locks prevent tampering.",
                "published": True,
            },
        )

        # Create 4 assignments so grades exist in DRAFT, SUBMITTED, APPROVED_LOCKED, and PUBLISHED.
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

        lisa = created_users["stu2400144"]
        frink = created_users["fac1001"]
        skinner = created_users["app2001"]

        for title, status_val, mark_val, is_pub in states:
            asgn, _ = Assignment.objects.get_or_create(
                offering=offering,
                title=title,
                defaults={
                    "module": mod1,
                    "instructions": f"Submit PDF, DOCX, or ZIP for {title}.",
                    "deadline": timezone.now() + timedelta(days=14),
                    "maximum": 100,
                },
            )
            sub = Submission.objects.filter(student=lisa, assignment=asgn).first()
            if not sub:
                loc = uuid4()
                (settings.PRIVATE_ROOT / loc.hex).write_bytes(sample_pdf)
                doc = Document.objects.create(
                    owner=lisa,
                    location=loc,
                    size=len(sample_pdf),
                    sha256=hashlib.sha256(sample_pdf).hexdigest(),
                    file_type="application/pdf",
                    scan_status=Document.CLEAN,
                )
                sub = Submission.objects.create(student=lisa, assignment=asgn, document=doc)
            Grade.objects.get_or_create(
                submission=sub,
                defaults={
                    "marker": frink,
                    "mark": mark_val,
                    "feedback": f"Verified rubric alignment for {title}.",
                    "status": status_val,
                    "published": is_pub,
                    "approved_by": skinner if status_val in {Grade.APPROVED_LOCKED, Grade.PUBLISHED} else None,
                    "approved_at": timezone.now() if status_val in {Grade.APPROVED_LOCKED, Grade.PUBLISHED} else None,
                },
            )

        if not BackupStatus.objects.exists():
            BackupStatus.objects.create(
                status="VERIFIED",
                archive_sha256=hashlib.sha256(b"simpsons-321-worm-verified-snapshot").hexdigest(),
                rpo_hours=24.0,
                rto_seconds=2.15,
                notes="3-2-1 encrypted restic snapshot verified on local + offsite WORM target.",
            )

        self.stdout.write(
            self.style.SUCCESS(
                "Seeded Simpsons University LMS demo data (6 roles, KH6000CMD offering, 4 grade workflow states)."
            )
        )
