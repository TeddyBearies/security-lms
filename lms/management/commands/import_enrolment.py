import json
from datetime import date
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from lms.models import Account, Course, Department, ImportedEnrolment, Membership, Offering


class Command(BaseCommand):
    help = "Copy one exported student enrolment into a named department and section."

    def add_arguments(self, parser):
        parser.add_argument("export", type=Path)
        parser.add_argument("--department", required=True)
        parser.add_argument("--section", required=True)

    def handle(self, export, department, section, **options):
        try:
            row = json.loads(export.read_text(encoding="utf-8"))
            if row["role"] != "Student" or row["status"] != "Enrolled":
                raise CommandError("Only active student enrolments are supported.")
            for key in ("student_id", "course_id", "enrolment_id"):
                if type(row[key]) is not int or row[key] < 1:
                    raise CommandError(f"Invalid source ID in {key}.")
            for key in ("first_name", "last_name", "email", "title"):
                if not isinstance(row[key], str) or not row[key].strip():
                    raise CommandError(f"Missing source value for {key}.")
            if not department.strip() or not section.strip():
                raise CommandError("Supply a department and section for this record.")
            with transaction.atomic():
                message = self.copy(row, department.strip(), section.strip())
        except (OSError, KeyError, TypeError, ValueError, ValidationError) as error:
            raise CommandError(f"Invalid enrolment export or mapping: {error}") from error
        except IntegrityError as error:
            raise CommandError("A destination ID or grant is already in use. Nothing was imported.") from error
        self.stdout.write(message)

    def copy(self, row, department_name, section_name):
        enrolled_on = date.fromisoformat(row["enrolled_on"])
        imports = ImportedEnrolment.objects.select_related(
            "membership__account", "membership__offering__course__department"
        )
        previous = imports.filter(pk=row["enrolment_id"]).first()
        if previous:
            offering = previous.membership.offering
            if (
                previous.source_student_id != row["student_id"]
                or previous.source_course_id != row["course_id"]
                or previous.enrolled_on != enrolled_on
                or offering.course.department.name != department_name
                or offering.section != section_name
            ):
                raise CommandError("The original enrolment already has a different mapping.")
            # A replay must never restore a withdrawn grant or replace a changed password.
            return f"Already imported. Membership {previous.membership_id} was left unchanged."

        department = Department(name=department_name)
        department.clean_fields()
        department, _ = Department.objects.get_or_create(name=department_name)
        learner_import = imports.filter(source_student_id=row["student_id"]).first()
        if learner_import:
            account = learner_import.membership.account
            if account.department_id != department.pk:
                raise CommandError("The learner is mapped to a different department.")
        else:
            # Matching an email or code alone is never a reason to grant access to an existing account.
            if Account.objects.filter(email__iexact=row["email"]).exists():
                raise CommandError("An account already uses this email. Review its identity first.")
            account = Account(
                username=f"student-{row['student_id']}",
                first_name=row["first_name"],
                last_name=row["last_name"],
                email=row["email"],
                department=department,
            )
            account.set_unusable_password()
            account.full_clean()
            account.save()

        course_import = imports.filter(source_course_id=row["course_id"]).first()
        if course_import:
            course = course_import.membership.offering.course
            if course.department_id != department.pk:
                raise CommandError("The course is mapped to a different department.")
        else:
            course = Course(
                code=f"C-{row['course_id']}", title=row["title"],
                description=row["description"] or "", department=department,
            )
            course.full_clean()
            course.save()
        offering = Offering(course=course, section=section_name)
        offering.clean_fields()
        offering, _ = Offering.objects.get_or_create(course=course, section=section_name)
        if Membership.objects.filter(account=account, offering=offering, role=Membership.STUDENT).exists():
            raise CommandError("A student grant already exists. Review its history first.")
        # The source records the day only. Keep it below and leave the exact time unknown.
        membership = Membership.objects.create(
            offering=offering, account=account, role=Membership.STUDENT, started_at=None
        )
        ImportedEnrolment.objects.create(
            source_enrolment_id=row["enrolment_id"], source_student_id=row["student_id"],
            source_course_id=row["course_id"], enrolled_on=enrolled_on, membership=membership,
        )
        return f"Imported account {account.pk}, course {course.pk}, offering {offering.pk}, membership {membership.pk}."
