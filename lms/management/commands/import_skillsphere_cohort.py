import json
from datetime import date
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction
from django.utils import timezone

from lms.models import (
    Account,
    Assignment,
    Content,
    Course,
    CourseModule,
    Department,
    Document,
    Grade,
    ImportedEnrolment,
    Membership,
    Offering,
    Submission,
)


class Command(BaseCommand):
    help = "Reconcile and idempotently import an exported SkillSphere cohort without inventing missing dates, grades or scan results."

    def add_arguments(self, parser):
        parser.add_argument("export", type=Path)
        parser.add_argument("--department", required=True)
        parser.add_argument("--section", required=True)

    def handle(self, export, department, section, **options):
        dept_name = department.strip()
        sec_name = section.strip()
        if not dept_name or not sec_name:
            raise CommandError("Supply both --department and --section.")
        try:
            bundle = json.loads(export.read_text(encoding="utf-8"))
            with transaction.atomic():
                report = self.reconcile(bundle, dept_name, sec_name)
        except (OSError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CommandError(f"Invalid cohort export: {exc}") from exc
        except IntegrityError as exc:
            raise CommandError(f"Destination integrity conflict: {exc}") from exc
        self.stdout.write(json.dumps(report, indent=2, sort_keys=True))

    def _get_or_create_account(self, username, first_name, last_name, email, department=None, administrator=False):
        existing = Account.objects.filter(username=username).first()
        if existing:
            if existing.email.lower() != email.lower():
                raise CommandError(f"Account {username} email mismatch.")
            return existing, False
        if Account.objects.filter(email__iexact=email).exists():
            raise CommandError(f"Email {email} already belongs to another account.")
        account = Account(
            username=username,
            first_name=first_name,
            last_name=last_name,
            email=email,
            department=department,
            administrator=administrator,
        )
        account.set_unusable_password()
        account.full_clean()
        account.save()
        return account, True

    def reconcile(self, bundle, department_name, section_name):
        exceptions = []
        dept = Department(name=department_name)
        dept.clean_fields()
        dept, _ = Department.objects.get_or_create(name=department_name)

        # 1. Admins (no department in source)
        admin_map = {}
        for row in bundle.get("admins", []):
            acc, _ = self._get_or_create_account(
                f"admin-{row['AdminID']}",
                row["FName"],
                row["LName"],
                row["Email"],
                department=None,
                administrator=True,
            )
            admin_map[row["AdminID"]] = acc
            exceptions.append(
                f"AdminID={row['AdminID']} ({acc.username}): source lacks department; imported with administrator=True and no department for IT/Registry review."
            )

        # 2. Instructors
        instructor_map = {}
        for row in bundle.get("instructors", []):
            expertise = (row.get("Expertise") or "").strip()
            inst_dept = dept
            if expertise and expertise != department_name:
                inst_dept, _ = Department.objects.get_or_create(name=expertise)
            acc, _ = self._get_or_create_account(
                f"instructor-{row['InstructorID']}",
                row["FName"],
                row["LName"],
                row["Email"],
                department=inst_dept,
            )
            instructor_map[row["InstructorID"]] = acc

        # 3. Students
        student_map = {}
        enrolled_student_ids = {
            e["StudentID"] for e in bundle.get("enrolments", []) if e.get("StudentID")
        }
        for row in bundle.get("students", []):
            acc, _ = self._get_or_create_account(
                f"student-{row['StudentID']}",
                row["FName"],
                row["LName"],
                row["Email"],
                department=dept,
            )
            student_map[row["StudentID"]] = acc
            if row["StudentID"] not in enrolled_student_ids:
                exceptions.append(
                    f"StudentID={row['StudentID']} ({acc.username}): 0 source enrolments; imported as inactive-password account with 0 memberships."
                )

        # 4. Courses, Offerings, Teaching grants
        offering_map = {}
        for row in bundle.get("courses", []):
            code = f"C-{row['CourseID']}"
            course = Course.objects.filter(code=code).first()
            if not course:
                course = Course(
                    department=dept,
                    code=code,
                    title=row["Title"],
                    description=row.get("Description") or "",
                )
                course.full_clean()
                course.save()
            offering = Offering(course=course, section=section_name)
            offering.clean_fields()
            offering, _ = Offering.objects.get_or_create(course=course, section=section_name)
            offering_map[row["CourseID"]] = offering
            exceptions.append(
                f"CourseID={row['CourseID']} ({code}): source lacks department and section; assigned provisional department '{department_name}' and section '{section_name}'."
            )
            inst_id = row.get("InstructorID")
            if inst_id is None:
                exceptions.append(
                    f"CourseID={row['CourseID']} ({code}): InstructorID is NULL; no teaching grant invented (requires Registry decision)."
                )
            elif inst_id not in instructor_map:
                exceptions.append(
                    f"CourseID={row['CourseID']} ({code}): unmatched InstructorID={inst_id}; no teaching grant created."
                )
            else:
                teacher = instructor_map[inst_id]
                if not Membership.objects.filter(
                    account=teacher, offering=offering, role=Membership.TEACHER
                ).exists():
                    Membership.objects.create(
                        account=teacher,
                        offering=offering,
                        role=Membership.TEACHER,
                        started_at=None,
                    )

        # 5. Enrolments (active or withdrawn)
        for row in bundle.get("enrolments", []):
            eid = row["EnrollmentID"]
            sid = row.get("StudentID")
            cid = row.get("CourseID")
            if row.get("Role") != "Student" or sid not in student_map or cid not in offering_map:
                exceptions.append(
                    f"EnrollmentID={eid}: skipped unmatched or non-student row (Role={row.get('Role')}, StudentID={sid}, CourseID={cid})."
                )
                continue
            enrolled_on = date.fromisoformat(row["EnrollmentDate"][:10])
            existing_imp = ImportedEnrolment.objects.filter(pk=eid).first()
            if existing_imp:
                continue
            status = Membership.ACTIVE if row.get("Status") == "Enrolled" else Membership.WITHDRAWN
            ended_at = None if status == Membership.ACTIVE else timezone.now()
            if status == Membership.WITHDRAWN:
                exceptions.append(
                    f"EnrollmentID={eid}: source status '{row.get('Status')}' lacked withdrawal timestamp; recorded import time for constraint satisfaction."
                )
            account = student_map[sid]
            offering = offering_map[cid]
            if not Membership.objects.filter(
                account=account, offering=offering, role=Membership.STUDENT
            ).exists():
                grant = Membership.objects.create(
                    account=account,
                    offering=offering,
                    role=Membership.STUDENT,
                    status=status,
                    started_at=None,
                    ended_at=ended_at,
                )
            else:
                grant = Membership.objects.filter(
                    account=account, offering=offering, role=Membership.STUDENT
                ).first()
            ImportedEnrolment.objects.create(
                source_enrolment_id=eid,
                source_student_id=sid,
                source_course_id=cid,
                enrolled_on=enrolled_on,
                membership=grant,
            )

        # 6. Modules
        module_map = {}
        new_modules = set()
        for row in bundle.get("modules", []):
            cid = row["CourseID"]
            mid = row["ModuleID"]
            if cid not in offering_map:
                exceptions.append(f"ModuleID={mid}: unmatched CourseID={cid}; skipped.")
                continue
            if row.get("InstructorID") is None:
                exceptions.append(
                    f"ModuleID={mid} (CourseID={cid}): source InstructorID is NULL; creator unrecorded."
                )
            offering = offering_map[cid]
            module = CourseModule.objects.filter(offering=offering, source_id=mid).first()
            if not module:
                module = CourseModule(
                    offering=offering,
                    source_id=mid,
                    title=row["Title"],
                    description=row.get("Description") or "",
                )
                module.full_clean()
                module.save()
                new_modules.add(mid)
            module_map[mid] = module

        # 7. Content (drafts only for newly imported modules; replay preserves teacher renames & publication edits)
        for row in bundle.get("contents", []):
            mid = row["ModuleID"]
            if mid not in module_map:
                exceptions.append(
                    f"Content '{row.get('Title')}': unmatched ModuleID={mid}; skipped."
                )
                continue
            if mid not in new_modules:
                continue
            module = module_map[mid]
            kind = (row.get("ContentType") or "").strip().lower()
            value = (row.get("FilePath") or "").strip()
            if not value:
                exceptions.append(
                    f"Content '{row.get('Title')}' (ModuleID={mid}): empty FilePath; skipped."
                )
                continue
            item = Content(offering=module.offering, module=module, title=row["Title"], kind="material")
            if kind in ("text", "reading", "announcement"):
                item.body = value
                if kind == "announcement":
                    item.kind = "announcement"
            elif kind in ("link", "url", "video", "external tool"):
                if not value.startswith("https://"):
                    exceptions.append(
                        f"Content '{row.get('Title')}' (ModuleID={mid}): non-HTTPS URL rejected; requires teacher review."
                    )
                    continue
                item.external_url = value
            else:
                exceptions.append(
                    f"Content '{row.get('Title')}' (ModuleID={mid}): unsupported type '{kind}'; requires manual review."
                )
                continue
            item.full_clean()
            item.save()

        # 8. Assignments, Submissions, Grades (never invent missing dates, grades or past scan results)
        for key in ("assignments", "submissions", "grades"):
            rows = bundle.get(key, [])
            if rows:
                exceptions.append(
                    f"Legacy {key} contains {len(rows)} row(s): requires explicit Registry mapping to section offerings/submissions without inventing dates or scan statuses."
                )

        # Reconciliation counts & orphan checks
        source_counts = {
            "admins": len(bundle.get("admins", [])),
            "instructors": len(bundle.get("instructors", [])),
            "students": len(bundle.get("students", [])),
            "courses": len(bundle.get("courses", [])),
            "enrolments": len(bundle.get("enrolments", [])),
            "modules": len(bundle.get("modules", [])),
            "contents": len(bundle.get("contents", [])),
            "assignments": len(bundle.get("assignments", [])),
            "submissions": len(bundle.get("submissions", [])),
            "grades": len(bundle.get("grades", [])),
        }
        destination_counts = {
            "accounts": Account.objects.count(),
            "admins": Account.objects.filter(administrator=True).count(),
            "courses": Course.objects.count(),
            "offerings": Offering.objects.count(),
            "memberships_total": Membership.objects.count(),
            "memberships_student": Membership.objects.filter(role=Membership.STUDENT).count(),
            "memberships_teacher": Membership.objects.filter(role=Membership.TEACHER).count(),
            "imported_enrolments": ImportedEnrolment.objects.count(),
            "modules": CourseModule.objects.count(),
            "contents": Content.objects.count(),
            "assignments": Assignment.objects.count(),
            "submissions": Submission.objects.count(),
            "grades": Grade.objects.count(),
            "documents": Document.objects.count(),
        }
        orphan_checks = {
            "memberships_without_account_or_offering": Membership.objects.filter(
                account__isnull=True
            ).count()
            + Membership.objects.filter(offering__isnull=True).count(),
            "imported_enrolments_without_membership": ImportedEnrolment.objects.filter(
                membership__isnull=True
            ).count(),
            "modules_without_offering": CourseModule.objects.filter(
                offering__isnull=True
            ).count(),
            "contents_without_offering": Content.objects.filter(
                offering__isnull=True
            ).count(),
            "submissions_without_document": Submission.objects.filter(
                document__isnull=True
            ).count(),
            "grades_without_submission": Grade.objects.filter(
                submission__isnull=True
            ).count(),
        }
        return {
            "department": department_name,
            "section": section_name,
            "source_counts": source_counts,
            "destination_counts": destination_counts,
            "orphan_checks": orphan_checks,
            "exceptions": exceptions,
        }
