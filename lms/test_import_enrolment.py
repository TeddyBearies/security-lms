import json
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from django.core.management import call_command, CommandError
from django.test import TestCase
from django.utils import timezone

from .models import Account, Course, Department, ImportedEnrolment, Membership, Offering


class ImportEnrolmentTests(TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.export = Path(folder) / "enrolment.json"
        self.row = {
            "student_id": 12, "first_name": "Ada", "last_name": "Brooks",
            "email": "ada@example.test", "course_id": 20, "title": "Databases",
            "description": "", "enrolment_id": 33, "enrolled_on": "2025-09-01",
            "role": "Student", "status": "Enrolled",
        }

    def load_row(self, section="Pilot section"):
        self.export.write_text(json.dumps(self.row))
        call_command("import_enrolment", self.export, department="Pilot department",
                     section=section, stdout=StringIO())

    def test_replay_preserves_withdrawal_and_password(self):
        self.load_row()
        grant = Membership.objects.get()
        self.assertIsNone(grant.started_at)
        self.assertEqual(ImportedEnrolment.objects.get().enrolled_on.isoformat(), "2025-09-01")
        account = grant.account
        self.assertFalse(account.has_usable_password())
        account.set_password("Pilot-only password")
        account.save()
        grant.status = Membership.WITHDRAWN
        grant.ended_at = timezone.now()
        grant.save()
        self.load_row()
        self.assertEqual(Membership.objects.get().status, Membership.WITHDRAWN)
        self.assertTrue(Account.objects.get().check_password("Pilot-only password"))
        with self.assertRaises(CommandError):
            self.load_row(section="Different section")
        self.assertEqual(Offering.objects.count(), 1)

    def test_related_enrolments_share_only_the_correct_records(self):
        self.load_row()
        self.row.update(student_id=13, enrolment_id=34, email="peer@example.test")
        self.load_row()
        self.row.update(course_id=21, enrolment_id=35, title="Design")
        self.load_row()
        self.assertEqual(Account.objects.count(), 2)
        self.assertEqual(Course.objects.count(), 2)
        self.assertEqual(Offering.objects.count(), 2)
        self.assertEqual(Membership.objects.count(), 3)
        ada = Account.objects.get(email="ada@example.test")
        self.assertEqual(ada.membership_set.get().offering.course.title, "Databases")

    def test_collision_or_wrong_role_cannot_grant_access(self):
        Account.objects.create_user(username="existing", email=self.row["email"])
        with self.assertRaises(CommandError):
            self.load_row()
        self.assertFalse(Department.objects.exists())
        self.row.update(role="Instructor", email="another@example.test")
        with self.assertRaises(CommandError):
            self.load_row()
        self.assertFalse(Membership.objects.exists())
        self.assertFalse(ImportedEnrolment.objects.exists())
