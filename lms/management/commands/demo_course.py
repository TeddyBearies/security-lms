from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from lms.models import (
    Account,
    Assignment,
    Content,
    Course,
    Department,
    Membership,
    Offering,
)


class Command(BaseCommand):
    help = "Create a fictional course in an empty LMS. Accounts require private activation."

    @transaction.atomic
    def handle(self, **options):
        if Account.objects.exists() or Course.objects.exists():
            self.stdout.write("Demo needs an empty database.")
            return
        unit = Department.objects.create(name="Computing")
        course = Course.objects.create(
            code="SEC301", title="Information Security", department=unit
        )
        offering = Offering.objects.create(course=course, section="Autumn / A")
        for name, role in [
            ("student.ada", "student"),
            ("student.noor", "student"),
            ("teacher.lee", "teacher"),
            ("examiner.sam", "examiner"),
        ]:
            account = Account.objects.create_user(name, department=unit)
            Membership.objects.create(account=account, offering=offering, role=role)
        Content.objects.create(
            offering=offering,
            kind="announcement",
            title="First assessment",
            body="Review the assignment instructions and upload your own PDF before the deadline.",
            published=True,
        )
        Assignment.objects.create(
            offering=offering,
            title="Compare authentication methods",
            maximum=20,
            instructions="Explain how passwords and authenticator apps protect an LMS account.",
            deadline=timezone.now() + timedelta(days=7),
        )
        self.stdout.write("Created SEC301 and four fictional accounts.")
