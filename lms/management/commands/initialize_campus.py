from django.core.management.base import BaseCommand
from django.db import transaction

from lms.models import Account, Audit, Department


class Command(BaseCommand):
    help = "Initialize the first administrator with an inactive password. Use recovery_link to activate."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("department")

    @transaction.atomic
    def handle(self, username, department, **options):
        unit, _ = Department.objects.get_or_create(name=department)
        if Account.objects.filter(administrator=True).exists():
            self.stdout.write("Department is available. Administrator already exists.")
            return
        user = Account.objects.create_user(
            username=username, department=unit, administrator=True
        )
        Audit.objects.create(
            actor="bootstrap",
            event="administrator.created",
            record=f"account/{user.pk}",
        )
