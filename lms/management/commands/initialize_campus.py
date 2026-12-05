from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from lms.models import Account, Audit, Department


class Command(BaseCommand):
    help = "Initialize the first administrator with an inactive password. Use recovery_link to activate."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("department")
        parser.add_argument(
            "--registry-user",
            help="Prepare a separate first Registry account for IT to grant Manager access.",
        )

    @transaction.atomic
    def handle(self, username, department, **options):
        unit, _ = Department.objects.get_or_create(name=department)
        if Account.objects.filter(administrator=True).exists():
            self.stdout.write("Department is available. Administrator already exists.")
            return
        registry_user = options.get("registry_user")
        if registry_user and (registry_user == username or Account.objects.filter(username=registry_user).exists()):
            raise CommandError("Choose a separate, unused code for the first Registry account.")
        user = Account.objects.create_user(
            username=username, department=unit, administrator=True
        )
        Audit.objects.create(
            actor="bootstrap",
            event="administrator.created",
            record=f"account/{user.pk}",
        )
        if registry_user:
            # IT grants Manager access through the normal audited form after setup.
            person = Account.objects.create_user(registry_user, department=unit)
            Audit.objects.create(actor="bootstrap", event="account.created", record=f"account/{person.pk}")
