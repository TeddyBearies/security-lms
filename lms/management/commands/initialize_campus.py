"""Bootstrap command to create the first department and IT administrator."""

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from lms.security.audit import record
from lms.models import Account, Department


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
        if registry_user and (
            registry_user == username
            or Account.objects.filter(username=registry_user).exists()
        ):
            raise CommandError(
                "Choose a separate, unused code for the first Registry account."
            )

        admin = Account.objects.create_user(
            username=username, department=unit, administrator=True
        )
        record("bootstrap", "administrator.created", obj=admin, role="BOOTSTRAP")

        if registry_user:
            # Leave Manager off here so IT grants it through the normal audited Registry form.
            person = Account.objects.create_user(registry_user, department=unit)
            record("bootstrap", "account.created", obj=person, role="BOOTSTRAP")
