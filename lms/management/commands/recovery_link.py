from django.contrib.auth.tokens import default_token_generator
from django.core.management.base import BaseCommand, CommandError
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from lms.models import Account, Audit


class Command(BaseCommand):
    help = "Issue a private activation or recovery path after in-person identity verification."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("--operator", required=True)

    def handle(self, username, operator, **options):
        try:
            user = Account.objects.get(username=username, is_active=True)
        except Account.DoesNotExist as exc:
            raise CommandError("Active account not found.") from exc
        Audit.objects.create(
            actor=operator, event="recovery.issued", record=f"account/{user.pk}"
        )
        self.stdout.write(
            reverse(
                "recovery",
                kwargs={
                    "uidb64": urlsafe_base64_encode(force_bytes(user.pk)),
                    "token": default_token_generator.make_token(user),
                },
            )
        )
