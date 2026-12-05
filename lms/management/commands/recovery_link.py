import grp
import os
import pwd
import sys

from django.conf import settings
from django.contrib.auth.tokens import default_token_generator
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from django_otp.plugins.otp_static.models import StaticDevice
from django_otp.plugins.otp_totp.models import TOTPDevice

from lms.security.tokens import revoke_user_sessions_and_tokens
from lms.models import Account, Audit


def authenticated_operator():
    """Identify the named operator from the process credentials granted at login."""
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        raise CommandError("Sign in with your own authorised operator account.")
    group = (
        "admin"
        if sys.platform == "darwin" and settings.LOCAL
        else "campusshield-recovery"
    )
    try:
        gid = grp.getgrnam(group).gr_gid
        username = pwd.getpwuid(uid).pw_name
    except KeyError as exc:
        raise CommandError("Recovery operator access is not configured.") from exc
    if gid not in {os.getgid(), *os.getgroups()}:
        raise CommandError("This operating-system account cannot issue recovery links.")
    return username


class Command(BaseCommand):
    help = "Issue a private activation or recovery path after in-person identity verification."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument(
            "--lost-authenticator",
            action="store_true",
            help="After an in-person identity check, revoke the password, sessions and registered factors.",
        )

    @transaction.atomic
    def handle(self, username, lost_authenticator, **options):
        operator = authenticated_operator()
        try:
            user = Account.objects.select_for_update().get(
                username=username, is_active=True
            )
        except Account.DoesNotExist as exc:
            raise CommandError("Active account not found.") from exc
        if lost_authenticator:
            if not TOTPDevice.objects.filter(user=user, confirmed=True).exists():
                raise CommandError(
                    "This account has no confirmed authenticator to replace."
                )
            user.set_unusable_password()
            user.save(update_fields=["password"])
            TOTPDevice.objects.filter(user=user).delete()
            StaticDevice.objects.filter(user=user).delete()
            # Revoke every active browser session and JWT refresh family right away
            # so a stolen phone or active laptop session stops working immediately.
            revoke_user_sessions_and_tokens(user)
            Audit.objects.create(
                actor=operator,
                role="OPERATOR",
                event="recovery.factors_revoked",
                record=f"account/{user.pk}",
                outcome="SUCCESS",
            )
        Audit.objects.create(
            actor=operator,
            role="OPERATOR",
            event="recovery.issued",
            record=f"account/{user.pk}",
            outcome="SUCCESS",
        )
        path = reverse(
            "recovery",
            kwargs={
                "uidb64": urlsafe_base64_encode(force_bytes(user.pk)),
                "token": default_token_generator.make_token(user),
            },
        )
        transaction.on_commit(lambda: self.stdout.write(path))
