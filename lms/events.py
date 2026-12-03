from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

from .models import Audit


def record(user, event, obj=None):
    Audit.objects.create(
        actor=user.get_username(),
        event=event,
        record=f"{obj._meta.model_name}/{obj.pk}" if obj else "",
    )


@receiver(user_logged_in)
def login_ok(sender, user, **kwargs):
    record(user, "login.accepted")


@receiver(user_logged_out)
def logout(sender, user, **kwargs):
    if user:
        record(user, "logout")


@receiver(user_login_failed)
def login_failed(sender, credentials, **kwargs):
    Audit.objects.create(
        actor=str(credentials.get("username", ""))[:150], event="login.denied"
    )
