"""Structured JSON audit logging for web, API, auth and RBAC events (M10-01)."""

import json
import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

from .models import Audit
from .security import client_ip

security_logger = logging.getLogger("campusshield.audit")


def record(user, event, obj=None, request=None, outcome="SUCCESS", details=None):
    """Write one structured, tamper-resistant row to lms_audit and emit JSON logs."""
    actor = user.get_username() if user and hasattr(user, "get_username") else str(user or "anonymous")
    role = ""
    if user and hasattr(user, "effective_role") and getattr(user, "is_authenticated", False):
        role = user.effective_role

    if obj is None:
        resource = ""
    elif isinstance(obj, str):
        resource = obj[:100]
    else:
        resource = f"{obj._meta.model_name}/{obj.pk}"

    ip = client_ip(request) if request is not None else ""
    entry = Audit.objects.create(
        actor=actor[:150],
        role=role[:32],
        event=event[:64],
        record=resource[:100],
        ip_address=ip[:64],
        outcome=outcome[:20],
        details=details or {},
    )
    security_logger.info(json.dumps(entry.as_structured_dict(), sort_keys=True))
    return entry


@receiver(user_logged_in)
def login_ok(sender, user, request=None, **kwargs):
    record(user, "login.accepted", request=request, outcome="SUCCESS")


@receiver(user_logged_out)
def logout(sender, user, request=None, **kwargs):
    if user:
        record(user, "logout", request=request, outcome="SUCCESS")


@receiver(user_login_failed)
def login_failed(sender, credentials, request=None, **kwargs):
    username = str((credentials or {}).get("username", ""))[:150]
    record(username, "login.denied", request=request, outcome="DENIED")
