"""Views and middleware call record() for actions such as grade changes and access denials.
LmsConfig.ready loads the sign-in and sign-out signal handlers below. Registry reads
the resulting Audit rows for its audit dashboard.
"""

import json
import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver

from ..models import Audit
from .fingerprint import client_ip

security_logger = logging.getLogger("campusshield.audit")


def record(user, event, obj=None, request=None, outcome="SUCCESS", details=None, role=None):
    """Save one structured row to lms_audit and emit the same JSON line to the audit logger."""
    if user and hasattr(user, "get_username"):
        actor = user.get_username()
    else:
        actor = str(user or "anonymous")

    if role is None:
        if user and hasattr(user, "effective_role") and getattr(user, "is_authenticated", False):
            role = user.effective_role
        else:
            role = ""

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
def record_login(sender, user, request=None, **kwargs):
    record(user, "login.accepted", request=request, outcome="SUCCESS")


@receiver(user_logged_out)
def record_logout(sender, user, request=None, **kwargs):
    if user:
        record(user, "logout", request=request, outcome="SUCCESS")


@receiver(user_login_failed)
def record_login_failure(sender, credentials, request=None, **kwargs):
    username = str((credentials or {}).get("username", ""))[:150]
    record(username, "login.denied", request=request, outcome="DENIED")
