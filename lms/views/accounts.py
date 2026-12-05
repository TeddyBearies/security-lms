"""Password recovery view with sliding-window rate limiting and session revocation."""

from axes.utils import reset as reset_axes
from django.contrib.auth.views import PasswordResetConfirmView
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import render
from django.urls import reverse_lazy

from ..events import record
from ..security import revoke_user_sessions
from ..security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_rate_limit_failure,
)


class RecoveryConfirm(PasswordResetConfirmView):
    template_name = "lms/recover.html"
    success_url = reverse_lazy("two_factor:login")

    def dispatch(self, request, *args, **kwargs):
        # Throttle repeated guesses against invalid recovery links.
        allowed, wait_seconds = check_rate_limit("recovery", request)
        if not allowed:
            record(
                "anonymous",
                "recovery.rate_limited",
                request=request,
                outcome="DENIED",
                details={"retry_after": wait_seconds},
            )
            response = HttpResponse(
                "Too many recovery attempts. Try again later.", status=429
            )
            response["Retry-After"] = str(wait_seconds)
            return response

        response = super().dispatch(request, *args, **kwargs)
        # Only penalise invalid/expired token guesses; legitimate users with a
        # valid single-use link can retry a weak password cleanly.
        if not getattr(self, "validlink", False) and response.status_code == 200:
            record_rate_limit_failure("recovery", request)
        return response

    @transaction.atomic
    def form_valid(self, form):
        response = super().form_valid(form)
        reset_axes(username=self.user.get_username())
        clear_rate_limit("recovery", self.request)
        revoke_user_sessions(self.user)
        record(self.user, "recovery.completed", request=self.request)
        return response


def csrf_failure(request, reason=""):
    """Log blocked cross-site request forgeries to the append-only audit trail."""
    actor = request.user if getattr(request, "user", None) and request.user.is_authenticated else "anonymous"
    record(
        actor,
        "csrf.denied",
        obj=request.path[:100],
        request=request,
        outcome="DENIED",
        details={"reason": str(reason)[:120]},
    )
    return render(request, "lms/csrf_error.html", status=403)
