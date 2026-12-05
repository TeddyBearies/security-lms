from axes.utils import reset as reset_axes
from django.contrib.auth.views import PasswordResetConfirmView
from django.db import transaction
from django.http import HttpResponse
from django.urls import reverse_lazy

from ..events import record
from ..security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_rate_limit_failure,
)
from ..security.tokens import revoke_user_sessions_and_tokens


class RecoveryConfirm(PasswordResetConfirmView):
    template_name = "lms/recover.html"
    success_url = reverse_lazy("two_factor:login")

    def dispatch(self, request, *args, **kwargs):
        # Throttle repeated probes against invalid recovery URLs using the same
        # sliding-window rate limiter we use for API authentication.
        allowed, wait_seconds = check_rate_limit("recovery", request)
        if not allowed:
            record(
                "anonymous",
                "recovery.rate_limited",
                request=request,
                outcome="DENIED",
                details={"retry_after": wait_seconds},
            )
            response = HttpResponse("Too many recovery attempts. Try again later.", status=429)
            response["Retry-After"] = str(wait_seconds)
            return response
        response = super().dispatch(request, *args, **kwargs)
        # Only penalise invalid or expired token guesses; a legitimate user who already
        # presented a valid single-use link can retry a weak password cleanly.
        if not getattr(self, "validlink", False) and response.status_code == 200:
            record_rate_limit_failure("recovery", request)
        return response

    @transaction.atomic
    def form_valid(self, form):
        response = super().form_valid(form)
        reset_axes(username=self.user.get_username())
        clear_rate_limit("recovery", self.request)
        revoke_user_sessions_and_tokens(self.user)
        record(self.user, "recovery.completed", request=self.request)
        return response
