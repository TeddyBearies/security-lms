"""Account profile, password recovery, and CSRF error views."""

from axes.utils import reset as reset_axes
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import PasswordResetConfirmView
from django.db import transaction
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from ..security.audit import record
from ..models import Account
from ..security.permissions import ordinary_accounts
from ..security import revoke_user_sessions
from ..security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_rate_limit_failure,
)


class RecoveryConfirm(PasswordResetConfirmView):
    """Redeem the link printed by recovery_link or shown by Registry during activation."""

    template_name = "auth/recover.html"
    success_url = reverse_lazy("two_factor:login")

    def dispatch(self, request, *args, **kwargs):
        # Slow down repeated guesses against invalid recovery links.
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
        # Only count invalid or expired links as failures so someone with a real
        # link can fix a weak password typo without getting locked out.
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


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def profile(request):
    """Show the signed-in user's profile and let ordinary accounts request a correction."""
    person = request.user
    if request.method == "POST":
        person = Account.objects.select_for_update().get(pk=person.pk)

    can_request = (
        person.department_id is not None
        and ordinary_accounts(person.department_id).filter(pk=person.pk).exists()
    )
    if request.method == "POST":
        if not can_request:
            return HttpResponseForbidden()
        if person.correction_requested_at is None:
            person.correction_requested_at = timezone.now()
            person.save(update_fields=["correction_requested_at"])
            record(person, "profile.correction_requested", person, request=request)
        return redirect("profile")

    return render(
        request,
        "accounts/profile.html",
        {"person": person, "can_request": can_request},
    )


def csrf_failure(request, reason=""):
    """Log blocked CSRF form submissions and show a clear recovery message."""
    if getattr(request, "user", None) and request.user.is_authenticated:
        actor = request.user
    else:
        actor = "anonymous"
    record(
        actor,
        "csrf.denied",
        obj=request.path[:100],
        request=request,
        outcome="DENIED",
        details={"reason": str(reason)[:120]},
    )
    return render(request, "pages/csrf_error.html", status=403)
