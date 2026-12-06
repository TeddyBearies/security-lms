"""Department Registry views for verified account and course corrections."""

from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import HttpResponseForbidden, HttpResponseNotFound
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_http_methods

from ..security.audit import record
from ..forms import AccountCorrectionForm, CourseCorrectionForm
from ..models import Account, Course
from ..security.permissions import ordinary_accounts


@login_required
def directory(request):
    """List ordinary accounts (open requests first) and courses in the manager's department."""
    if not request.user.department_manager:
        return HttpResponseForbidden()

    dept = request.user.department_id
    people = ordinary_accounts(dept).order_by(
        F("correction_requested_at").asc(nulls_last=True), "username"
    )
    courses = Course.objects.filter(department_id=dept).order_by("code")
    return render(
        request,
        "registry/corrections.html",
        {"people": people, "courses": courses},
    )


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def correct(request, kind, pk):
    """Apply a department-scoped correction to an ordinary account or course."""
    user = request.user
    is_account = kind == "account"
    model = Account if is_account else Course

    target = None
    if user.department_manager:
        scoped = model.objects.filter(department_id=user.department_id)
        if request.method == "POST":
            scoped = scoped.select_for_update()
        target = scoped.filter(pk=pk).first()
        # Check ordinary-account status after locking so a concurrent staff grant isn't missed.
        if is_account and target is not None:
            if not ordinary_accounts(user.department_id).filter(pk=pk).exists():
                target = None

    if target is None:
        if request.method == "POST":
            record(
                user,
                f"{kind}.correction_denied",
                obj=f"{kind}/{pk}",
                request=request,
                outcome="DENIED",
            )
        if user.department_manager:
            return HttpResponseNotFound()
        return HttpResponseForbidden()

    form_type = AccountCorrectionForm if is_account else CourseCorrectionForm
    label = target.username if is_account else target.code
    form = form_type(
        request.POST if request.method == "POST" else None,
        instance=target,
    )
    context = {
        "title": f"Correct {kind} · {label}",
        "form": form,
        "submit_label": "Save changes",
        "cancel_url": reverse("corrections"),
    }

    if form.is_valid():
        changed = [name for name in form.Meta.fields if name in form.changed_data]
        had_request = is_account and target.correction_requested_at is not None

        if changed:
            try:
                with transaction.atomic():
                    target.save(update_fields=changed)
            except IntegrityError:
                if is_account or not Course.objects.exclude(pk=pk).filter(
                    code=target.code
                ).exists():
                    raise
                form.add_error("code", "A course already uses this code.")
                return render(request, "pages/form.html", context)
            record(user, f"{kind}.corrected", target, request=request)

        if is_account and (changed or had_request):
            record(user, "account.identity_verified", target, request=request)
        if had_request:
            target.correction_requested_at = None
            target.save(update_fields=["correction_requested_at"])
            record(user, "profile.correction_closed", target, request=request)

        return redirect("corrections")

    return render(request, "pages/form.html", context)
