from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import HttpResponseForbidden, HttpResponseNotFound
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from ..events import record
from ..forms import AccountCorrectionForm, CourseCorrectionForm
from ..models import Account, Audit, Course, Membership


def ordinary_accounts(department_id):
    staff_grants = Membership.objects.filter(status=Membership.ACTIVE).exclude(
        role=Membership.STUDENT
    )
    return Account.objects.filter(
        department_id=department_id,
        administrator=False,
        manager=False,
        audit_reader=False,
        is_staff=False,
        is_superuser=False,
    ).exclude(pk__in=staff_grants.values("account_id"))


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def profile(request):
    person = request.user
    if request.method == "POST":
        person = Account.objects.select_for_update().get(pk=person.pk)
    can_request = person.department_id is not None and ordinary_accounts(
        person.department_id
    ).filter(pk=person.pk).exists()
    if request.method == "POST":
        if not can_request:
            return HttpResponseForbidden()
        if person.correction_requested_at is None:
            person.correction_requested_at = timezone.now()
            person.save(update_fields=["correction_requested_at"])
            record(person, "profile.correction_requested", person)
        return redirect("profile")
    return render(
        request, "lms/profile.html", {"person": person, "can_request": can_request}
    )


@login_required
def directory(request):
    if not request.user.department_manager:
        return HttpResponseForbidden()
    dept = request.user.department_id
    people = ordinary_accounts(dept).order_by(
        F("correction_requested_at").asc(nulls_last=True), "username"
    )
    courses = Course.objects.filter(department_id=dept).order_by("code")
    return render(
        request, "lms/corrections.html", {"people": people, "courses": courses}
    )


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def correct(request, kind, pk):
    user = request.user
    account_edit = kind == "account"
    model = Account if account_edit else Course
    target = None
    if user.department_manager:
        scoped = model.objects.filter(department_id=user.department_id)
        if request.method == "POST":
            scoped = scoped.select_for_update()
        target = scoped.filter(pk=pk).first()
        # Grant writers lock the account too. Check staff status after acquiring that lock.
        if account_edit and target is not None:
            if not ordinary_accounts(user.department_id).filter(pk=pk).exists():
                target = None
    if target is None:
        if request.method == "POST":
            Audit.objects.create(
                actor=user.username,
                event=f"{kind}.correction_denied",
                record=f"{kind}/{pk}"[:100],
            )
        if user.department_manager:
            return HttpResponseNotFound()
        return HttpResponseForbidden()

    form_type = AccountCorrectionForm if account_edit else CourseCorrectionForm
    label = target.username if account_edit else target.code
    form = form_type(request.POST if request.method == "POST" else None, instance=target)
    context = {"title": f"Correct {kind} · {label}", "form": form}
    template = "lms/form.html"
    if account_edit:
        template = "admin/edit_student.html"
        context.update(
            account_layout="layouts/site.html", account_title=context["title"],
            fields_template="lms/bound_fields.html", button_label="Save changes",
            cancel_url=reverse("corrections"),
        )
    if form.is_valid():
        changed = [name for name in form.Meta.fields if name in form.changed_data]
        had_request = account_edit and target.correction_requested_at is not None
        if changed:
            try:
                with transaction.atomic():
                    target.save(update_fields=changed)
            except IntegrityError:
                if account_edit or not Course.objects.exclude(pk=pk).filter(
                    code=target.code
                ).exists():
                    raise
                form.add_error("code", "A course already uses this code.")
                return render(request, template, context)
            record(user, f"{kind}.corrected", target)
        if account_edit and (changed or had_request):
            record(user, "account.identity_verified", target)
        if had_request:
            target.correction_requested_at = None
            target.save(update_fields=["correction_requested_at"])
            record(user, "profile.correction_closed", target)
        return redirect("corrections")
    return render(request, template, context)
