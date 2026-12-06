"""Academic Registry, staff access management, and security audit dashboard views."""

from functools import wraps

from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone

from ..events import record
from ..forms import AccountForm, CourseForm, OfferingForm, ScopeForm, StaffForm
from ..models import Account, Audit, BackupStatus, Course, Membership, Offering
from ..security import revoke_user_sessions


def registry_access(view):
    """Require a signed-in IT administrator or department manager inside a transaction."""
    @login_required
    @transaction.atomic
    @wraps(view)
    def checked(request, *args, **kwargs):
        if not (request.user.administrator or request.user.department_manager):
            raise PermissionDenied
        return view(request, *args, **kwargs)

    return checked


@registry_access
def registry(request):
    return render(request, "registry/index.html")


@registry_access
def create_record(request, kind):
    """Create a new account or course inside the department manager's department."""
    user = request.user
    if not user.department_manager:
        raise PermissionDenied

    is_account = kind == "account"
    form_type = AccountForm if is_account else CourseForm
    form = form_type(request.POST if request.method == "POST" else None)

    if form.is_valid():
        obj = form.save(commit=False)
        obj.department = user.department
        if is_account:
            obj.set_unusable_password()
        obj.save()
        record(user, f"{kind}.created", obj, request=request)
        return redirect("registry")

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Create an account" if is_account else "Create course",
            "submit_label": "Create account" if is_account else "Save",
            "cancel_url": reverse("registry"),
        },
    )


@registry_access
def offering(request):
    """Open a new section for a course in the manager's department."""
    if not request.user.department_manager:
        raise PermissionDenied

    form = OfferingForm(request.POST if request.method == "POST" else None)
    form.fields["course"].queryset = Course.objects.filter(
        department=request.user.department
    )
    if form.is_valid():
        record(request.user, "offering.created", form.save(), request=request)
        return redirect("registry")

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Open a course section",
            "cancel_url": reverse("registry"),
        },
    )


@registry_access
def membership(request, read_only=False):
    """Grant or revoke course roles (student/teacher for managers; examiner/summary for IT)."""
    user = request.user
    form = ScopeForm(request.POST if request.method == "POST" else None)
    people = Account.objects.exclude(pk=user.pk)
    offerings = Offering.objects.all()

    if read_only:
        if not user.administrator:
            raise PermissionDenied
        allowed_roles = [Membership.EXAMINER, Membership.SUMMARY]
    else:
        if not user.department_manager:
            raise PermissionDenied
        people = people.filter(department=user.department)
        offerings = offerings.filter(course__department=user.department)
        allowed_roles = [Membership.STUDENT, Membership.TEACHER]

    form.fields["role"].choices = [(role, role.title()) for role in allowed_roles]
    form.fields["account"].queryset = people
    form.fields["offering"].queryset = offerings

    if form.is_valid():
        data = form.cleaned_data
        fields = {
            "account": data["account"],
            "offering": data["offering"],
            "role": data["role"],
            "status": Membership.ACTIVE,
        }
        # Lock the target account row so two enrolment edits can't race each other.
        Account.objects.select_for_update().get(pk=data["account"].pk)
        if data["action"] == "grant":
            _, changed = Membership.objects.get_or_create(**fields)
            event_name = "membership.granted"
        else:
            changed = Membership.objects.filter(**fields).update(
                status=Membership.WITHDRAWN, ended_at=timezone.now()
            )
            event_name = "membership.revoked"

        if changed:
            record(
                user,
                event_name,
                data["offering"],
                request=request,
                details={
                    "account_id": data["account"].pk,
                    "username": data["account"].username,
                    "role": data["role"],
                },
            )
        return redirect("registry")

    title = "Manage read-only course access" if read_only else "Manage course access"
    return render(
        request,
        "pages/form.html",
        {"form": form, "title": title, "cancel_url": reverse("registry")},
    )


@registry_access
def staff(request):
    """Enable or disable staff roles or account active status (IT administrators only)."""
    if not request.user.administrator:
        raise PermissionDenied

    form = StaffForm(request.POST if request.method == "POST" else None)
    form.fields["account"].queryset = Account.objects.exclude(pk=request.user.pk)

    if form.is_valid():
        data = form.cleaned_data
        target = data["account"]
        granted = data["action"] == "grant"
        privilege = data["privilege"]

        setattr(target, privilege, granted)
        # Account.save() automatically keeps `role` synced when administrator/manager changes.
        target.save(update_fields=[privilege])
        if not granted:
            # End any open browser sessions right away when access is taken away.
            revoke_user_sessions(target)
        record(
            request.user,
            f"{privilege}.{data['action']}",
            target,
            request=request,
        )
        return redirect("registry")

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Manage staff access",
            "cancel_url": reverse("registry"),
        },
    )


@login_required
def audit(request):
    """Security & audit dashboard with an optional structured JSON export."""
    if not (request.user.administrator or request.user.audit_reader):
        raise PermissionDenied

    events = list(Audit.objects.order_by("-pk")[:200])
    if request.GET.get("format") == "json":
        return JsonResponse(
            {"events": [entry.as_structured_dict() for entry in events]},
            json_dumps_params={"indent": 2},
        )

    since_24h = timezone.now() - timezone.timedelta(hours=24)
    metrics = {
        "failed_logins_24h": Audit.objects.filter(
            event__in=["login.denied", "recovery.rate_limited"],
            created__gte=since_24h,
        ).count(),
        "rbac_denials_24h": Audit.objects.filter(
            event="access.denied", created__gte=since_24h
        ).count(),
        "session_drift_alerts_24h": Audit.objects.filter(
            event="session.device_drift", created__gte=since_24h
        ).count(),
        "active_sessions": Session.objects.filter(
            expire_date__gte=timezone.now()
        ).count(),
        "latest_backup": BackupStatus.objects.order_by("-checked_at").first(),
    }
    return render(
        request,
        "registry/audit.html",
        {"events": events, "metrics": metrics},
    )
