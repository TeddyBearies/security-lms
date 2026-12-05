from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone

from ..events import record
from ..forms import AccountForm, CourseForm, OfferingForm, ScopeForm, StaffForm
from ..models import Account, Audit, Course, Membership, Offering


def registry_access(view):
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
    return render(request, "lms/registry.html")


@registry_access
def create_record(request, kind):
    user = request.user
    if not user.department_manager:
        raise PermissionDenied
    form_type = AccountForm if kind == "account" else CourseForm
    form = form_type(request.POST if request.method == "POST" else None)
    if form.is_valid():
        obj = form.save(commit=False)
        obj.department = user.department
        if kind == "account":
            obj.set_unusable_password()
        obj.save()
        record(user, kind + ".created", obj)
        return redirect("registry")
    if kind == "account":
        return render(request, "auth/register.html", {
            "form": form, "account_title": "Create an account",
            "fields_template": "lms/bound_fields.html", "button_label": "Create account",
            "cancel_url": reverse("registry"),
        })
    return render(request, "lms/form.html", {"form": form, "title": "Create course"})


@registry_access
def offering(request):
    if not request.user.department_manager:
        raise PermissionDenied
    form = OfferingForm(request.POST if request.method == "POST" else None)
    form.fields["course"].queryset = Course.objects.filter(
        department=request.user.department
    )
    if form.is_valid():
        record(request.user, "offering.created", form.save())
        return redirect("registry")
    return render(
        request, "lms/form.html", {"form": form, "title": "Open a course section"}
    )


@registry_access
def membership(request, read_only=False):
    user = request.user
    form = ScopeForm(request.POST if request.method == "POST" else None)
    people = Account.objects.exclude(pk=user.pk)
    offerings = Offering.objects.all()
    if read_only:
        if not user.administrator:
            raise PermissionDenied
        roles = [Membership.EXAMINER, Membership.SUMMARY]
    else:
        if not user.department_manager:
            raise PermissionDenied
        people = people.filter(department=user.department)
        offerings = offerings.filter(course__department=user.department)
        roles = [Membership.STUDENT, Membership.TEACHER]
    form.fields["role"].choices = [(role, role.title()) for role in roles]
    form.fields["account"].queryset = people
    form.fields["offering"].queryset = offerings
    if form.is_valid():
        data = form.cleaned_data
        fields = {key: data[key] for key in ("account", "offering", "role")}
        # Serialise changes even when this is the student's first enrolment.
        Account.objects.select_for_update().get(pk=data["account"].pk)
        fields["status"] = Membership.ACTIVE
        if data["action"] == "grant":
            _, changed = Membership.objects.get_or_create(**fields)
        else:
            changed = Membership.objects.filter(**fields).update(
                status=Membership.WITHDRAWN, ended_at=timezone.now()
            )
        if changed:
            record(
                user,
                f"{data['role']}.{data['action']}.account.{data['account'].pk}",
                data["offering"],
            )
        return redirect("registry")
    title = "Manage read-only course access" if read_only else "Manage course access"
    return render(request, "lms/form.html", {"form": form, "title": title})


@registry_access
def staff(request):
    if not request.user.administrator:
        raise PermissionDenied
    form = StaffForm(request.POST if request.method == "POST" else None)
    form.fields["account"].queryset = Account.objects.exclude(pk=request.user.pk)
    if form.is_valid():
        data = form.cleaned_data
        target = data["account"]
        granted = data["action"] == "grant"
        setattr(target, data["privilege"], granted)
        target.save(update_fields=[data["privilege"]])
        if not granted:
            # Deactivating an account or revoking privileges immediately kills active sessions & JWTs.
            from ..jwt_auth import revoke_user_sessions_and_tokens

            revoke_user_sessions_and_tokens(target)
        record(request.user, f"{data['privilege']}.{data['action']}", target, request=request)
        return redirect("registry")
    return render(
        request, "lms/form.html", {"form": form, "title": "Manage staff access"}
    )


@login_required
def audit(request):
    """CISO Security & Health Dashboard with structured JSON log export (M10-01, M10-02)."""
    if not (request.user.administrator or request.user.audit_reader):
        raise PermissionDenied

    events = list(Audit.objects.order_by("-pk")[:200])
    if request.GET.get("format") == "json":
        from django.http import JsonResponse

        return JsonResponse(
            {"events": [e.as_structured_dict() for e in events]},
            json_dumps_params={"indent": 2},
        )

    from django.contrib.sessions.models import Session
    from ..models import BackupStatus, RefreshTokenFamily

    since_24h = timezone.now() - timezone.timedelta(hours=24)
    metrics = {
        "failed_logins_24h": Audit.objects.filter(
            event__in=["login.denied", "login.mfa_denied", "login.rate_limited"],
            created__gte=since_24h,
        ).count(),
        "rbac_denials_24h": Audit.objects.filter(
            event="access.denied", created__gte=since_24h
        ).count(),
        "token_replay_alerts_24h": Audit.objects.filter(
            event="token.replay_detected", created__gte=since_24h
        ).count(),
        "active_sessions": Session.objects.filter(expire_date__gte=timezone.now()).count(),
        "active_token_families": RefreshTokenFamily.objects.filter(
            revoked=False, expires_at__gte=timezone.now()
        ).count(),
        "latest_backup": BackupStatus.objects.order_by("-checked_at").first(),
    }
    return render(
        request, "lms/audit.html", {"events": events, "metrics": metrics}
    )
