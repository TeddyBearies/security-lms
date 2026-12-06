"""Academic Registry, staff access management, and security audit dashboard views."""

from functools import wraps
import socket

import qrcode
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.tokens import default_token_generator
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from ..security.audit import record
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


def _account_badges(account):
    """Return human-readable role tags for directory tables."""
    tags = []
    if account.administrator:
        tags.append(("IT Admin", "status-badge"))
    if account.department_manager:
        tags.append(("Dept Manager", "status-badge"))
    if account.audit_reader:
        tags.append(("Audit Reader", "status-badge-neutral"))
    if not tags:
        tags.append((account.get_role_display(), "status-badge-neutral"))
    return tags


def _account_status_label(account):
    if not account.is_active:
        return "Disabled"
    if not account.has_usable_password():
        return "Needs activation link"
    return "Active"


def _can_issue_web_activation(manager, account):
    """Allow department managers to issue activation QR links for ordinary department accounts."""
    if not manager.department_manager or not account.is_active:
        return False
    if account.department_id != manager.department_id:
        return False
    return not (
        account.is_staff
        or account.is_superuser
        or account.administrator
        or account.manager
        or account.audit_reader
        or account.role in {Account.ROLE_ADMIN, Account.ROLE_APPROVER}
        or any(
            membership.status == Membership.ACTIVE
            and membership.role in {Membership.EXAMINER, Membership.SUMMARY}
            for membership in account.membership_set.all()
        )
    )


def _local_lan_ip():
    """Return this host's LAN IP so phones on the same Wi-Fi can scan local dev QR codes."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return None


def _activation_qr(url):
    """Return the size and filled squares for an inline QR code."""
    qr = qrcode.QRCode(border=4)
    qr.add_data(url)
    modules = qr.get_matrix()
    path = "".join(
        f"M{x} {y}h1v1h-1z"
        for y, row in enumerate(modules)
        for x, filled in enumerate(row)
        if filled
    )
    return {"size": len(modules), "path": path}


@registry_access
def registry(request):
    """Role-scoped Registry hub with clear actions and live directory tables."""
    user = request.user
    context = {}

    if user.department_manager:
        dept = user.department_id
        dept_accounts = (
            Account.objects.filter(department_id=dept)
            .prefetch_related("membership_set__offering__course")
            .order_by("username")
        )
        dept_courses = (
            Course.objects.filter(department_id=dept)
            .prefetch_related("offering_set")
            .order_by("code")
        )
        dept_sections = (
            Offering.objects.filter(course__department_id=dept)
            .select_related("course")
            .order_by("course__code", "section")
        )
        account_rows = []
        for acc in dept_accounts:
            active_mems = [
                f"{m.offering.course.code} ({m.get_role_display()})"
                for m in acc.membership_set.all()
                if m.status == Membership.ACTIVE
            ]
            account_rows.append(
                {
                    "account": acc,
                    "status": _account_status_label(acc),
                    "roles": ", ".join(active_mems) if active_mems else "Not enrolled yet",
                    "can_activate": _can_issue_web_activation(user, acc),
                }
            )
        context["dept_accounts"] = account_rows
        context["dept_courses"] = dept_courses
        context["dept_sections"] = dept_sections
        context["dept_metrics"] = {
            "accounts": len(account_rows),
            "courses": dept_courses.count(),
            "sections": dept_sections.count(),
            "pending_corrections": Account.objects.filter(
                department_id=dept, correction_requested_at__isnull=False
            ).count(),
        }

    if user.administrator:
        all_accounts = (
            Account.objects.select_related("department")
            .order_by("-administrator", "-manager", "-audit_reader", "username")
        )
        staff_rows = [
            {
                "account": acc,
                "badges": _account_badges(acc),
                "status": _account_status_label(acc),
            }
            for acc in all_accounts
        ]
        readonly_memberships = (
            Membership.objects.filter(
                role__in=[Membership.EXAMINER, Membership.SUMMARY],
                status=Membership.ACTIVE,
            )
            .select_related("account", "offering__course")
            .order_by("offering__course__code", "account__username")
        )
        context["staff_rows"] = staff_rows
        context["readonly_memberships"] = readonly_memberships
        context["it_metrics"] = {
            "total_accounts": len(staff_rows),
            "privileged_staff": sum(
                1
                for acc in all_accounts
                if acc.administrator or acc.manager or acc.audit_reader
            ),
            "readonly_assignments": readonly_memberships.count(),
            "disabled_accounts": sum(1 for acc in all_accounts if not acc.is_active),
        }

    return render(request, "registry/index.html", context)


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
        if is_account:
            messages.success(
                request,
                f"Created account '{obj.username}' in {user.department}. "
                "Next: click 'Issue QR link' on their row to activate their password, and enroll them in a course section.",
            )
        else:
            messages.success(
                request,
                f"Created course '{obj.code} — {obj.title}'. "
                "Next: open a term section so students and teachers can be enrolled.",
            )
        return redirect("registry")

    if is_account:
        existing_accounts = Account.objects.filter(
            department_id=user.department_id
        ).order_by("username")
        reference_table = {
            "heading": f"Existing accounts in {user.department}",
            "columns": ["Username", "Name", "Email", "Status"],
            "rows": [
                [a.username, a.get_full_name() or "—", a.email or "—", _account_status_label(a)]
                for a in existing_accounts
            ],
            "empty": "No accounts in this department yet.",
        }
        lead = (
            f"Add a new student or teacher account to {user.department}. "
            "Passwords start inactive by security policy—after creating the account, "
            "enroll them in a course section and have a Recovery Operator generate a 15-minute activation link."
        )
    else:
        existing_courses = Course.objects.filter(
            department_id=user.department_id
        ).order_by("code")
        reference_table = {
            "heading": f"Existing courses in {user.department}",
            "columns": ["Code", "Title", "Description"],
            "rows": [
                [c.code, c.title, (c.description[:80] + "…") if len(c.description) > 80 else (c.description or "—")]
                for c in existing_courses
            ],
            "empty": "No courses created in this department yet.",
        }
        lead = (
            f"Define a course template in {user.department} (for example, KH6000CMD). "
            "Once created, open a course section (term) so students and teachers can enroll."
        )

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Create a student or teacher account" if is_account else "Create a course",
            "lead": lead,
            "submit_label": "Create account" if is_account else "Create course",
            "cancel_url": reverse("registry"),
            "back_url": reverse("registry"),
            "back_label": "Academic registry",
            "reference_table": reference_table,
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
    ).order_by("code")
    if form.is_valid():
        created = form.save()
        record(request.user, "offering.created", created, request=request)
        messages.success(
            request,
            f"Opened section '{created}'. You can now enroll students and assign teachers to it.",
        )
        return redirect("registry")

    existing_sections = (
        Offering.objects.filter(course__department=request.user.department)
        .select_related("course")
        .order_by("course__code", "section")
    )
    reference_table = {
        "heading": f"Open sections in {request.user.department}",
        "columns": ["Course", "Title", "Section"],
        "rows": [[o.course.code, o.course.title, o.section] for o in existing_sections],
        "empty": "No sections open yet.",
    }

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Open a course section",
            "lead": "Create a term or class section under one of your department's courses so students and teachers can enroll.",
            "submit_label": "Open section",
            "cancel_url": reverse("registry"),
            "back_url": reverse("registry"),
            "back_label": "Academic registry",
            "reference_table": reference_table,
        },
    )


@registry_access
def membership(request, read_only=False):
    """Grant or revoke course roles (student/teacher for managers; examiner/summary for IT)."""
    user = request.user
    form = ScopeForm(request.POST if request.method == "POST" else None)
    people = Account.objects.exclude(pk=user.pk).select_related("department").order_by("username")
    offerings = Offering.objects.select_related("course").order_by("course__code", "section")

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
            verb = "Granted" if data["action"] == "grant" else "Revoked"
            messages.success(
                request,
                f"{verb} {data['role'].title()} access for '{data['account'].username}' on {data['offering']}.",
            )
        else:
            messages.info(
                request,
                f"No change needed—'{data['account'].username}' already had that state on {data['offering']}.",
            )
        return redirect("registry")

    current_memberships = (
        Membership.objects.filter(
            status=Membership.ACTIVE,
            role__in=allowed_roles,
            offering__in=offerings,
        )
        .select_related("account", "offering__course")
        .order_by("offering__course__code", "role", "account__username")
    )
    if read_only:
        title = "Manage read-only course access"
        lead = (
            "Assign or revoke read-only oversight roles across any course section. "
            "Examiners can review submissions and marks without editing; Summary viewers see only high-level course info."
        )
        table_heading = "Current active read-only assignments"
    else:
        title = "Enroll students & assign teachers"
        lead = (
            f"Grant or revoke Student or Teacher access on course sections in {user.department}. "
            "Choose a person, course section, role, and whether to grant or revoke."
        )
        table_heading = f"Current active enrollments in {user.department}"

    reference_table = {
        "heading": table_heading,
        "columns": ["Person", "Name", "Course section", "Role"],
        "rows": [
            [
                m.account.username,
                m.account.get_full_name() or "—",
                str(m.offering),
                m.get_role_display(),
            ]
            for m in current_memberships
        ],
        "empty": "No active assignments yet.",
    }

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": title,
            "lead": lead,
            "submit_label": "Apply access change",
            "cancel_url": reverse("registry"),
            "back_url": reverse("registry"),
            "back_label": "Academic registry",
            "reference_table": reference_table,
        },
    )


@registry_access
def staff(request):
    """Enable or disable staff roles or account active status (IT administrators only)."""
    if not request.user.administrator:
        raise PermissionDenied

    form = StaffForm(request.POST if request.method == "POST" else None)
    form.fields["account"].queryset = (
        Account.objects.exclude(pk=request.user.pk)
        .select_related("department")
        .order_by("username")
    )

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
        verb = "Enabled" if granted else "Disabled"
        extra = " Active browser sessions were terminated immediately." if not granted else ""
        messages.success(
            request,
            f"{verb} '{privilege}' for '{target.username}'.{extra}",
        )
        return redirect("registry")

    all_accounts = Account.objects.select_related("department").order_by("username")
    reference_table = {
        "heading": "Current staff privileges & account status",
        "columns": ["Username", "Name", "Department", "Privileges", "Status"],
        "rows": [
            [
                a.username,
                a.get_full_name() or "—",
                a.department.name if a.department_id else "—",
                ", ".join(label for label, _ in _account_badges(a)),
                _account_status_label(a),
            ]
            for a in all_accounts
        ],
        "empty": "No accounts found.",
    }

    return render(
        request,
        "pages/form.html",
        {
            "form": form,
            "title": "Manage staff access",
            "lead": (
                "Grant or revoke system-wide privileges (Department Manager, IT Administrator, Audit Reader) "
                "or disable an account. Disabling any role or account terminates its active browser sessions immediately."
            ),
            "submit_label": "Apply privilege change",
            "cancel_url": reverse("registry"),
            "back_url": reverse("registry"),
            "back_label": "Academic registry",
            "reference_table": reference_table,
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


@registry_access
def issue_activation(request, pk):
    """Issue a 15-minute single-use activation QR code and link after in-person ID verification."""
    user = request.user
    target = get_object_or_404(Account.objects.select_related("department"), pk=pk)
    if not _can_issue_web_activation(user, target):
        raise PermissionDenied

    context = {
        "target": target,
        "needs_activation": not target.has_usable_password(),
        "is_staff_account": target.role == Account.ROLE_FACULTY,
    }

    if request.method == "POST":
        if request.POST.get("identity_verified") != "on":
            context["error"] = (
                "Confirm that you checked this person's university ID in person first."
            )
        else:
            path = reverse(
                "recovery",
                kwargs={
                    "uidb64": urlsafe_base64_encode(force_bytes(target.pk)),
                    "token": default_token_generator.make_token(target),
                },
            )
            full_url = request.build_absolute_uri(path)
            host = request.get_host()
            if settings.LOCAL and host.startswith(("localhost", "127.0.0.1")):
                lan_ip = _local_lan_ip()
                if lan_ip and lan_ip in settings.ALLOWED_HOSTS:
                    port = f":{host.split(':', 1)[1]}" if ":" in host else ""
                    full_url = f"{request.scheme}://{lan_ip}{port}{path}"
            record(
                user,
                "recovery.issued",
                obj=target,
                request=request,
                details={"via": "registry_qr"},
            )
            context["activation_url"] = full_url
            context["qr"] = _activation_qr(full_url)

    return render(request, "registry/activation.html", context)
