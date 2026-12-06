"""Self-service privacy portal for personal data exports and audited anonymisation."""

import json

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from ..security.audit import record
from ..models import Account, Grade
from ..pdf import build_simple_pdf
from ..security import revoke_user_sessions


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def privacy_portal(request):
    """Let users export their data or request anonymisation, and let IT process requests."""
    user = request.user
    if request.method == "POST":
        action = request.POST.get("action", "")

        if action == "request_erasure":
            person = Account.objects.select_for_update().get(pk=user.pk)
            if person.erasure_requested_at is None:
                person.erasure_requested_at = timezone.now()
                person.save(update_fields=["erasure_requested_at"])
                record(person, "privacy.erasure_requested", obj=person, request=request)
            return redirect("privacy_portal")

        if action == "execute_erasure" and user.administrator:
            target_id = request.POST.get("account_id")
            target = get_object_or_404(Account.objects.select_for_update(), pk=target_id)
            if target.pk == user.pk or target.administrator:
                raise PermissionDenied
            target.first_name = "Anonymized"
            target.last_name = f"User-{target.pk}"
            target.email = f"anonymized-{target.pk}@erased.invalid"
            target.is_active = False
            target.anonymized_at = timezone.now()
            target.set_unusable_password()
            target.save()
            revoke_user_sessions(target)
            record(user, "privacy.account_anonymized", obj=target, request=request)
            return redirect("privacy_portal")

    if user.administrator:
        pending_erasures = Account.objects.filter(
            erasure_requested_at__isnull=False, anonymized_at__isnull=True
        )
    else:
        pending_erasures = Account.objects.none()

    return render(
        request,
        "privacy/portal.html",
        {"person": user, "pending_erasures": pending_erasures},
    )


@login_required
def privacy_export(request):
    """Download the signed-in user's own account data as JSON or PDF."""
    user = request.user
    fmt = request.GET.get("format", "json").lower()

    grades = list(
        Grade.objects.filter(submission__student=user, status=Grade.PUBLISHED).values(
            "submission__assignment__offering__course__code",
            "submission__assignment__title",
            "mark",
            "status",
        )
    )
    enrolments = list(
        user.membership_set.values(
            "offering__course__code", "offering__section", "role", "status"
        )
    )
    payload = {
        "username": user.username,
        "full_name": user.get_full_name(),
        "email": user.email,
        "role": user.effective_role,
        "department": user.department.name if user.department else None,
        "enrolments": enrolments,
        "published_grades": grades,
    }
    record(
        user,
        "privacy.data_exported",
        obj=user,
        request=request,
        details={"format": fmt},
    )

    if fmt == "pdf":
        lines = [
            f"University Code: {user.username}",
            f"Full Name: {user.get_full_name() or user.username}",
            f"Email: {user.email or 'Not set'}",
            f"Role: {user.effective_role}",
            f"Department: {user.department.name if user.department else 'None'}",
            "",
            f"Enrolments ({len(enrolments)}):",
        ]
        for row in enrolments:
            lines.append(
                f"- {row['offering__course__code']} ({row['offering__section']}): "
                f"{row['role']} [{row['status']}]"
            )
        lines.append("")
        lines.append(f"Published Grades ({len(grades)}):")
        for grade in grades:
            lines.append(
                f"- {grade['submission__assignment__offering__course__code']} | "
                f"{grade['submission__assignment__title']}: {grade['mark']}"
            )

        pdf_bytes = build_simple_pdf("CampusShield LMS - Personal Data Export", lines)
        resp = HttpResponse(pdf_bytes, content_type="application/pdf")
        resp["Content-Disposition"] = 'attachment; filename="personal-data-export.pdf"'
        return resp

    resp = HttpResponse(
        json.dumps(payload, indent=2, default=str),
        content_type="application/json",
    )
    resp["Content-Disposition"] = 'attachment; filename="personal-data-export.json"'
    return resp
