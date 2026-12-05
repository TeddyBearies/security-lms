"""GDPR Data Subject Rights portal and signed Student Transcript views (M04-01, M04-02, M07-04)."""

import csv
import json
from io import StringIO

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from ..events import record
from ..models import Account, Grade, TranscriptRecord
from ..security.tokens import revoke_user_sessions_and_tokens
from ..security.transcripts import build_simple_pdf, verify_transcript_signature
from .api import build_signed_transcript_data


@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def privacy_portal(request):
    """Self-service GDPR Right of Access & Erasure request portal (M07-04)."""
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
            target.national_id = ""
            target.phone_number = ""
            target.disciplinary_notes = ""
            target.is_active = False
            target.anonymized_at = timezone.now()
            target.set_unusable_password()
            target.save()
            revoke_user_sessions_and_tokens(target)
            record(user, "privacy.account_anonymized", obj=target, request=request)
            return redirect("privacy_portal")

    pending_erasures = (
        Account.objects.filter(erasure_requested_at__isnull=False, anonymized_at__isnull=True)
        if user.administrator
        else Account.objects.none()
    )
    return render(
        request,
        "lms/privacy.html",
        {"person": user, "pending_erasures": pending_erasures},
    )


@login_required
def privacy_export(request):
    """Download the signed-in user's own personal data in JSON or PDF format (M07-04)."""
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
        user.membership_set.values("offering__course__code", "offering__section", "role", "status")
    )
    payload = {
        "username": user.username,
        "full_name": user.get_full_name(),
        "email": user.email,
        "role": user.effective_role,
        "department": user.department.name if user.department else None,
        "national_id": user.national_id,
        "phone_number": user.phone_number,
        "enrolments": enrolments,
        "published_grades": grades,
    }
    record(user, "privacy.data_exported", obj=user, request=request, details={"format": fmt})

    if fmt == "pdf":
        lines = [
            f"University Code: {user.username}",
            f"Full Name: {user.get_full_name() or user.username}",
            f"Email: {user.email}",
            f"Role: {user.effective_role}",
            f"Department: {user.department.name if user.department else 'None'}",
            f"Enrolments: {len(enrolments)} | Published Grades: {len(grades)}",
            "",
        ]
        for g in grades:
            lines.append(
                f"- {g['submission__assignment__offering__course__code']} | "
                f"{g['submission__assignment__title']}: {g['mark']} ({g['status']})"
            )
        pdf_bytes = build_simple_pdf("CampusShield LMS - Personal Data Export (PDPL / GDPR)", lines)
        resp = HttpResponse(pdf_bytes, content_type="application/pdf")
        resp["Content-Disposition"] = 'attachment; filename="personal-data-export.pdf"'
        return resp

    resp = HttpResponse(
        json.dumps(payload, indent=2, default=str), content_type="application/json"
    )
    resp["Content-Disposition"] = 'attachment; filename="personal-data-export.json"'
    return resp


@login_required
def transcript_export(request):
    """Export the student's PUBLISHED grades as deterministic CSV, PDF or signed JSON (M04-01, M04-02)."""
    fmt = request.GET.get("format", "csv").lower()
    payload, signature, digest = build_signed_transcript_data(request.user)
    record(
        request.user,
        "transcript.exported",
        obj=f"transcript/{payload['verification_id']}",
        request=request,
        details={"format": fmt},
    )

    if fmt == "pdf":
        lines = [
            f"Student: {payload['student_name']} ({payload['student_code']})",
            f"Issued: {payload['issued_at']}",
            f"Verification ID: {payload['verification_id']}",
            f"SHA-256: {digest}",
            # Wrap the full 88-char base64 Ed25519 signature across two lines so nothing is truncated.
            f"Ed25519 Signature (1/2): {signature[:48]}",
            f"Ed25519 Signature (2/2): {signature[48:]}",
            "",
            "Published Grades:",
        ]
        if not payload["grades"]:
            lines.append("  No published grades yet.")
        for g in payload["grades"]:
            lines.append(
                f"  {g['course_code']} ({g['section']}) - {g['assignment']}: {g['mark']} / {g['maximum']}"
            )
        pdf_bytes = build_simple_pdf("CampusShield LMS - Official Signed Transcript", lines)
        resp = HttpResponse(pdf_bytes, content_type="application/pdf")
        resp["Content-Disposition"] = 'attachment; filename="official-transcript.pdf"'
        return resp

    if fmt == "json":
        resp = HttpResponse(
            json.dumps(
                {"payload": payload, "signature": signature, "payload_sha256": digest},
                indent=2,
            ),
            content_type="application/json",
        )
        resp["Content-Disposition"] = 'attachment; filename="official-transcript.json"'
        return resp

    buf = StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Course Code", "Course Title", "Section", "Assignment", "Mark", "Maximum", "Verification ID"])
    for g in payload["grades"]:
        writer.writerow([
            g["course_code"], g["course_title"], g["section"],
            g["assignment"], g["mark"], g["maximum"], payload["verification_id"],
        ])
    resp = HttpResponse(buf.getvalue(), content_type="text/csv")
    resp["Content-Disposition"] = 'attachment; filename="official-transcript.csv"'
    return resp


@require_http_methods(["GET", "POST"])
def transcript_verify(request):
    """Web form to verify a digitally signed Ed25519 transcript (M04-02 P3)."""
    result = None
    if request.method == "POST":
        raw_json = request.POST.get("transcript_json", "").strip()
        try:
            doc = json.loads(raw_json)
            payload = doc["payload"]
            signature = doc["signature"]
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig_ok = verify_transcript_signature(canonical, signature)
            rec = TranscriptRecord.objects.filter(
                verification_id=payload.get("verification_id")
            ).first()
            reg_ok = bool(rec and rec.signature == signature)
            result = {
                "valid": sig_ok and reg_ok,
                "student_code": payload.get("student_code", ""),
                "issued_at": rec.issued_at if rec else None,
            }
        except (ValueError, KeyError, TypeError):
            result = {"valid": False, "error": "Invalid signed transcript JSON."}
    return render(request, "lms/transcript_verify.html", {"result": result})
