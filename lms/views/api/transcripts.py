"""Ed25519 digitally signed academic transcript export and public verification API."""

import json
from uuid import uuid4

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from pydantic import Field

from ...events import record
from ...models import Account, Grade, TranscriptRecord
from ...security.transcripts import (
    sign_transcript_bytes,
    transcript_public_key_pem,
    verify_transcript_signature,
)
from .common import StrictSchema, jwt_required, parse_json_body


class TranscriptVerifyRequest(StrictSchema):
    verification_id: str = Field(min_length=8, max_length=64)
    payload: dict
    signature: str = Field(min_length=16, max_length=512)


def build_signed_transcript_data(student):
    """Build a deterministic JSON transcript of PUBLISHED grades only and sign it with Ed25519."""
    grades = (
        Grade.objects.filter(submission__student=student, status=Grade.PUBLISHED)
        .select_related("submission__assignment__offering__course")
        .order_by("submission__assignment__offering__course__code", "submission__assignment__title")
    )
    entries = [
        {
            "course_code": grade.submission.assignment.offering.course.code,
            "course_title": grade.submission.assignment.offering.course.title,
            "section": grade.submission.assignment.offering.section,
            "assignment": grade.submission.assignment.title,
            "mark": grade.mark,
            "maximum": grade.submission.assignment.maximum,
            "status": grade.status,
        }
        for grade in grades
    ]
    verification_id = uuid4()
    payload = {
        "verification_id": str(verification_id),
        "institution": "CampusShield LMS",
        "student_code": student.username,
        "student_name": student.get_full_name() or student.username,
        "issued_at": timezone.now().isoformat(),
        "grades": entries,
    }
    # Sort keys and strip whitespace so signing and verification always hash the exact same bytes.
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature, digest = sign_transcript_bytes(canonical_bytes)

    TranscriptRecord.objects.create(
        verification_id=verification_id,
        student=student,
        payload_sha256=digest,
        signature=signature,
    )
    return payload, signature, digest


@require_GET
@jwt_required(allowed_roles={Account.ROLE_STUDENT})
def api_transcript_export(request):
    """Export the signed-in student's official Ed25519-signed transcript."""
    payload, signature, digest = build_signed_transcript_data(request.api_user)
    record(
        request.api_user,
        "transcript.exported",
        obj=f"transcript/{payload['verification_id']}",
        request=request,
    )
    return JsonResponse(
        {
            "payload": payload,
            "signature": signature,
            "payload_sha256": digest,
            "algorithm": "Ed25519",
            "public_key_pem": transcript_public_key_pem(),
        }
    )


@csrf_exempt
@require_POST
def api_transcript_verify(request):
    """Verify both the Ed25519 signature and our registry record for a transcript."""
    body, error_response = parse_json_body(request, TranscriptVerifyRequest)
    if error_response:
        return error_response

    canonical_bytes = json.dumps(body.payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature_valid = verify_transcript_signature(canonical_bytes, body.signature)
    transcript_record = TranscriptRecord.objects.filter(
        verification_id=body.verification_id
    ).first()
    registry_match = bool(
        transcript_record and transcript_record.signature == body.signature
    )
    return JsonResponse(
        {
            "valid": bool(signature_valid and registry_match),
            "signature_verified": signature_valid,
            "registry_match": registry_match,
            "issued_at": transcript_record.issued_at.isoformat() if transcript_record else None,
        }
    )
