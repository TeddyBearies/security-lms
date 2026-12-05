"""JSON API v1 with strict Pydantic schema validation (extra='forbid'),
asymmetric RS256 JWTs, refresh rotation, grade workflow transitions,
signed transcripts, GDPR rights, and CISO observability metrics."""

import json
from functools import wraps
from uuid import uuid4

from django.conf import settings
from django.contrib.auth import authenticate
from django.db import transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django_otp.plugins.otp_totp.models import TOTPDevice
from pydantic import BaseModel, ConfigDict, Field, ValidationError as PydanticError

from ..events import record
from ..jwt_auth import (
    check_rate_limit,
    clear_rate_limit,
    clear_refresh_cookie,
    record_rate_limit_failure,
    revoke_user_sessions_and_tokens,
    rotate_refresh_token,
    set_refresh_cookie,
    start_token_family,
    verify_access_token,
)
from ..models import (
    Account,
    Audit,
    BackupStatus,
    Grade,
    Membership,
    RefreshTokenFamily,
    TranscriptRecord,
)
from ..policy import can_approve_grades, requires_mfa, roles, visible_offerings
from ..security import (
    sign_transcript_bytes,
    transcript_public_key_pem,
    verify_transcript_signature,
)


# --- Strict Allowlist Input Schemas (M05-02: reject unknown extra fields) ---

class StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictSchema):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=256)
    otp_token: str | None = Field(default=None, max_length=16)


class GradeTransitionRequest(StrictSchema):
    action: str = Field(pattern="^(submit|approve_lock|publish|return_draft)$")
    version: int = Field(ge=1)
    mark: int | None = Field(default=None, ge=0)
    feedback: str | None = Field(default=None, max_length=5000)


class TranscriptVerifyRequest(StrictSchema):
    verification_id: str = Field(min_length=8, max_length=64)
    payload: dict
    signature: str = Field(min_length=16, max_length=512)


class ErasureActionRequest(StrictSchema):
    account_id: int = Field(ge=1)
    confirm: bool


def _parse_json_body(request, schema_cls):
    """Parse JSON and validate strictly against a Pydantic schema (rejecting unknown fields)."""
    try:
        raw = json.loads(request.body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, JsonResponse({"error": "Invalid JSON body."}, status=400)
    if not isinstance(raw, dict):
        return None, JsonResponse({"error": "JSON object expected."}, status=400)
    try:
        return schema_cls.model_validate(raw), None
    except PydanticError as exc:
        return None, JsonResponse(
            {"error": "Schema validation failed.", "details": exc.errors()}, status=400
        )


def jwt_required(allowed_roles=None):
    """Authenticate API requests using short-lived RS256/EdDSA Bearer JWTs."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            auth_header = request.META.get("HTTP_AUTHORIZATION", "")
            if not auth_header.startswith("Bearer "):
                return JsonResponse({"error": "Bearer token required."}, status=401)
            token = auth_header[7:].strip()
            result, err = verify_access_token(token, request)
            if err:
                return JsonResponse({"error": err}, status=401)
            account, claims = result
            if allowed_roles and account.effective_role not in allowed_roles:
                record(
                    account,
                    "access.denied",
                    obj=request.path[:100],
                    request=request,
                    outcome="DENIED",
                    details={"required_roles": list(allowed_roles)},
                )
                return JsonResponse({"error": "Forbidden for your role."}, status=403)
            request.api_user = account
            request.jwt_claims = claims
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


# --- Auth API Endpoints (M06-03, M06-04, M08-02) ---

@csrf_exempt
@require_POST
def api_login(request):
    """Issue a short-lived RS256 access token in JSON + refresh token ONLY in HttpOnly cookie."""
    payload, err = _parse_json_body(request, LoginRequest)
    if err:
        return err

    allowed, retry_after = check_rate_limit("api_login", request, payload.username)
    if not allowed:
        record(payload.username, "login.rate_limited", request=request, outcome="DENIED")
        return JsonResponse(
            {"error": "Too many failed attempts. Try again later.", "retry_after": retry_after},
            status=429,
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate(request, username=payload.username, password=payload.password)
    if not user or not user.is_active:
        _, backoff = record_rate_limit_failure("api_login", request, payload.username)
        return JsonResponse(
            {"error": "Invalid credentials.", "retry_after": backoff}, status=401
        )

    # Mandatory TOTP check for privileged staff roles (M01-06).
    if requires_mfa(user):
        device = TOTPDevice.objects.filter(user=user, confirmed=True).first()
        if not device or not payload.otp_token or not device.verify_token(payload.otp_token):
            _, backoff = record_rate_limit_failure("api_login", request, payload.username)
            record(user, "login.mfa_denied", request=request, outcome="DENIED")
            return JsonResponse(
                {"error": "Valid authenticator code required.", "retry_after": backoff},
                status=401,
            )

    clear_rate_limit("api_login", request, payload.username)
    access_jwt, raw_refresh, family = start_token_family(user, request)
    record(user, "api.login.accepted", obj=f"family/{family.family_id}", request=request)

    # Notice: refresh token is NEVER returned in the JSON body — only in the HttpOnly cookie!
    response = JsonResponse(
        {
            "access_token": access_jwt,
            "token_type": "Bearer",
            "expires_in": settings.JWT_ACCESS_TTL_SECONDS,
            "role": user.effective_role,
        }
    )
    set_refresh_cookie(response, raw_refresh)
    return response


@csrf_exempt
@require_POST
def api_refresh(request):
    """Rotate refresh cookie and issue a fresh short-lived access JWT; detect replay."""
    allowed, retry_after = check_rate_limit("api_refresh", request, "cookie")
    if not allowed:
        return JsonResponse({"error": "Rate limit exceeded."}, status=429)

    raw_refresh = request.COOKIES.get(settings.JWT_REFRESH_COOKIE_NAME, "")
    result, err = rotate_refresh_token(raw_refresh, request)
    if err:
        record_rate_limit_failure("api_refresh", request, "cookie")
        response = JsonResponse({"error": err}, status=401)
        clear_refresh_cookie(response)
        return response

    clear_rate_limit("api_refresh", request, "cookie")
    access_jwt, new_raw_refresh, account = result
    response = JsonResponse(
        {
            "access_token": access_jwt,
            "token_type": "Bearer",
            "expires_in": settings.JWT_ACCESS_TTL_SECONDS,
            "role": account.effective_role,
        }
    )
    set_refresh_cookie(response, new_raw_refresh)
    return response


@csrf_exempt
@require_POST
@jwt_required()
def api_logout(request):
    """Revoke the user's active JWT jti, refresh families, and browser sessions."""
    revoke_user_sessions_and_tokens(
        request.api_user, current_jti=request.jwt_claims.get("jti")
    )
    record(request.api_user, "api.logout", request=request, outcome="SUCCESS")
    response = JsonResponse({"status": "logged_out"})
    clear_refresh_cookie(response)
    return response


# --- Course & Multi-Stage Grade Workflow API (M03-03, M03-04) ---

@require_GET
@jwt_required()
def api_courses(request):
    offerings = visible_offerings(request.api_user).select_related("course__department")
    data = [
        {
            "offering_id": off.pk,
            "course_code": off.course.code,
            "title": off.course.title,
            "section": off.section,
            "department": off.course.department.name,
        }
        for off in offerings
    ]
    return JsonResponse({"courses": data})


@csrf_exempt
@require_POST
@jwt_required()
@transaction.atomic
def api_grade_transition(request, pk):
    """Execute strict DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED workflow with version locking."""
    payload, err = _parse_json_body(request, GradeTransitionRequest)
    if err:
        return err

    user = request.api_user
    # SRS M01-01: Pure ROLE_ADMIN (SysAdmin/CISO) is explicitly blocked from modifying academic grades.
    if user.effective_role == Account.ROLE_ADMIN and not user.department_manager:
        record(user, "grade.transition_denied", obj=f"grade/{pk}", request=request, outcome="DENIED")
        return JsonResponse({"error": "Administrators cannot modify academic grades."}, status=403)

    grade = get_object_or_404(
        Grade.objects.select_for_update().select_related("submission__assignment__offering"),
        pk=pk,
    )
    offering = grade.submission.assignment.offering

    # Block self-marking / self-approval under any mixed role.
    if grade.submission.student_id == user.pk:
        record(user, "grade.self_mutation_denied", obj=grade, request=request, outcome="DENIED")
        return JsonResponse({"error": "You cannot modify or approve your own grade."}, status=403)

    # Optimistic concurrency check (M03-04): reject stale version with 409 Conflict.
    if payload.version != grade.version:
        return JsonResponse(
            {
                "error": "Conflict: grade was updated concurrently. Reload the latest version.",
                "current_version": grade.version,
            },
            status=409,
        )

    is_teacher = Membership.TEACHER in roles(user, offering)
    is_approver = can_approve_grades(user, offering)

    if payload.action == "submit":
        if not is_teacher:
            return JsonResponse({"error": "Only the assigned faculty member can submit a draft grade."}, status=403)
        if grade.status != Grade.DRAFT:
            return JsonResponse({"error": f"Cannot submit a grade in state {grade.status}."}, status=409)
        if payload.mark is not None:
            if payload.mark > grade.submission.assignment.maximum:
                return JsonResponse({"error": "Mark exceeds assignment maximum."}, status=400)
            grade.mark = payload.mark
        if payload.feedback is not None:
            grade.feedback = payload.feedback
        grade.status = Grade.SUBMITTED

    elif payload.action == "approve_lock":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can lock grades."}, status=403)
        if grade.status != Grade.SUBMITTED:
            return JsonResponse({"error": f"Only SUBMITTED grades can be approved (current: {grade.status})."}, status=409)
        grade.status = Grade.APPROVED_LOCKED
        grade.approved_by = user
        grade.approved_at = timezone.now()

    elif payload.action == "publish":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can publish locked grades."}, status=403)
        if grade.status != Grade.APPROVED_LOCKED:
            return JsonResponse({"error": f"Grade must be APPROVED_LOCKED before publishing (current: {grade.status})."}, status=409)
        grade.status = Grade.PUBLISHED
        grade.published = True

    elif payload.action == "return_draft":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can return a submitted grade."}, status=403)
        if grade.status != Grade.SUBMITTED:
            return JsonResponse({"error": "Locked or published grades cannot be reverted to draft."}, status=409)
        grade.status = Grade.DRAFT

    grade.version += 1
    grade.save()
    record(
        user,
        f"grade.{payload.action}",
        obj=grade,
        request=request,
        outcome="SUCCESS",
        details={"new_status": grade.status, "version": grade.version},
    )
    return JsonResponse(
        {
            "grade_id": grade.pk,
            "status": grade.status,
            "version": grade.version,
            "published": grade.published,
        }
    )


# --- Signed Transcript Export & Verification API (M04-01, M04-02 P3) ---

def build_signed_transcript_data(student):
    """Build deterministic JSON transcript of PUBLISHED grades only and sign it with Ed25519."""
    grades = (
        Grade.objects.filter(submission__student=student, status=Grade.PUBLISHED)
        .select_related("submission__assignment__offering__course")
        .order_by("submission__assignment__offering__course__code", "submission__assignment__title")
    )
    entries = [
        {
            "course_code": g.submission.assignment.offering.course.code,
            "course_title": g.submission.assignment.offering.course.title,
            "section": g.submission.assignment.offering.section,
            "assignment": g.submission.assignment.title,
            "mark": g.mark,
            "maximum": g.submission.assignment.maximum,
            "status": g.status,
        }
        for g in grades
    ]
    verification_id = uuid4()
    payload = {
        "verification_id": str(verification_id),
        "institution": "Simpsons University",
        "student_code": student.username,
        "student_name": student.get_full_name() or student.username,
        "issued_at": timezone.now().isoformat(),
        "grades": entries,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature, digest = sign_transcript_bytes(canonical)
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
    """Publicly verify an Ed25519-signed academic transcript (M04-02 P3)."""
    body, err = _parse_json_body(request, TranscriptVerifyRequest)
    if err:
        return err

    canonical = json.dumps(body.payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_ok = verify_transcript_signature(canonical, body.signature)
    rec = TranscriptRecord.objects.filter(verification_id=body.verification_id).first()
    digest_ok = bool(rec and rec.signature == body.signature)
    return JsonResponse(
        {
            "valid": bool(sig_ok and digest_ok),
            "signature_verified": sig_ok,
            "registry_match": digest_ok,
            "issued_at": rec.issued_at.isoformat() if rec else None,
        }
    )


# --- GDPR API & CISO Observability API (M07-04, M10-01, M10-02) ---

@require_GET
@jwt_required()
def api_privacy_export(request):
    user = request.api_user
    data = {
        "username": user.username,
        "full_name": user.get_full_name(),
        "email": user.email,
        "role": user.effective_role,
        "department": user.department.name if user.department else None,
        "national_id": user.national_id,
        "phone_number": user.phone_number,
        "enrolments": list(
            user.membership_set.values("offering__course__code", "offering__section", "role", "status")
        ),
        "published_grades": list(
            Grade.objects.filter(submission__student=user, status=Grade.PUBLISHED).values(
                "submission__assignment__title", "mark", "status"
            )
        ),
    }
    record(user, "privacy.data_exported", obj=user, request=request)
    return JsonResponse(data)


@csrf_exempt
@require_POST
@jwt_required(allowed_roles={Account.ROLE_ADMIN})
@transaction.atomic
def api_privacy_erasure(request):
    """ROLE_ADMIN executes audited GDPR anonymization (M07-04)."""
    body, err = _parse_json_body(request, ErasureActionRequest)
    if err:
        return err
    if not body.confirm:
        return JsonResponse({"error": "Explicit confirmation required."}, status=400)
    target = get_object_or_404(Account.objects.select_for_update(), pk=body.account_id)
    if target.pk == request.api_user.pk or target.administrator:
        return JsonResponse({"error": "Cannot anonymize an active administrator account."}, status=403)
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
    record(request.api_user, "privacy.account_anonymized", obj=target, request=request)
    return JsonResponse({"status": "anonymized", "account_id": target.pk})


@require_GET
@jwt_required(allowed_roles={Account.ROLE_ADMIN, Account.SERVICE_ACCOUNT})
def api_ciso_metrics(request):
    """Structured CISO Security & Health telemetry (M10-02)."""
    since_24h = timezone.now() - timezone.timedelta(hours=24)
    latest_backup = BackupStatus.objects.order_by("-checked_at").first()
    return JsonResponse(
        {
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
            "active_token_families": RefreshTokenFamily.objects.filter(
                revoked=False, expires_at__gte=timezone.now()
            ).count(),
            "latest_backup": {
                "checked_at": latest_backup.checked_at.isoformat(),
                "status": latest_backup.status,
                "archive_sha256": latest_backup.archive_sha256,
                "rpo_hours": latest_backup.rpo_hours,
                "rto_seconds": latest_backup.rto_seconds,
            }
            if latest_backup
            else None,
            "recent_events": [
                e.as_structured_dict() for e in Audit.objects.order_by("-pk")[:50]
            ],
        }
    )
