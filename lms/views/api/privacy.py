"""GDPR Data Subject Rights JSON API: Right of Access export and admin-approved erasure."""

from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from pydantic import Field

from ...events import record
from ...models import Account, Grade
from ...security.tokens import revoke_user_sessions_and_tokens
from .common import StrictSchema, jwt_required, parse_json_body


class ErasureActionRequest(StrictSchema):
    account_id: int = Field(ge=1)
    confirm: bool


@require_GET
@jwt_required()
def api_privacy_export(request):
    """Return a portable JSON copy of the signed-in user's own personal data (GDPR Art. 15)."""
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
    """Anonymize a user's PII, disable login, and kill active sessions/JWTs (GDPR Art. 17)."""
    body, error_response = parse_json_body(request, ErasureActionRequest)
    if error_response:
        return error_response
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
