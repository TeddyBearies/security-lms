"""JSON authentication endpoints: login, single-use refresh rotation, and logout."""

from django.conf import settings
from django.contrib.auth import authenticate
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django_otp.plugins.otp_totp.models import TOTPDevice
from pydantic import Field

from ...events import record
from ...policy import requires_mfa
from ...security.rate_limit import (
    check_rate_limit,
    clear_rate_limit,
    record_rate_limit_failure,
)
from ...security.tokens import (
    clear_refresh_cookie,
    revoke_user_sessions_and_tokens,
    rotate_refresh_token,
    set_refresh_cookie,
    start_token_family,
)
from .common import StrictSchema, jwt_required, parse_json_body


class LoginRequest(StrictSchema):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=256)
    otp_token: str | None = Field(default=None, max_length=16)


@csrf_exempt
@require_POST
def api_login(request):
    """Sign in via JSON: return a 10-min RS256 access token and put refresh ONLY in an HttpOnly cookie."""
    payload, error_response = parse_json_body(request, LoginRequest)
    if error_response:
        return error_response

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

    # Faculty, Approvers, and Admins must supply a valid 6-digit TOTP code.
    if requires_mfa(user):
        totp_device = TOTPDevice.objects.filter(user=user, confirmed=True).first()
        if not totp_device or not payload.otp_token or not totp_device.verify_token(payload.otp_token):
            _, backoff = record_rate_limit_failure("api_login", request, payload.username)
            record(user, "login.mfa_denied", request=request, outcome="DENIED")
            return JsonResponse(
                {"error": "Valid authenticator code required.", "retry_after": backoff},
                status=401,
            )

    clear_rate_limit("api_login", request, payload.username)
    access_jwt, raw_refresh, family = start_token_family(user, request)
    record(user, "api.login.accepted", obj=f"family/{family.family_id}", request=request)

    # Refresh token is NEVER included in the JSON body so JS can't put it in localStorage.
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
    """Rotate the HttpOnly refresh cookie and mint a fresh access JWT; kill family on replay."""
    allowed, _ = check_rate_limit("api_refresh", request, "cookie")
    if not allowed:
        return JsonResponse({"error": "Rate limit exceeded."}, status=429)

    raw_refresh = request.COOKIES.get(settings.JWT_REFRESH_COOKIE_NAME, "")
    result, error_message = rotate_refresh_token(raw_refresh, request)
    if error_message:
        record_rate_limit_failure("api_refresh", request, "cookie")
        response = JsonResponse({"error": error_message}, status=401)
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
    """Revoke the caller's active JWT jti, refresh families, and browser sessions immediately."""
    revoke_user_sessions_and_tokens(
        request.api_user, current_jti=request.jwt_claims.get("jti")
    )
    record(request.api_user, "api.logout", request=request, outcome="SUCCESS")
    response = JsonResponse({"status": "logged_out"})
    clear_refresh_cookie(response)
    return response
