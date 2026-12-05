"""Shared JSON API helpers: strict Pydantic validation and RS256/EdDSA JWT gate."""

import json
from functools import wraps

from django.http import JsonResponse
from pydantic import BaseModel, ConfigDict, ValidationError as PydanticError

from ...events import record
from ...security.tokens import verify_access_token


class StrictSchema(BaseModel):
    """Base schema that rejects any unexpected JSON key (blocks mass-assignment)."""

    model_config = ConfigDict(extra="forbid")


def parse_json_body(request, schema_class):
    """Decode JSON and validate it against a strict allowlist schema."""
    try:
        raw_data = json.loads(request.body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, JsonResponse({"error": "Invalid JSON body."}, status=400)
    if not isinstance(raw_data, dict):
        return None, JsonResponse({"error": "JSON object expected."}, status=400)
    try:
        return schema_class.model_validate(raw_data), None
    except PydanticError as exc:
        return None, JsonResponse(
            {"error": "Schema validation failed.", "details": exc.errors()}, status=400
        )


def jwt_required(allowed_roles=None):
    """Require a valid RS256/EdDSA Bearer JWT and optionally restrict access to specific roles."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            auth_header = request.META.get("HTTP_AUTHORIZATION", "")
            if not auth_header.startswith("Bearer "):
                return JsonResponse({"error": "Bearer token required."}, status=401)

            bearer_token = auth_header[7:].strip()
            result, error_message = verify_access_token(bearer_token, request)
            if error_message:
                return JsonResponse({"error": error_message}, status=401)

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
