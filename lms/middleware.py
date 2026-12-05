"""Global security headers, session timeouts, device binding, MFA gate, and RBAC denial logging."""

import time

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import HttpResponseForbidden
from django.shortcuts import redirect
from django.views.decorators.cache import add_never_cache_headers
from django_otp import user_has_device

from .events import record
from .policy import requires_mfa
from .security import device_fingerprint


class AccessPolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Enforce 8-hour absolute session cap and device/subnet binding on browser sessions.
        if (
            request.user.is_authenticated
            and not request.path.startswith("/api/")
        ):
            now = int(time.time())
            started = request.session.get("_session_started_at")
            if started is None:
                request.session["_session_started_at"] = now
            elif now - int(started) > getattr(settings, "SESSION_ABSOLUTE_TIMEOUT", 28800):
                record(
                    request.user,
                    "session.absolute_timeout",
                    request=request,
                    outcome="DENIED",
                )
                logout(request)
                messages.warning(
                    request,
                    "Your session reached the 8-hour security limit and ended. Please sign in again.",
                )
                return redirect("two_factor:login")

            expected_fp = request.session.get("_device_fp")
            current_fp = device_fingerprint(request)
            if expected_fp is None:
                request.session["_device_fp"] = current_fp
            elif expected_fp != current_fp:
                # Session cookie was used from a different browser family or /24 subnet.
                record(
                    request.user,
                    "session.device_drift",
                    request=request,
                    outcome="DENIED",
                )
                logout(request)
                messages.warning(
                    request,
                    "Your session ended because your browser or network changed. Please sign in again.",
                )
                return redirect("two_factor:login")

        response = self.get_response(request)

        # Log server-side 403 authorization denials for CISO observability (M10-01).
        if response.status_code == 403 and request.user.is_authenticated:
            record(
                request.user,
                "access.denied",
                obj=request.path[:100],
                request=request,
                outcome="DENIED",
                details={"status_code": 403, "method": request.method},
            )

        add_never_cache_headers(response)
        response["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response["X-Content-Type-Options"] = "nosniff"
        response["Referrer-Policy"] = "no-referrer"
        return response

    def process_view(self, request, view, args, kwargs):
        if request.path.startswith("/api/"):
            return None
        user = request.user
        if not user.is_authenticated or not requires_mfa(user):
            return None
        name = request.resolver_match.view_name if request.resolver_match else ""
        if name == "two_factor:disable":
            return HttpResponseForbidden(
                "Multi-factor authentication is required for staff."
            )
        if user.is_verified() or name in {"two_factor:login", "logout"}:
            return None
        if user_has_device(user):
            return redirect("two_factor:login")
        if name not in {"two_factor:setup", "two_factor:qr"}:
            return redirect("two_factor:setup")
        return None
