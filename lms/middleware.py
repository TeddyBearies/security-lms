"""Request middlewares for session limits, security headers, 403 logging, and staff MFA."""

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


class SessionSecurityMiddleware:
    """Enforce the 8-hour hard session limit and stop stolen session cookies."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            ended = self._check_session_limits(request)
            if ended is not None:
                return ended
        return self.get_response(request)

    def _check_session_limits(self, request):
        now = int(time.time())
        max_age = getattr(settings, "SESSION_ABSOLUTE_TIMEOUT", 8 * 60 * 60)

        # Remember when this login started so active browsing can't extend it forever.
        started_at = request.session.get("_session_started_at")
        if started_at is None:
            request.session["_session_started_at"] = now
        elif now - int(started_at) > max_age:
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

        # Compare a hash of browser family + subnet to catch a cookie copied to another device.
        expected_fp = request.session.get("_device_fp")
        current_fp = device_fingerprint(request)
        if expected_fp is None:
            request.session["_device_fp"] = current_fp
        elif expected_fp != current_fp:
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

        return None


class SecurityHeadersMiddleware:
    """Attach strict response headers and record server-side 403 permission denials."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        # Record 403 denials from signed-in users so the audit dashboard catches probing.
        if response.status_code == 403 and request.user.is_authenticated:
            record(
                request.user,
                "access.denied",
                obj=request.path[:100],
                request=request,
                outcome="DENIED",
                details={"status_code": 403, "method": request.method},
            )

        # Prevent shared lab computers from caching student pages in the browser.
        add_never_cache_headers(response)
        response["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response["X-Content-Type-Options"] = "nosniff"
        # "same-origin" strips cross-site referrers while keeping same-origin Origin headers intact.
        response["Referrer-Policy"] = "same-origin"
        return response


class StaffMFAMiddleware:
    """Make sure staff accounts set up and verify TOTP before using the portal."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        user = request.user
        if not user.is_authenticated or not requires_mfa(user):
            return None

        view_name = request.resolver_match.view_name if request.resolver_match else ""
        if view_name == "two_factor:disable":
            return HttpResponseForbidden(
                "Multi-factor authentication is required for staff."
            )
        if user.is_verified() or view_name in {"two_factor:login", "logout"}:
            return None
        if user_has_device(user):
            return redirect("two_factor:login")
        if view_name not in {"two_factor:setup", "two_factor:qr"}:
            return redirect("two_factor:setup")
        return None
