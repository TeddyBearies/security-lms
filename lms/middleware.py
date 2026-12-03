from django.http import HttpResponseForbidden
from django.shortcuts import redirect
from django.views.decorators.cache import add_never_cache_headers
from django_otp import user_has_device

from .policy import privileged


class AccessPolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        add_never_cache_headers(response)
        response["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    def process_view(self, request, view, args, kwargs):
        user = request.user
        if not user.is_authenticated or not privileged(user):
            return None
        name = request.resolver_match.view_name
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
