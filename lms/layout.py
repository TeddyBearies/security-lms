"""Shared template context values used across the site layout."""

from django.utils import timezone


def _active_nav_section(path):
    """Map the current URL path to the top navigation tab that should be highlighted."""
    if path == "/":
        return "home"
    if path.startswith("/help/"):
        return "help"
    if path.startswith("/profile/"):
        return "profile"
    if path.startswith("/privacy/"):
        return "privacy"
    if path.startswith("/registry/"):
        return "registry"
    if path.startswith("/audit/"):
        return "audit"
    return ""


def site_layout(request):
    """Provide global site branding, year, and active nav tab to every template."""
    return {
        "site_name": "CampusShield LMS",
        "current_year": timezone.localdate().year,
        "active_section": _active_nav_section(request.path),
    }
