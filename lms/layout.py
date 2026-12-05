from django.templatetags.static import static
from django.urls import reverse
from django.utils import timezone


def site_layout(request):
    # Both apps use the original page layout. Django supplies its own navigation and URLs.
    return {
        "site_name": "CampusShield",
        "current_year": timezone.localdate().year,
        "home_url": reverse("home"),
        "base_css": static("original/css/base.css"),
        "site_css": static("original/css/layouts/site.css"),
        "site_nav_template": "lms/student_nav.html",
        "site_messages_template": "lms/messages.html",
    }
