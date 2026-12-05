from django.templatetags.static import static
from django.urls import reverse
from django.utils import timezone


def site_layout(request):
    # Share one clean site layout across every page in the portal.
    return {
        "site_name": "Simpsons University LMS",
        "current_year": timezone.localdate().year,
        "home_url": reverse("home"),
        "base_css": static("lms/css/base.css"),
        "site_css": static("lms/css/layouts/site.css"),
        "site_nav_template": "lms/student_nav.html",
        "site_messages_template": "lms/messages.html",
    }
