from django.contrib.auth.views import LogoutView
from django.urls import include, path
from django.views.generic import TemplateView
from two_factor.urls import urlpatterns as two_factor_urls

from lms.views import accounts, assessments, corrections, courses, privacy, registry

urlpatterns = [
    path("", courses.home, name="home"),
    path("", include(two_factor_urls)),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("help/", TemplateView.as_view(template_name="lms/help.html"), name="help"),
    path(
        "recovery/<uidb64>/<token>/",
        accounts.RecoveryConfirm.as_view(),
        name="recovery",
    ),
    path("courses/<int:pk>/roster/", courses.roster, name="roster"),
    path("courses/<int:pk>/", courses.course, name="course"),
    path(
        "courses/<int:pk>/content/add/",
        courses.author,
        {"kind": "content"},
        name="content_add",
    ),
    path(
        "courses/<int:pk>/assignments/add/",
        courses.author,
        {"kind": "assignment"},
        name="assignment_add",
    ),
    path("materials/<int:pk>/edit/", courses.edit_content, name="content_edit"),
    path("assessments/<int:pk>/", assessments.assignment, name="assignment"),
    path("assessments/<int:pk>/edit/", courses.edit_assignment, name="assignment_edit"),
    path("submissions/<int:pk>/mark/", assessments.mark, name="mark"),
    path("grades/<int:pk>/approve/", assessments.approve_grade, name="approve_grade"),
    path(
        "submissions/<int:pk>/download/",
        assessments.download,
        {"kind": "work"},
        name="work_file",
    ),
    path(
        "materials/<int:pk>/download/",
        assessments.download,
        {"kind": "material"},
        name="material_file",
    ),
    # Data subject privacy portal (Egypt PDPL 151/2020 & conditional GDPR/FERPA)
    path("privacy/", privacy.privacy_portal, name="privacy_portal"),
    path("privacy/export/", privacy.privacy_export, name="privacy_export"),
    # Profile, Registry & Security Audit Dashboard
    path("profile/", corrections.profile, name="profile"),
    path("registry/corrections/", corrections.directory, name="corrections"),
    path(
        "registry/accounts/<int:pk>/correct/",
        corrections.correct,
        {"kind": "account"},
        name="correct_account",
    ),
    path(
        "registry/courses/<int:pk>/correct/",
        corrections.correct,
        {"kind": "course"},
        name="correct_course",
    ),
    path("registry/", registry.registry, name="registry"),
    path(
        "registry/accounts/",
        registry.create_record,
        {"kind": "account"},
        name="registry_accounts",
    ),
    path(
        "registry/courses/",
        registry.create_record,
        {"kind": "course"},
        name="registry_courses",
    ),
    path("registry/offerings/", registry.offering, name="registry_offerings"),
    path("registry/membership/", registry.membership, name="registry_membership"),
    path(
        "registry/read-only/",
        registry.membership,
        {"read_only": True},
        name="registry_read_only",
    ),
    path("registry/staff/", registry.staff, name="registry_staff"),
    path("audit/", registry.audit, name="audit"),
]
