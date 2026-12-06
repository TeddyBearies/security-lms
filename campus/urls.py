"""URL routing for CampusShield LMS."""

from django.contrib.auth.views import LogoutView
from django.urls import include, path
from django.views.generic import TemplateView
from two_factor.urls import urlpatterns as two_factor_urls

from lms.views import accounts, assessments, corrections, courses, privacy, registry

urlpatterns = [
    # Public home, sign-in (with TOTP), logout, help, and account recovery
    path("", courses.home, name="home"),
    path("", include(two_factor_urls)),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("help/", TemplateView.as_view(template_name="pages/help.html"), name="help"),
    path(
        "recovery/<uidb64>/<token>/",
        accounts.RecoveryConfirm.as_view(),
        name="recovery",
    ),
    path("profile/", accounts.profile, name="profile"),
    # Courses, rosters, and course materials
    path("courses/<int:pk>/", courses.course, name="course"),
    path("courses/<int:pk>/roster/", courses.roster, name="roster"),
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
    path(
        "materials/<int:pk>/download/",
        assessments.download,
        {"kind": "material"},
        name="material_file",
    ),
    # Assignments, submissions, marking, and grade approval
    path("assessments/<int:pk>/", assessments.assignment, name="assignment"),
    path(
        "assessments/<int:pk>/edit/",
        assessments.edit_assignment,
        name="assignment_edit",
    ),
    path("submissions/<int:pk>/mark/", assessments.mark, name="mark"),
    path(
        "submissions/<int:pk>/download/",
        assessments.download,
        {"kind": "work"},
        name="work_file",
    ),
    path("grades/<int:pk>/approve/", assessments.approve_grade, name="approve_grade"),
    # Privacy portal and data exports
    path("privacy/", privacy.privacy_portal, name="privacy_portal"),
    path("privacy/export/", privacy.privacy_export, name="privacy_export"),
    # Department Registry, verified corrections, and security audit log
    path("registry/", registry.registry, name="registry"),
    path("registry/corrections/", corrections.directory, name="corrections"),
    path(
        "registry/accounts/<int:pk>/correct/",
        corrections.correct,
        {"kind": "account"},
        name="correct_account",
    ),
    path(
        "registry/accounts/<int:pk>/activate/",
        registry.issue_activation,
        name="registry_activate",
    ),
    path(
        "registry/courses/<int:pk>/correct/",
        corrections.correct,
        {"kind": "course"},
        name="correct_course",
    ),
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
