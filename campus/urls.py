from django.contrib.auth.views import LogoutView
from django.urls import include, path
from django.views.generic import TemplateView
from two_factor.urls import urlpatterns as two_factor_urls

from lms.views import accounts, api, assessments, corrections, courses, privacy, registry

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
    # Student signed transcripts & GDPR privacy portal (M04-01, M04-02, M07-04)
    path("transcript/export/", privacy.transcript_export, name="transcript_export"),
    path("transcript/verify/", privacy.transcript_verify, name="transcript_verify"),
    path("privacy/", privacy.privacy_portal, name="privacy_portal"),
    path("privacy/export/", privacy.privacy_export, name="privacy_export"),
    # Profile, Registry & CISO Security Dashboard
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
    # Strict JSON API v1 (RS256 JWT + Refresh Rotation + Replay Detection)
    path("api/v1/auth/login", api.api_login, name="api_login"),
    path("api/v1/auth/refresh", api.api_refresh, name="api_refresh"),
    path("api/v1/auth/logout", api.api_logout, name="api_logout"),
    path("api/v1/courses", api.api_courses, name="api_courses"),
    path(
        "api/v1/grades/<int:pk>/transition",
        api.api_grade_transition,
        name="api_grade_transition",
    ),
    path(
        "api/v1/transcript/export",
        api.api_transcript_export,
        name="api_transcript_export",
    ),
    path(
        "api/v1/transcript/verify",
        api.api_transcript_verify,
        name="api_transcript_verify",
    ),
    path(
        "api/v1/privacy/export",
        api.api_privacy_export,
        name="api_privacy_export",
    ),
    path(
        "api/v1/privacy/erasure",
        api.api_privacy_erasure,
        name="api_privacy_erasure",
    ),
    path("api/v1/ciso/metrics", api.api_ciso_metrics, name="api_ciso_metrics"),
]
