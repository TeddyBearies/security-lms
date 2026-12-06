"""Views for dashboards, course pages, course materials, and class rosters."""

from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from ..course_modules import course_modules
from ..security.audit import record
from ..security.uploads import discard, store_upload
from ..forms import AssignmentForm, ContentForm
from ..models import (
    Account,
    Audit,
    Content,
    Course,
    Document,
    Membership,
    Offering,
    Submission,
)
from ..security.permissions import manages, privileged, roles, teaching_scope, visible_offerings


def home(request):
    """Render the public welcome screen or a role-appropriate signed-in dashboard."""
    if not request.user.is_authenticated:
        return render(request, "pages/home.html")

    user = request.user
    offerings = (
        visible_offerings(user)
        .select_related("course__department")
        .order_by("course__title", "course__code", "section")
    )
    display_name = user.first_name or user.username

    if privileged(user):
        context = {
            "offerings": offerings,
            "display_name": display_name,
            "is_it_admin": user.administrator,
            "is_dept_manager": user.department_manager,
            "is_audit_only": user.audit_reader and not (user.administrator or user.department_manager or offerings.exists()),
        }
        if user.administrator or context["is_audit_only"]:
            since_24h = timezone.now() - timezone.timedelta(hours=24)
            context["ops_metrics"] = {
                "total_accounts": Account.objects.count(),
                "active_sessions": Session.objects.filter(expire_date__gte=timezone.now()).count(),
                "failed_logins_24h": Audit.objects.filter(
                    event__in=["login.denied", "recovery.rate_limited"],
                    created__gte=since_24h,
                ).count(),
                "rbac_denials_24h": Audit.objects.filter(
                    event="access.denied", created__gte=since_24h
                ).count(),
                "pending_erasure": Account.objects.filter(
                    erasure_requested_at__isnull=False, anonymized_at__isnull=True
                ).count(),
            }
        if user.department_manager:
            context["dept_metrics"] = {
                "accounts": Account.objects.filter(department_id=user.department_id).count(),
                "courses": Course.objects.filter(department_id=user.department_id).count(),
                "sections": Offering.objects.filter(course__department_id=user.department_id).count(),
                "pending_corrections": Account.objects.filter(
                    department_id=user.department_id,
                    correction_requested_at__isnull=False,
                ).count(),
            }
        return render(request, "courses/dashboard_staff.html", context)
    return render(
        request,
        "courses/dashboard_student.html",
        {"offerings": offerings, "display_name": display_name},
    )


@login_required
def course(request, pk):
    """Show one course section, its modules, materials, and assignments."""
    offering = get_object_or_404(visible_offerings(request.user), pk=pk)
    access = roles(request.user, offering)
    is_teacher = Membership.TEACHER in access
    is_student = Membership.STUDENT in access
    is_manager = manages(request.user, offering)
    can_review = is_manager or Membership.EXAMINER in access

    enrolled_count = offering.membership_set.filter(
        role=Membership.STUDENT, status=Membership.ACTIVE
    ).count()

    return render(
        request,
        "courses/detail.html",
        {
            "offering": offering,
            "modules": course_modules(offering, access, can_review),
            "show_modules": is_teacher or is_student or can_review,
            "teacher": is_teacher,
            "show_roster": is_teacher or is_manager,
            "enrolled": enrolled_count,
        },
    )


@login_required
@transaction.atomic
def author(request, pk, kind):
    """Create new course content or a new assignment inside a section."""
    offering = teaching_scope(request.user, pk)
    form_type = ContentForm if kind == "content" else AssignmentForm
    form = form_type(
        request.POST if request.method == "POST" else None,
        request.FILES or None,
        offering=offering,
    )
    if form.is_valid():
        item = form.save(commit=False)
        item.offering = offering
        try:
            upload = form.cleaned_data.get("attachment")
            if upload:
                item.document = store_upload(request.user, upload)
        except ValidationError as exc:
            record(
                request.user,
                "upload.denied",
                offering,
                request=request,
                outcome="DENIED",
            )
            form.add_error("attachment", exc)
        else:
            item.save()
            record(request.user, f"{kind}.created", item, request=request)
            return redirect("course", pk=pk)

    page_title = "Add course content" if kind == "content" else "Create assignment"
    return render(request, "pages/form.html", {"form": form, "title": page_title})


def _removable_attachment(item):
    """Return the item's old Document only if no other content or submission still points to it."""
    if not item.document_id:
        return None
    document = Document.objects.select_for_update().get(pk=item.document_id)
    if document.content_set.exclude(pk=item.pk).exists():
        return None
    if Submission.objects.filter(document=document).exists():
        return None
    return document


@login_required
@transaction.atomic
def edit_content(request, pk):
    """Edit an existing course material or announcement and optionally replace its file."""
    item = get_object_or_404(Content.objects.select_for_update(), pk=pk)
    teaching_scope(request.user, item.offering_id)
    form = ContentForm(
        request.POST if request.method == "POST" else None,
        request.FILES or None,
        instance=item,
        offering=item.offering,
    )
    if item.document_id:
        form.fields["attachment"].help_text = (
            "Choose a replacement PDF, DOCX, or ZIP (up to 10 MB), "
            "or leave this blank to keep the current file."
        )

    if form.is_valid():
        previous = None
        upload = form.cleaned_data["attachment"]
        try:
            if upload:
                previous = _removable_attachment(item)
                item.document = store_upload(request.user, upload, replacing=previous)
        except ValidationError as exc:
            form.add_error("attachment", exc)
            record(request.user, "upload.denied", item, request=request, outcome="DENIED")
        else:
            form.save()
            if previous:
                previous.delete()
                # Wait until the transaction commits before deleting the old file from disk.
                transaction.on_commit(lambda: discard(previous))
            event_name = "content.attachment_saved" if upload else "content.updated"
            record(request.user, event_name, item, request=request)
            return redirect("course", pk=item.offering_id)

    return render(
        request, "pages/form.html", {"form": form, "title": "Edit course content"}
    )


@login_required
def roster(request, pk):
    """Display the list of active students enrolled in one course section."""
    offering = get_object_or_404(visible_offerings(request.user), pk=pk)
    is_manager = manages(request.user, offering)
    is_teacher = Membership.TEACHER in roles(request.user, offering)
    if not (is_manager or is_teacher):
        raise PermissionDenied

    students = (
        offering.membership_set.filter(
            role=Membership.STUDENT, status=Membership.ACTIVE
        )
        .select_related("account")
        .order_by("account__username")
    )
    return render(
        request,
        "courses/roster.html",
        {
            "offering": offering,
            "students": students,
            "can_manage_access": is_manager,
        },
    )
