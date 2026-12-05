from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.templatetags.static import static
from django.urls import reverse
from django.shortcuts import get_object_or_404, redirect, render

from ..course_modules import course_modules
from ..events import record
from ..files import discard, store_pdf
from ..forms import AssignmentForm, ContentForm
from ..models import Assignment, Content, Document, Membership, Submission
from ..policy import manages, privileged, roles, teaching_scope, visible_offerings


def home(request):
    if not request.user.is_authenticated:
        return render(request, "public/home.html", {
            "home_css": static("original/css/public/home.css"),
            "home_actions_template": "lms/visitor_actions.html",
        })
    # Use the same access rules as the course page, then sort sections for the list.
    offerings = visible_offerings(request.user).select_related("course__department").order_by(
        "course__title", "course__code", "section"
    )
    if privileged(request.user):
        courses = [
            {"Title": item.course.title, "details": str(item), "url": reverse("course", args=[item.pk])}
            for item in offerings
        ]
        return render(request, "instructor/dashboard.html", {
            "offerings": offerings, "courses": courses, "page_heading": "Course dashboard",
            "greeting": f"Welcome, {request.user.first_name or request.user.username}!",
            "section_heading": "Your course sections", "course_action": "Open section",
            "dashboard_css": static("original/css/instructor/dashboard.css"),
        })
    courses = [
        {"Title": item.course.title, "section": item.section, "url": reverse("course", args=[item.pk])}
        for item in offerings
    ]
    return render(request, "student/dashboard.html", {
        "offerings": offerings,
        "courses": courses,
        "student_name": request.user.first_name or request.user.username,
        "dashboard_css": static("original/css/student/dashboard.css"),
        "empty_courses": "No courses are assigned to your account yet. If you expected to see one, contact Registry.",
    })


@login_required
def course(request, pk):
    offering = get_object_or_404(visible_offerings(request.user), pk=pk)
    access = roles(request.user, offering)
    teacher = Membership.TEACHER in access
    learner = Membership.STUDENT in access
    manager = manages(request.user, offering)
    return render(request, "lms/course.html", {
        "course": {"Title": offering.course.title, "Description": offering.course.description},
        "modules": course_modules(offering, access, manager or Membership.EXAMINER in access),
        "empty_modules_message": "No materials or assignments are available to you yet.",
        "show_modules": teacher or learner or manager or Membership.EXAMINER in access,
        "course_css": static("original/css/student/course.css"),
        "dashboard_url": reverse("home"),
        "offering": offering, "teacher": teacher, "show_roster": teacher or manager,
        "enrolled": offering.membership_set.filter(role=Membership.STUDENT, status=Membership.ACTIVE).count(),
    })


@login_required
@transaction.atomic
def author(request, pk, kind):
    offering = teaching_scope(request.user, pk)
    form_type = ContentForm if kind == "content" else AssignmentForm
    form = form_type(
        request.POST if request.method == "POST" else None, request.FILES or None, offering=offering
    )
    if form.is_valid():
        item = form.save(commit=False)
        item.offering = offering
        try:
            if upload := form.cleaned_data.get("attachment"):
                item.document = store_pdf(request.user, upload)
        except ValidationError as exc:
            record(request.user, "upload.denied", offering)
            form.add_error("attachment", exc)
        else:
            item.save()
            record(request.user, kind + ".created", item)
            return redirect("course", pk=pk)
    return render(request, "lms/form.html", {"form": form, "title": "Add " + kind})


@login_required
@transaction.atomic
def edit_assignment(request, pk):
    assignment = get_object_or_404(Assignment.objects.select_for_update(), pk=pk)
    teaching_scope(request.user, assignment.offering_id)
    form = AssignmentForm(
        request.POST if request.method == "POST" else None, instance=assignment, offering=assignment.offering
    )
    if form.is_valid():
        form.save()
        record(request.user, "assignment.updated", assignment)
        return redirect("assignment", pk=pk)
    return render(request, "lms/form.html", {"form": form, "title": "Edit assignment"})


def removable_attachment(item):
    if not item.document_id:
        return None
    document = Document.objects.select_for_update().get(pk=item.document_id)
    # An older record might link to the same PDF. Keep its copy available.
    if document.content_set.exclude(pk=item.pk).exists():
        return None
    if Submission.objects.filter(document=document).exists():
        return None
    return document


@login_required
@transaction.atomic
def edit_content(request, pk):
    item = get_object_or_404(Content.objects.select_for_update(), pk=pk)
    teaching_scope(request.user, item.offering_id)
    form = ContentForm(
        request.POST if request.method == "POST" else None,
        request.FILES or None,
        instance=item, offering=item.offering,
    )
    if item.document_id:
        form.fields["attachment"].help_text = (
            "Choose a replacement PDF (up to 5 MiB), or leave this blank to keep the current one."
        )
    if form.is_valid():
        previous = None
        upload = form.cleaned_data["attachment"]
        try:
            if upload:
                previous = removable_attachment(item)
                item.document = store_pdf(request.user, upload, replacing=previous)
        except ValidationError as exc:
            form.add_error("attachment", exc)
            record(request.user, "upload.denied", item)
        else:
            form.save()
            if previous:
                previous.delete()
                # Keep the old bytes until the database has saved the new link.
                transaction.on_commit(lambda: discard(previous))
            event = "content.attachment_saved" if upload else "content.updated"
            record(request.user, event, item)
            return redirect("course", pk=item.offering_id)
    return render(
        request, "lms/form.html", {"form": form, "title": "Edit course content"}
    )


@login_required
def roster(request, pk):
    offering = get_object_or_404(visible_offerings(request.user), pk=pk)
    if not manages(request.user, offering) and Membership.TEACHER not in roles(
        request.user, offering
    ):
        raise PermissionDenied
    students = (
        offering.membership_set.filter(role=Membership.STUDENT, status=Membership.ACTIVE)
        .select_related("account")
        .order_by("account__username")
    )
    return render(request, "instructor/roster.html", {
        "course_info": {"Title": offering.course.title},
        "enrollments": [
            {"FName": m.account.first_name, "LName": m.account.last_name, "identifier": m.account.username}
            for m in students
        ],
        "roster_css": static("original/css/instructor/modules.css"),
        "back_url": reverse("course", args=[offering.pk]), "back_label": "Back to course",
        "section": offering.section,
        "manage_access_url": reverse("registry_membership") if manages(request.user, offering) else "",
    })
