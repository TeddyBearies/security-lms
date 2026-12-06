"""Views for assignments, student submissions, marking, grade approval, and downloads."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Prefetch, Q
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from ..security.audit import record
from ..security.uploads import discard, download_filename, store_upload, verify_stored_file
from ..forms import AssignmentForm, GradeForm, UploadForm
from ..models import Assignment, Content, Grade, Membership, Submission
from ..security.permissions import can_approve_grades, manages, roles, teaching_scope


def assessment_access(user, item):
    """Return `(roles, is_reviewer)` for an assignment, or raise 404 if the user has no access."""
    access = roles(user, item.offering)
    is_reviewer = bool({Membership.TEACHER, Membership.EXAMINER} & access) or manages(
        user, item.offering
    )
    if not is_reviewer and Membership.STUDENT not in access:
        raise Http404
    return access, is_reviewer


def _save_student_submission(request, item, form):
    """Validate, scan, and save a student's upload, replacing any earlier file after commit."""
    if timezone.now() >= item.deadline:
        form.add_error(None, "The deadline has passed.")
        return False

    previous_submission = Submission.objects.filter(
        student=request.user, assignment=item
    ).first()
    replacing = previous_submission.document if previous_submission else None

    try:
        new_doc = store_upload(
            request.user,
            form.cleaned_data["document"],
            replacing=replacing,
        )
    except ValidationError as exc:
        record(request.user, "upload.denied", item, request=request, outcome="DENIED")
        form.add_error("document", exc)
        return False

    submission, _ = Submission.objects.update_or_create(
        student=request.user,
        assignment=item,
        defaults={"document": new_doc},
    )
    if previous_submission:
        old_doc = previous_submission.document
        # Replacing the file invalidates any earlier mark on the previous submission.
        removed, _ = Grade.objects.filter(submission=submission).delete()
        if removed:
            record(
                request.user,
                "grade.cleared_on_replacement",
                submission,
                request=request,
            )
        old_doc.delete()
        # Only unlink the old bytes after the database transaction commits cleanly.
        transaction.on_commit(lambda: discard(old_doc))

    record(request.user, "submission.saved", submission, request=request)
    return True


@login_required
@transaction.atomic
def assignment(request, pk):
    """Show one assignment, its submissions, and the upload form for enrolled students."""
    assignments = Assignment.objects.select_related("offering__course")
    if request.method == "POST":
        # Lock the assignment row so we read the latest deadline if a teacher edits it at the same time.
        assignments = assignments.select_for_update(of=("self",))

    item = get_object_or_404(assignments, pk=pk)
    access, is_reviewer = assessment_access(request.user, item)
    can_submit = Membership.STUDENT in access and timezone.now() < item.deadline
    form = UploadForm(
        request.POST if request.method == "POST" else None,
        request.FILES or None,
    )

    if request.method == "POST":
        if not can_submit:
            raise Http404
        if form.is_valid() and _save_student_submission(request, item, form):
            return redirect("assignment", pk=pk)

    work = item.submission_set.select_related("student")
    visible_grades = Grade.objects.filter(published=True)
    if is_reviewer:
        # Reviewers can inspect classmates' drafts, but never their own unpublished grade.
        visible_grades = Grade.objects.filter(
            Q(published=True) | ~Q(submission__student=request.user)
        )
    else:
        work = work.filter(student=request.user)

    work = work.prefetch_related(
        Prefetch("grade", queryset=visible_grades, to_attr="visible_grade")
    )
    return render(
        request,
        "assessments/detail.html",
        {
            "item": item,
            "work": work,
            "form": form if can_submit else None,
            "teacher": Membership.TEACHER in access,
            "approver": can_approve_grades(request.user, item.offering),
            "reviewer": is_reviewer,
        },
    )


@login_required
@transaction.atomic
def edit_assignment(request, pk):
    """Let an active teacher edit an assignment's details, deadline, or maximum mark."""
    item = get_object_or_404(Assignment.objects.select_for_update(), pk=pk)
    teaching_scope(request.user, item.offering_id)
    form = AssignmentForm(
        request.POST if request.method == "POST" else None,
        instance=item,
        offering=item.offering,
    )
    if form.is_valid():
        form.save()
        record(request.user, "assignment.updated", item, request=request)
        return redirect("assignment", pk=pk)
    return render(
        request, "pages/form.html", {"form": form, "title": "Edit assignment"}
    )


@login_required
@transaction.atomic
def mark(request, pk):
    """Let an assigned teacher save a draft mark or submit it to the department manager."""
    sub = get_object_or_404(Submission.objects.select_related("assignment"), pk=pk)
    Assignment.objects.select_for_update().get(pk=sub.assignment_id)
    sub.refresh_from_db()

    is_teacher = Membership.TEACHER in roles(request.user, sub.assignment.offering)
    if not is_teacher or sub.student_id == request.user.pk:
        raise Http404

    grade = Grade.objects.filter(submission=sub).first()
    if grade and grade.status != Grade.DRAFT:
        # Once a grade has been submitted or locked, teachers can't edit it anymore.
        notice = "This grade has already been submitted for approval or locked."
        status_code = 409 if request.method == "POST" else 200
        return render(
            request,
            "pages/form.html",
            {
                "title": f"Grade locked for {sub.student}",
                "locked_notice": notice,
                "back_url": f"/assessments/{sub.assignment_id}/",
            },
            status=status_code,
        )

    form = GradeForm(
        request.POST if request.method == "POST" else None,
        instance=grade,
        initial={
            "submission_document_id": sub.document_id,
            "grade_version": grade.version if grade else 0,
        },
    )
    if form.is_valid():
        expected_version = form.cleaned_data.get("grade_version")
        if form.cleaned_data["submission_document_id"] != sub.document_id:
            form.add_error(
                None, "The student replaced this submission. Reopen it before marking."
            )
        elif grade and expected_version is not None and expected_version != grade.version:
            form.add_error(
                None, "Another reviewer updated this grade. Reopen before saving."
            )
        elif form.cleaned_data["mark"] > sub.assignment.maximum:
            form.add_error("mark", "The mark exceeds the assignment maximum.")
        else:
            grade = form.save(commit=False)
            grade.submission = sub
            grade.marker = request.user
            if grade.pk:
                grade.version += 1
            # Teachers can save a draft or send it for approval, but never publish directly.
            grade.status = (
                Grade.SUBMITTED
                if form.cleaned_data.get("submit_for_approval")
                else Grade.DRAFT
            )
            grade.save()
            event_name = (
                "grade.submit" if grade.status == Grade.SUBMITTED else "grade.saved"
            )
            record(request.user, event_name, grade, request=request)
            return redirect("assignment", pk=sub.assignment_id)

    return render(
        request,
        "pages/form.html",
        {"title": f"Mark work by {sub.student}", "form": form},
    )


@login_required
@transaction.atomic
def approve_grade(request, pk):
    """Let a department manager return, lock, or publish a submitted grade."""
    grade = get_object_or_404(
        Grade.objects.select_for_update().select_related("submission__assignment__offering"),
        pk=pk,
    )
    offering = grade.submission.assignment.offering
    if (
        not can_approve_grades(request.user, offering)
        or grade.submission.student_id == request.user.pk
    ):
        raise Http404

    if request.method == "POST":
        action = request.POST.get("action", "")
        if action == "approve_lock" and grade.status == Grade.SUBMITTED:
            grade.status = Grade.APPROVED_LOCKED
            grade.approved_by = request.user
            grade.approved_at = timezone.now()
            grade.version += 1
            grade.save()
            record(request.user, "grade.approve_lock", grade, request=request)
        elif action == "publish" and grade.status == Grade.APPROVED_LOCKED:
            grade.status = Grade.PUBLISHED
            grade.version += 1
            grade.save()
            record(request.user, "grade.publish", grade, request=request)
        elif action == "return_draft" and grade.status == Grade.SUBMITTED:
            grade.status = Grade.DRAFT
            grade.version += 1
            grade.save()
            record(request.user, "grade.return_draft", grade, request=request)
        else:
            messages.warning(
                request,
                "That grade action couldn't be applied because the grade's status already changed.",
            )

    return redirect("assignment", pk=grade.submission.assignment_id)


@login_required
def download(request, pk, kind):
    """Verify a stored file's SHA-256 hash and stream it as a download if permitted."""
    if kind == "work":
        sub = get_object_or_404(Submission, pk=pk)
        _, is_reviewer = assessment_access(request.user, sub.assignment)
        if not is_reviewer and sub.student_id != request.user.pk:
            raise Http404
        doc = sub.document
    else:
        item = get_object_or_404(Content, pk=pk, document__isnull=False)
        access = roles(request.user, item.offering)
        can_read_material = Membership.TEACHER in access or (
            item.published and Membership.STUDENT in access
        )
        if not can_read_material:
            raise Http404
        doc = item.document

    try:
        stream = verify_stored_file(doc)
    except (FileNotFoundError, ValidationError) as exc:
        record(
            request.user,
            "document.verification_failed",
            doc,
            request=request,
            outcome="DENIED",
        )
        raise Http404 from exc

    return FileResponse(
        stream,
        as_attachment=True,
        filename=download_filename(doc),
        content_type=doc.file_type or "application/pdf",
    )
