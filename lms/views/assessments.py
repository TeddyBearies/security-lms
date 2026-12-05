from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Prefetch, Q
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from ..events import record
from ..files import discard, download_filename, store_upload, verify_stored_file
from ..forms import GradeForm, UploadForm
from ..models import Assignment, Content, Grade, Membership, Submission
from ..policy import can_approve_grades, manages, roles


def assessment_access(user, assignment):
    access = roles(user, assignment.offering)
    reviewer = bool({Membership.TEACHER, Membership.EXAMINER} & access) or manages(
        user, assignment.offering
    )
    if not reviewer and Membership.STUDENT not in access:
        raise Http404
    return access, reviewer


@login_required
@transaction.atomic
def assignment(request, pk):
    assignments = Assignment.objects.select_related("offering__course")
    if request.method == "POST":
        # Read the current deadline after any teacher editing it has finished.
        assignments = assignments.select_for_update(of=("self",))
    item = get_object_or_404(assignments, pk=pk)
    access, reviewer = assessment_access(request.user, item)
    can_submit = Membership.STUDENT in access and timezone.now() < item.deadline
    form = UploadForm(
        request.POST if request.method == "POST" else None, request.FILES or None
    )
    if request.method == "POST":
        if not can_submit:
            raise Http404
        if form.is_valid():
            old = Submission.objects.filter(
                student=request.user, assignment=item
            ).first()
            if timezone.now() >= item.deadline:
                form.add_error(None, "The deadline has passed.")
            else:
                try:
                    doc = store_upload(
                        request.user,
                        form.cleaned_data["document"],
                        replacing=old.document if old else None,
                    )
                except ValidationError as exc:
                    record(request.user, "upload.denied", item)
                    form.add_error("document", exc)
                else:
                    submission, _ = Submission.objects.update_or_create(
                        student=request.user,
                        assignment=item,
                        defaults={"document": doc},
                    )
                    if old:
                        previous = old.document
                        removed, _ = Grade.objects.filter(submission=submission).delete()
                        if removed:
                            record(request.user, "grade.cleared_on_replacement", submission)
                        previous.delete()
                        transaction.on_commit(lambda: discard(previous))
                    record(request.user, "submission.saved", submission)
                    return redirect("assignment", pk=pk)
    work = item.submission_set.select_related("student")
    visible_grades = Grade.objects.filter(published=True)
    if reviewer:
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
        "lms/assignment.html",
        {
            "item": item,
            "work": work,
            "form": form if can_submit else None,
            "teacher": Membership.TEACHER in access,
            "approver": can_approve_grades(request.user, item.offering),
        },
    )


@login_required
@transaction.atomic
def mark(request, pk):
    sub = get_object_or_404(Submission.objects.select_related("assignment"), pk=pk)
    Assignment.objects.select_for_update().get(pk=sub.assignment_id)
    sub.refresh_from_db()
    if (
        Membership.TEACHER not in roles(request.user, sub.assignment.offering)
        or sub.student_id == request.user.pk
    ):
        raise Http404
    grade = Grade.objects.filter(submission=sub).first()
    if grade and grade.status != Grade.DRAFT and request.method == "POST":
        # Once submitted to an approver or locked, faculty can no longer edit the grade.
        return render(
            request,
            "lms/form.html",
            {
                "title": f"Grade locked for {sub.student}",
                "form": GradeForm(instance=grade, initial={"version": sub.document_id}),
                "locked_notice": "This grade has already been submitted for approval or locked.",
            },
            status=409,
        )
    form = GradeForm(
        request.POST if request.method == "POST" else None,
        instance=grade,
        initial={"version": sub.document_id, "grade_version": grade.version if grade else 0},
    )
    if form.is_valid():
        expected_gv = form.cleaned_data.get("grade_version")
        if form.cleaned_data["version"] != sub.document_id:
            form.add_error(
                None, "The student replaced this submission. Reopen it before marking."
            )
        elif grade and expected_gv is not None and expected_gv != grade.version:
            form.add_error(
                None, "Another reviewer updated this grade. Reopen before saving."
            )
        elif form.cleaned_data["mark"] > sub.assignment.maximum:
            form.add_error("mark", "The mark exceeds the assignment maximum.")
        else:
            grade = form.save(commit=False)
            grade.submission, grade.marker = sub, request.user
            if grade.pk:
                grade.version += 1
            # Faculty can only save a DRAFT or submit it to the department approver — never publish directly.
            grade.status = (
                Grade.SUBMITTED
                if form.cleaned_data.get("submit_for_approval")
                else Grade.DRAFT
            )
            grade.save()
            record(
                request.user,
                "grade.submit" if grade.status == Grade.SUBMITTED else "grade.saved",
                grade,
                request=request,
            )
            return redirect("assignment", pk=sub.assignment_id)
    return render(
        request, "lms/form.html", {"title": f"Mark work by {sub.student}", "form": form}
    )


@login_required
@transaction.atomic
def approve_grade(request, pk):
    """Allow a department ROLE_APPROVER to return, lock, or publish a submitted grade."""
    grade = get_object_or_404(
        Grade.objects.select_for_update().select_related("submission__assignment__offering"),
        pk=pk,
    )
    offering = grade.submission.assignment.offering
    if not can_approve_grades(request.user, offering) or grade.submission.student_id == request.user.pk:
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
    return redirect("assignment", pk=grade.submission.assignment_id)


@login_required
def download(request, pk, kind):
    if kind == "work":
        sub = get_object_or_404(Submission, pk=pk)
        _, reviewer = assessment_access(request.user, sub.assignment)
        if not reviewer and sub.student_id != request.user.pk:
            raise Http404
        doc = sub.document
    else:
        item = get_object_or_404(Content, pk=pk, document__isnull=False)
        access = roles(request.user, item.offering)
        if Membership.TEACHER not in access and not (
            item.published and Membership.STUDENT in access
        ):
            raise Http404
        doc = item.document
    try:
        stream = verify_stored_file(doc)
    except (FileNotFoundError, ValidationError) as exc:
        record(request.user, "document.verification_failed", doc, request=request, outcome="DENIED")
        raise Http404 from exc
    return FileResponse(
        stream,
        as_attachment=True,
        filename=download_filename(doc),
        content_type=doc.file_type or "application/pdf",
    )
