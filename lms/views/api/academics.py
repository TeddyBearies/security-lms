"""Course listing and multi-stage grade approval workflow API endpoints."""

from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from pydantic import Field

from ...events import record
from ...models import Account, Grade, Membership
from ...policy import can_approve_grades, roles, visible_offerings
from .common import StrictSchema, jwt_required, parse_json_body


class GradeTransitionRequest(StrictSchema):
    action: str = Field(pattern="^(submit|approve_lock|publish|return_draft)$")
    version: int = Field(ge=1)
    mark: int | None = Field(default=None, ge=0)
    feedback: str | None = Field(default=None, max_length=5000)


@require_GET
@jwt_required()
def api_courses(request):
    """Return only the course offerings the signed-in user is allowed to see."""
    offerings = visible_offerings(request.api_user).select_related("course__department")
    courses = [
        {
            "offering_id": offering.pk,
            "course_code": offering.course.code,
            "title": offering.course.title,
            "section": offering.section,
            "department": offering.course.department.name,
        }
        for offering in offerings
    ]
    return JsonResponse({"courses": courses})


@csrf_exempt
@require_POST
@jwt_required()
@transaction.atomic
def api_grade_transition(request, pk):
    """Move a grade strictly through DRAFT -> SUBMITTED -> APPROVED_LOCKED -> PUBLISHED."""
    payload, error_response = parse_json_body(request, GradeTransitionRequest)
    if error_response:
        return error_response

    user = request.api_user
    # Separation of duties: pure IT/CISO administrators are never allowed to alter grades.
    if user.effective_role == Account.ROLE_ADMIN and not user.department_manager:
        record(user, "grade.transition_denied", obj=f"grade/{pk}", request=request, outcome="DENIED")
        return JsonResponse({"error": "Administrators cannot modify academic grades."}, status=403)

    grade = get_object_or_404(
        Grade.objects.select_for_update().select_related("submission__assignment__offering"),
        pk=pk,
    )
    offering = grade.submission.assignment.offering

    if grade.submission.student_id == user.pk:
        record(user, "grade.self_mutation_denied", obj=grade, request=request, outcome="DENIED")
        return JsonResponse({"error": "You cannot modify or approve your own grade."}, status=403)

    # Optimistic concurrency check: reject stale updates with HTTP 409 Conflict.
    if payload.version != grade.version:
        return JsonResponse(
            {
                "error": "Conflict: grade was updated concurrently. Reload the latest version.",
                "current_version": grade.version,
            },
            status=409,
        )

    is_teacher = Membership.TEACHER in roles(user, offering)
    is_approver = can_approve_grades(user, offering)

    if payload.action == "submit":
        if not is_teacher:
            return JsonResponse({"error": "Only the assigned faculty member can submit a draft grade."}, status=403)
        if grade.status != Grade.DRAFT:
            return JsonResponse({"error": f"Cannot submit a grade in state {grade.status}."}, status=409)
        if payload.mark is not None:
            if payload.mark > grade.submission.assignment.maximum:
                return JsonResponse({"error": "Mark exceeds assignment maximum."}, status=400)
            grade.mark = payload.mark
        if payload.feedback is not None:
            grade.feedback = payload.feedback
        grade.status = Grade.SUBMITTED

    elif payload.action == "approve_lock":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can lock grades."}, status=403)
        if grade.status != Grade.SUBMITTED:
            return JsonResponse({"error": f"Only SUBMITTED grades can be approved (current: {grade.status})."}, status=409)
        grade.status = Grade.APPROVED_LOCKED
        grade.approved_by = user
        grade.approved_at = timezone.now()

    elif payload.action == "publish":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can publish locked grades."}, status=403)
        if grade.status != Grade.APPROVED_LOCKED:
            return JsonResponse({"error": f"Grade must be APPROVED_LOCKED before publishing (current: {grade.status})."}, status=409)
        grade.status = Grade.PUBLISHED

    elif payload.action == "return_draft":
        if not is_approver:
            return JsonResponse({"error": "Only a department approver can return a submitted grade."}, status=403)
        if grade.status != Grade.SUBMITTED:
            return JsonResponse({"error": "Locked or published grades cannot be reverted to draft."}, status=409)
        grade.status = Grade.DRAFT

    grade.version += 1
    grade.save()
    record(
        user,
        f"grade.{payload.action}",
        obj=grade,
        request=request,
        outcome="SUCCESS",
        details={"new_status": grade.status, "version": grade.version},
    )
    return JsonResponse(
        {
            "grade_id": grade.pk,
            "status": grade.status,
            "version": grade.version,
            "published": grade.published,
        }
    )
