"""Server-side RBAC, offering scope and approval authority helpers (M01, M03)."""

from django.db.models import Q
from django.shortcuts import get_object_or_404

from .models import Account, Membership, Offering


def privileged(user):
    """Return True for any account with staff, approver, admin or reviewer access."""
    return (
        user.administrator
        or user.manager
        or user.audit_reader
        or user.role in {Account.ROLE_FACULTY, Account.ROLE_APPROVER, Account.ROLE_ADMIN}
        or user.membership_set.filter(status=Membership.ACTIVE)
        .exclude(role=Membership.STUDENT)
        .exists()
    )


def requires_mfa(user):
    """SRS M01-06: Mandatory MFA for Faculty, Approver, Admin, and read-only staff."""
    if user.role == Account.SERVICE_ACCOUNT:
        return False
    return privileged(user)


def can_approve_grades(user, offering):
    """Only ROLE_APPROVER / Department Manager in the course's department may lock/publish grades.

    SRS M01-01 / M03-03 explicitly prevents pure ROLE_ADMIN (IT/CISO) from modifying grades.
    """
    return manages(user, offering)


def visible_offerings(user):
    scope = Q(membership__account=user, membership__status=Membership.ACTIVE)
    if user.department_manager:
        scope |= Q(course__department_id=user.department_id)
    return Offering.objects.filter(scope).select_related("course").distinct()


def teaching_scope(user, pk):
    return get_object_or_404(
        Offering,
        pk=pk,
        membership__account=user,
        membership__role=Membership.TEACHER,
        membership__status=Membership.ACTIVE,
    )


def roles(user, offering):
    return set(
        Membership.objects.filter(
            account=user, offering=offering, status=Membership.ACTIVE
        ).values_list("role", flat=True)
    )


def manages(user, offering):
    return user.department_manager and user.department_id == offering.course.department_id
