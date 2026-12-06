"""Course and assessment views use these rules to scope records to the signed-in user.
StaffMFAMiddleware also uses requires_mfa to decide who must verify a second factor.
"""

from django.db.models import Q
from django.shortcuts import get_object_or_404

from ..models import Account, Membership, Offering


def privileged(user):
    """Return True if this account holds any staff, manager, admin, or reviewer role."""
    has_staff_flag = user.administrator or user.manager or user.audit_reader
    has_staff_role = user.role in {
        Account.ROLE_FACULTY,
        Account.ROLE_APPROVER,
        Account.ROLE_ADMIN,
    }
    has_non_student_membership = (
        user.membership_set.filter(status=Membership.ACTIVE)
        .exclude(role=Membership.STUDENT)
        .exists()
    )
    return has_staff_flag or has_staff_role or has_non_student_membership


def ordinary_accounts(department_id):
    """Return non-staff accounts in one department that Registry may correct.

    This mirrors `privileged()` in reverse so staff, reviewers, managers, and
    administrators never appear in the department correction queue.
    """
    staff_memberships = Membership.objects.filter(status=Membership.ACTIVE).exclude(
        role=Membership.STUDENT
    )
    return (
        Account.objects.filter(
            department_id=department_id,
            role=Account.ROLE_STUDENT,
            administrator=False,
            manager=False,
            audit_reader=False,
            is_staff=False,
            is_superuser=False,
        )
        .exclude(pk__in=staff_memberships.values("account_id"))
    )


def requires_mfa(user):
    """All staff, managers, administrators, and reviewers must sign in with TOTP MFA."""
    return privileged(user)


def can_approve_grades(user, offering):
    """Only a Department Manager in the course's own department can lock or publish grades.

    IT Administrators are kept out of academic marking and approval on purpose.
    """
    return manages(user, offering)


def visible_offerings(user):
    """Return every course section this user is allowed to see."""
    scope = Q(membership__account=user, membership__status=Membership.ACTIVE)
    if user.department_manager:
        scope |= Q(course__department_id=user.department_id)
    return Offering.objects.filter(scope).select_related("course").distinct()


def teaching_scope(user, pk):
    """Fetch a course section only if the user is an active teacher for it."""
    return get_object_or_404(
        Offering,
        pk=pk,
        membership__account=user,
        membership__role=Membership.TEACHER,
        membership__status=Membership.ACTIVE,
    )


def roles(user, offering):
    """Return the set of active membership roles this user has in one course section."""
    return set(
        Membership.objects.filter(
            account=user, offering=offering, status=Membership.ACTIVE
        ).values_list("role", flat=True)
    )


def manages(user, offering):
    """Return True if the user is a Department Manager for this course's department."""
    return user.department_manager and user.department_id == offering.course.department_id
