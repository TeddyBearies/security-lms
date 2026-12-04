from django.db.models import Q
from django.shortcuts import get_object_or_404

from .models import Membership, Offering


def privileged(user):
    return (
        user.administrator
        or user.manager
        or user.audit_reader
        or user.membership_set.filter(status=Membership.ACTIVE).exclude(role=Membership.STUDENT).exists()
    )


def visible_offerings(user):
    scope = Q(membership__account=user, membership__status=Membership.ACTIVE)
    if user.manager and user.department_id:
        scope |= Q(course__department_id=user.department_id)
    return Offering.objects.filter(scope).select_related("course").distinct()


def teaching_scope(user, pk):
    return get_object_or_404(
        Offering, pk=pk, membership__account=user, membership__role=Membership.TEACHER,
        membership__status=Membership.ACTIVE,
    )


def roles(user, offering):
    return set(
        Membership.objects.filter(account=user, offering=offering, status=Membership.ACTIVE).values_list(
            "role", flat=True
        )
    )


def manages(user, offering):
    return user.manager and user.department_id == offering.course.department_id
