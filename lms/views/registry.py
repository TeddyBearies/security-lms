from functools import wraps

from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.shortcuts import redirect, render
from django.utils import timezone

from ..events import record
from ..forms import AccountForm, CourseForm, OfferingForm, ScopeForm, StaffForm
from ..models import Account, Audit, Course, Department, Membership, Offering


def registry_access(view):
    @login_required
    @transaction.atomic
    @wraps(view)
    def checked(request, *args, **kwargs):
        if not (request.user.administrator or request.user.department_manager):
            raise PermissionDenied
        return view(request, *args, **kwargs)

    return checked


@registry_access
def registry(request):
    return render(request, "lms/registry.html")


@registry_access
def create_record(request, kind):
    user = request.user
    if kind == "course" and not user.department_manager:
        raise PermissionDenied
    form_type = AccountForm if kind == "account" else CourseForm
    form = form_type(request.POST if request.method == "POST" else None)
    if kind == "account" and user.administrator:
        form.fields["department"] = forms.ModelChoiceField(Department.objects.all())
    if form.is_valid():
        obj = form.save(commit=False)
        obj.department = form.cleaned_data.get("department", user.department)
        if kind == "account":
            obj.set_unusable_password()
        obj.save()
        record(user, kind + ".created", obj)
        return redirect("registry")
    return render(request, "lms/form.html", {"form": form, "title": "Create " + kind})


@registry_access
def offering(request):
    if not request.user.department_manager:
        raise PermissionDenied
    form = OfferingForm(request.POST if request.method == "POST" else None)
    form.fields["course"].queryset = Course.objects.filter(
        department=request.user.department
    )
    if form.is_valid():
        record(request.user, "offering.created", form.save())
        return redirect("registry")
    return render(
        request, "lms/form.html", {"form": form, "title": "Open a course section"}
    )


@registry_access
def membership(request):
    user = request.user
    form = ScopeForm(request.POST if request.method == "POST" else None)
    people = Account.objects.exclude(pk=user.pk)
    offerings = Offering.objects.all()
    if not user.administrator:
        people = people.filter(department=user.department)
        offerings = offerings.filter(course__department=user.department)
        form.fields["role"].choices = [
            (Membership.STUDENT, "Student"),
            (Membership.TEACHER, "Teacher"),
        ]
    form.fields["account"].queryset = people
    form.fields["offering"].queryset = offerings
    if form.is_valid():
        data = form.cleaned_data
        fields = {key: data[key] for key in ("account", "offering", "role")}
        # Serialise changes even when this is the student's first enrolment.
        Account.objects.select_for_update().get(pk=data["account"].pk)
        fields["status"] = Membership.ACTIVE
        if data["action"] == "grant":
            _, changed = Membership.objects.get_or_create(**fields)
        else:
            changed = Membership.objects.filter(**fields).update(
                status=Membership.WITHDRAWN, ended_at=timezone.now()
            )
        if changed:
            record(
                user,
                f"{data['role']}.{data['action']}.account.{data['account'].pk}",
                data["offering"],
            )
        return redirect("registry")
    return render(
        request, "lms/form.html", {"form": form, "title": "Manage course access"}
    )


@registry_access
def staff(request):
    if not request.user.administrator:
        raise PermissionDenied
    form = StaffForm(request.POST if request.method == "POST" else None)
    form.fields["account"].queryset = Account.objects.exclude(pk=request.user.pk)
    if form.is_valid():
        data = form.cleaned_data
        target = data["account"]
        setattr(target, data["privilege"], data["action"] == "grant")
        target.save(update_fields=[data["privilege"]])
        record(request.user, f"{data['privilege']}.{data['action']}", target)
        return redirect("registry")
    return render(
        request, "lms/form.html", {"form": form, "title": "Manage staff access"}
    )


@login_required
def audit(request):
    if not (request.user.administrator or request.user.audit_reader):
        raise PermissionDenied
    return render(
        request, "lms/audit.html", {"events": Audit.objects.order_by("-pk")[:200]}
    )
