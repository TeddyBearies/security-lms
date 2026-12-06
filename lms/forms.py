"""Forms for coursework, marking, course management, and registry updates."""

import json

from django import forms
from django.utils.crypto import constant_time_compare, salted_hmac

from .models import Account, Assignment, Content, Course, Grade, Membership, Offering


class SectionForm(forms.ModelForm):
    def __init__(self, *args, offering, **kwargs):
        super().__init__(*args, **kwargs)
        # Only let teachers attach items to modules that belong to this section.
        self.fields["module"].queryset = offering.coursemodule_set.all()
        self.fields["module"].empty_label = "Whole section"


class ContentForm(SectionForm):
    attachment = forms.FileField(
        required=False,
        help_text="Optional PDF, DOCX, or ZIP, up to 10 MB.",
    )

    class Meta:
        model = Content
        fields = [
            "module",
            "kind",
            "title",
            "body",
            "external_url",
            "attachment",
            "published",
        ]
        labels = {"external_url": "Reviewed HTTPS link"}
        help_texts = {
            "published": "Publish after checking the text, link, and any attachment."
        }

    def clean(self):
        data = super().clean()
        has_any_content = (
            data.get("body")
            or data.get("external_url")
            or data.get("attachment")
            or self.instance.document_id
        )
        if not has_any_content:
            raise forms.ValidationError(
                "Add some text, a reviewed link, or an attachment."
            )
        return data


class AssignmentForm(SectionForm):
    class Meta:
        model = Assignment
        fields = ["module", "title", "instructions", "deadline", "maximum"]
        widgets = {
            "deadline": forms.DateTimeInput(
                format="%Y-%m-%dT%H:%M:%S",
                attrs={"type": "datetime-local", "step": 1},
            )
        }

    def clean_maximum(self):
        maximum = self.cleaned_data["maximum"]
        if self.instance.pk and Grade.objects.filter(
            submission__assignment=self.instance, mark__gt=maximum
        ).exists():
            raise forms.ValidationError(
                "An existing mark is higher than this maximum."
            )
        return maximum

    def clean_deadline(self):
        deadline = self.cleaned_data["deadline"]
        if not self.instance.pk:
            return deadline
        # Browsers round datetime-local inputs to whole seconds, so keep the
        # exact original timestamp when the teacher only edited text fields.
        if deadline == self.instance.deadline.replace(microsecond=0):
            return self.instance.deadline
        if deadline < self.instance.deadline:
            if self.instance.submission_set.filter(updated__gt=deadline).exists():
                raise forms.ValidationError(
                    "A submission was already received after this time."
                )
        return deadline


class GradeForm(forms.ModelForm):
    # Track both the student's uploaded document and the grade's edit counter
    # so marking never lands on a replaced file or overwrites another edit.
    submission_document_id = forms.IntegerField(widget=forms.HiddenInput)
    grade_version = forms.IntegerField(required=False, widget=forms.HiddenInput)
    submit_for_approval = forms.BooleanField(
        required=False,
        label="Submit this grade to the department manager for approval",
    )

    class Meta:
        model = Grade
        fields = ["mark", "feedback"]


class UploadForm(forms.Form):
    document = forms.FileField(
        help_text="PDF, DOCX, or ZIP, up to 10 MB. Replaces your previous submission."
    )


class CourseForm(forms.ModelForm):
    class Meta:
        model = Course
        fields = ["code", "title", "description"]


class OfferingForm(forms.ModelForm):
    class Meta:
        model = Offering
        fields = ["course", "section"]


class AccountForm(forms.ModelForm):
    class Meta:
        model = Account
        fields = ["username", "first_name", "last_name", "email"]
        labels = {"username": "University code (sign-in username)"}


class CorrectionForm(forms.ModelForm):
    # Signed snapshot of the current fields so two managers editing the same
    # record at once can't silently overwrite each other.
    version = forms.CharField(widget=forms.HiddenInput)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        target = self.instance
        state = [target._meta.label, target.pk]
        state.extend(getattr(target, key) for key in self.Meta.fields)
        if isinstance(target, Account):
            state.append(target.correction_requested_at)
        self.initial["version"] = salted_hmac(
            "lms.registry.correction",
            json.dumps(state, default=str),
            algorithm="sha256",
        ).hexdigest()

    def clean_version(self):
        token = self.cleaned_data["version"]
        if not constant_time_compare(token, self.initial["version"]):
            raise forms.ValidationError("The record changed. Reopen it before saving.")
        return token


class AccountCorrectionForm(CorrectionForm):
    identity_verified = forms.BooleanField(
        label="I checked the account holder’s university ID in person and confirmed these details."
    )

    class Meta:
        model = Account
        fields = ["first_name", "last_name", "email"]


class CourseCorrectionForm(CorrectionForm):
    class Meta:
        model = Course
        fields = ["code", "title", "description"]


class ScopeForm(forms.Form):
    account = forms.ModelChoiceField(Account.objects.none())
    offering = forms.ModelChoiceField(Offering.objects.none())
    role = forms.ChoiceField(choices=Membership.ROLES)
    action = forms.ChoiceField(choices=[("grant", "Grant"), ("revoke", "Revoke")])


class StaffForm(forms.Form):
    PRIVILEGE_CHOICES = [
        ("manager", "Department manager"),
        ("administrator", "IT administrator"),
        ("audit_reader", "Audit reader"),
        ("is_active", "Account active"),
    ]

    account = forms.ModelChoiceField(Account.objects.none())
    privilege = forms.ChoiceField(choices=PRIVILEGE_CHOICES, label="Role or status")
    action = forms.ChoiceField(choices=[("grant", "Enable"), ("revoke", "Disable")])
