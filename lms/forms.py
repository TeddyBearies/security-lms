from django import forms

from .models import Account, Assignment, Content, Course, Grade, Membership, Offering


class ContentForm(forms.ModelForm):
    attachment = forms.FileField(required=False, help_text="Optional PDF, up to 5 MiB.")

    class Meta:
        model = Content
        fields = ["kind", "title", "body", "attachment", "published"]


class AssignmentForm(forms.ModelForm):
    class Meta:
        model = Assignment
        fields = ["title", "instructions", "deadline", "maximum"]
        widgets = {"deadline": forms.DateTimeInput(attrs={"type": "datetime-local"})}


class GradeForm(forms.ModelForm):
    version = forms.IntegerField(widget=forms.HiddenInput)

    class Meta:
        model = Grade
        fields = ["mark", "feedback", "published"]


class UploadForm(forms.Form):
    document = forms.FileField(
        help_text="PDF only, up to 5 MiB. Replaces your previous submission."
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


class ScopeForm(forms.Form):
    account = forms.ModelChoiceField(Account.objects.none())
    offering = forms.ModelChoiceField(Offering.objects.none())
    role = forms.ChoiceField(choices=Membership.ROLES)
    action = forms.ChoiceField(choices=[("grant", "Grant"), ("revoke", "Revoke")])


class StaffForm(forms.Form):
    account = forms.ModelChoiceField(Account.objects.none())
    privilege = forms.ChoiceField(
        choices=[
            (v, v.replace("_", " ").title())
            for v in ("manager", "administrator", "audit_reader", "is_active")
        ]
    )
    action = forms.ChoiceField(choices=[("grant", "Enable"), ("revoke", "Disable")])
