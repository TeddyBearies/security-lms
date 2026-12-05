from axes.utils import reset as reset_axes
from django.contrib.auth.views import PasswordResetConfirmView
from django.db import transaction
from django.urls import reverse_lazy

from ..events import record


class RecoveryConfirm(PasswordResetConfirmView):
    template_name = "lms/recover.html"
    success_url = reverse_lazy("two_factor:login")

    @transaction.atomic
    def form_valid(self, form):
        response = super().form_valid(form)
        reset_axes(username=self.user.get_username())
        record(self.user, "recovery.completed")
        return response
