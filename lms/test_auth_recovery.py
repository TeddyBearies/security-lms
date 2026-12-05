import json
from datetime import timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth.tokens import default_token_generator
from django.core.management import CommandError, call_command
from django.test import TestCase
from django.urls import reverse
from django_otp.oath import totp
from django_otp.plugins.otp_static.models import StaticDevice
from django_otp.plugins.otp_totp.models import TOTPDevice

from .models import Account, Audit, Course, Department, Membership, Offering


class AuthAndRecoveryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Computing")
        cls.course = Course.objects.create(
            department=cls.dept, code="DB101", title="Database Design"
        )
        cls.section = Offering.objects.create(course=cls.course, section="Autumn / A")
        cls.teacher = Account.objects.create_user("teacher-1", department=cls.dept)
        Membership.objects.create(
            account=cls.teacher, offering=cls.section, role=Membership.TEACHER
        )

    def _import_student(self):
        folder = self.enterContext(TemporaryDirectory())
        export = Path(folder) / "enrolment.json"
        export.write_text(
            json.dumps(
                {
                    "student_id": 1,
                    "first_name": "Ada",
                    "last_name": "Brooks",
                    "email": "ada.pilot@example.test",
                    "course_id": 1,
                    "title": "Database Design",
                    "description": "Relational modelling",
                    "enrolment_id": 1,
                    "enrolled_on": "2025-09-01",
                    "role": "Student",
                    "status": "Enrolled",
                }
            )
        )
        call_command(
            "import_enrolment",
            export,
            department="Pilot department",
            section="Pilot section",
            stdout=StringIO(),
        )
        return Account.objects.get(username="student-1")

    def test_b1_imported_account_activation_argon2_policy_and_axes_lockout(self):
        student = self._import_student()
        self.assertFalse(student.has_usable_password())

        output = StringIO()
        with (
            patch(
                "lms.management.commands.recovery_link.authenticated_operator",
                return_value="registry.op",
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command("recovery_link", student.username, stdout=output)
        recovery_path = output.getvalue().strip()
        form_url = self.client.get(recovery_path).url

        for weak in [
            "short123",
            "password1234",
            "123456789012",
            "ada.pilot@example.test",
        ]:
            with self.subTest(weak=weak):
                resp = self.client.post(
                    form_url, {"new_password1": weak, "new_password2": weak}
                )
                self.assertEqual(resp.status_code, 200)
                self.assertIn("new_password2", resp.context["form"].errors)

        strong = "CampusShield-Fictional-Learner-2026!"
        activated = self.client.post(
            form_url, {"new_password1": strong, "new_password2": strong}
        )
        self.assertRedirects(activated, reverse("two_factor:login"))
        student.refresh_from_db()
        self.assertTrue(student.password.startswith("argon2$"))
        self.assertTrue(
            Audit.objects.filter(
                actor=student.username, event="recovery.completed"
            ).exists()
        )

        # Single-use: revisiting the original recovery URL fails.
        reused = self.client.get(recovery_path)
        self.assertContains(reused, "This recovery link is invalid or expired.")

        # Ordinary learner signs in via adapted login without MFA and opens course.
        login_url = reverse("two_factor:login")
        self.client.get(login_url)
        signed_in = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": student.username,
                "auth-password": strong,
            },
        )
        self.assertRedirects(signed_in, reverse("home"))
        self.assertContains(self.client.get(reverse("home")), "Database Design")
        self.client.post(reverse("logout"))

        # Axes lockout after 5 failed attempts blocks even the valid password.
        self.client.get(login_url)
        for _ in range(5):
            attempt = self.client.post(
                login_url,
                {
                    "login_view-current_step": "auth",
                    "auth-username": student.username,
                    "auth-password": "wrong-attempt-value",
                },
            )
        self.assertEqual(attempt.status_code, 429)
        blocked_valid = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": student.username,
                "auth-password": strong,
            },
        )
        self.assertEqual(blocked_valid.status_code, 429)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertTrue(
            Audit.objects.filter(actor=student.username, event="login.denied").exists()
        )

        # Verified in-person recovery clears active Axes lockout so the recovered account can sign in.
        out2 = StringIO()
        with (
            patch(
                "lms.management.commands.recovery_link.authenticated_operator",
                return_value="registry.op",
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command("recovery_link", student.username, stdout=out2)
        reset_form_url = self.client.get(out2.getvalue().strip()).url
        recovered_pw = "CampusShield-PostLockout-Recovery-2026!"
        self.assertRedirects(
            self.client.post(
                reset_form_url,
                {"new_password1": recovered_pw, "new_password2": recovered_pw},
            ),
            login_url,
        )
        self.client.get(login_url)
        unlocked = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": student.username,
                "auth-password": recovered_pw,
            },
        )
        self.assertRedirects(unlocked, reverse("home"))

    def test_b2_staff_first_device_enrolment_totp_rejection_and_single_use_backup(self):
        password = "CampusShield-Fictional-Teacher-2026!"
        self.teacher.set_password(password)
        self.teacher.save()
        login_url = reverse("two_factor:login")
        setup_url = reverse("two_factor:setup")

        # First sign-in redirects staff without a device to first-device enrolment.
        self.client.get(login_url)
        first = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.assertRedirects(first, reverse("home"), fetch_redirect_response=False)
        self.assertRedirects(
            self.client.get(reverse("home")), setup_url, fetch_redirect_response=False
        )

        # Complete first-device TOTP enrolment wizard.
        self.client.get(setup_url)
        gen = self.client.post(setup_url, {"setup_view-current_step": "welcome"})
        self.assertEqual(gen.status_code, 200)
        key_hex = gen.context["wizard"]["form"].key
        code = str(totp(bytes.fromhex(key_hex))).zfill(6)
        done = self.client.post(
            setup_url,
            {
                "setup_view-current_step": "generator",
                "generator-token": code,
            },
        )
        self.assertRedirects(done, reverse("two_factor:setup_complete"))
        device = TOTPDevice.objects.get(user=self.teacher, confirmed=True)

        # Staff cannot disable MFA.
        self.assertEqual(
            self.client.get(reverse("two_factor:disable")).status_code, 403
        )
        self.client.post(reverse("logout"))

        # Fresh sign-in rejects invalid TOTP code, then accepts a valid TOTP code.
        self.client.get(login_url)
        challenge = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.assertContains(challenge, "Check your authenticator")
        valid_code = str(totp(device.bin_key)).zfill(6)
        wrong_code = "000000" if valid_code != "000000" else "111111"
        bad = self.client.post(
            login_url,
            {"login_view-current_step": "token", "token-otp_token": wrong_code},
        )
        self.assertEqual(bad.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        device.refresh_from_db()
        self.assertGreaterEqual(device.throttling_failure_count, 1)
        # Clear setup replay/throttle state to simulate waiting for the next 30s TOTP window.
        device.last_t = -1
        device.throttling_failure_count = 0
        device.throttling_failure_timestamp = None
        device.save(
            update_fields=[
                "last_t",
                "throttling_failure_count",
                "throttling_failure_timestamp",
            ]
        )
        valid_code = str(totp(device.bin_key)).zfill(6)
        good = self.client.post(
            login_url,
            {"login_view-current_step": "token", "token-otp_token": valid_code},
        )
        self.assertRedirects(good, reverse("home"))
        self.client.post(reverse("logout"))

        # Backup code works once and cannot be reused.
        backup = StaticDevice.objects.create(user=self.teacher, name="backup")
        token = backup.token_set.create(token="ONCECODE")
        self.client.get(login_url)
        self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.client.post(
            login_url,
            {"login_view-current_step": "token", "wizard_goto_step": "backup"},
        )
        used = self.client.post(
            login_url,
            {"login_view-current_step": "backup", "backup-otp_token": token.token},
        )
        self.assertRedirects(used, reverse("home"))
        self.assertFalse(backup.token_set.exists())
        self.client.post(reverse("logout"))

        # Second attempt with the consumed backup code fails.
        backup.token_set.create(token="OTHERONE")
        self.client.get(login_url)
        self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.client.post(
            login_url,
            {"login_view-current_step": "token", "wizard_goto_step": "backup"},
        )
        replay = self.client.post(
            login_url,
            {"login_view-current_step": "backup", "backup-otp_token": token.token},
        )
        self.assertEqual(replay.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_b3_operator_authorisation_expiry_and_help_link_from_login(self):
        # Login page links directly to recovery help.
        login_page = self.client.get(reverse("two_factor:login"))
        help_url = reverse("help")
        self.assertContains(login_page, f'href="{help_url}"')
        help_page = self.client.get(help_url)
        self.assertContains(help_page, "15 minutes")
        self.assertContains(help_page, "lost")

        # Root and effective-uid mismatch are denied by authenticated_operator.
        command = "lms.management.commands.recovery_link"
        with patch(command + ".os") as mock_os:
            mock_os.getuid.return_value = 0
            mock_os.geteuid.return_value = 0
            with self.assertRaises(CommandError):
                call_command("recovery_link", self.teacher.username, stdout=StringIO())
            mock_os.getuid.return_value = 501
            mock_os.geteuid.return_value = 0
            with self.assertRaises(CommandError):
                call_command("recovery_link", self.teacher.username, stdout=StringIO())

        # Expired recovery link is rejected on the recovery view.
        output = StringIO()
        with (
            patch(command + ".authenticated_operator", return_value="it.operator"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command("recovery_link", self.teacher.username, stdout=output)
        recovery_path = output.getvalue().strip()
        with patch.object(
            default_token_generator,
            "_now",
            return_value=default_token_generator._now() + timedelta(minutes=16),
        ):
            expired = self.client.get(recovery_path)
            self.assertContains(expired, "This recovery link is invalid or expired.")
