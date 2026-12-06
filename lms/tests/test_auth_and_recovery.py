"""Tests for sign-in, password recovery, TOTP MFA, backup codes, and Axes lockout."""

from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.contrib.auth.tokens import default_token_generator
from django.core.management import CommandError, call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from django_otp.oath import totp
from django_otp.plugins.otp_static.models import StaticDevice
from django_otp.plugins.otp_totp.models import TOTPDevice

from lms.models import Account, Assignment, Audit, Course, Department, Membership, Offering

from .helpers import LMSTestCase


class AuthAndRecoveryTests(LMSTestCase):
    mock_clamav = False

    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name="Computing")
        cls.course = Course.objects.create(
            department=cls.dept, code="DB101", title="Database Design"
        )
        cls.section = Offering.objects.create(course=cls.course, section="Autumn / A")
        cls.task = Assignment.objects.create(
            offering=cls.section,
            title="Review",
            instructions="Upload your report.",
            maximum=20,
            deadline=timezone.now() + timedelta(hours=1),
        )
        cls.teacher = Account.objects.create_user("teacher-1", department=cls.dept)
        Membership.objects.create(
            account=cls.teacher, offering=cls.section, role=Membership.TEACHER
        )

    def _create_pending_student(self, username="student-1"):
        student = Account(
            username=username,
            first_name="Ada",
            last_name="Brooks",
            email="ada.pilot@example.test",
            department=self.dept,
        )
        student.set_unusable_password()
        student.save()
        Membership.objects.create(
            account=student, offering=self.section, role=Membership.STUDENT
        )
        return student

    def _issue_recovery_link(self, username, operator="registry.op", lost_authenticator=False):
        output = StringIO()
        with (
            patch(
                "lms.management.commands.recovery_link.authenticated_operator",
                return_value=operator,
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            call_command(
                "recovery_link",
                username,
                lost_authenticator=lost_authenticator,
                stdout=output,
            )
        return output.getvalue().strip()

    def test_public_entry_blocks_registration_and_requires_login(self):
        self.assertTemplateUsed(self.client.get("/"), "pages/home.html")
        self.assertContains(self.client.get("/"), "Sign in")
        self.assertNotContains(self.client.get("/"), "/register")

        count = Account.objects.count()
        for url in ("/register", "/register/"):
            self.assertEqual(self.client.post(url, {"username": "new"}).status_code, 404)
        self.assertEqual(
            self.client.post(reverse("registry_accounts"), {"username": "new"}).status_code,
            302,
        )
        self.assertEqual(Account.objects.count(), count)
        self.assertContains(
            self.client.get(reverse("two_factor:login")), 'name="auth-username"'
        )
        self.assertEqual(
            self.client.get(reverse("assignment", args=[self.task.pk])).status_code, 302
        )

    def test_student_sign_in_returns_to_requested_course_and_requires_csrf(self):
        student = self._create_pending_student("student-redirect")
        password = "Student-Password-Redirect-2026!"
        student.set_password(password)
        student.save()

        client = Client(enforce_csrf_checks=True)
        course_url = reverse("course", args=[self.section.pk])
        login_url = client.get(course_url).url
        page = client.get(login_url)
        self.assertContains(page, "Your username is your university code.")

        fields = {
            "login_view-current_step": "auth",
            "auth-username": student.username,
            "auth-password": password,
        }
        self.assertEqual(client.post(login_url, fields).status_code, 403)

        fields["csrfmiddlewaretoken"] = client.cookies["csrftoken"].value
        invalid = client.post(login_url, {**fields, "auth-password": "mistyped"})
        error = invalid.context["wizard"]["form"].non_field_errors()[0]
        self.assertContains(invalid, error)
        self.assertRedirects(client.post(login_url, fields), course_url)

    def test_account_activation_enforces_password_rules_and_single_use_links(self):
        student = self._create_pending_student()
        self.assertFalse(student.has_usable_password())

        recovery_path = self._issue_recovery_link(student.username)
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

        # Revisiting the single-use recovery URL after activation must fail.
        reused = self.client.get(recovery_path)
        self.assertContains(reused, "This recovery link is invalid or expired.")

        # Ordinary student signs in cleanly without MFA.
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

    def test_axes_lockout_and_recovery_unlock(self):
        student = self._create_pending_student("student-lockout")
        strong = "CampusShield-Lockout-Test-2026!"
        student.set_password(strong)
        student.save()

        login_url = reverse("two_factor:login")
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

        # Even the right password is blocked while locked out.
        blocked = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": student.username,
                "auth-password": strong,
            },
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertTrue(
            Audit.objects.filter(actor=student.username, event="login.denied").exists()
        )

        # Completing an operator recovery link clears the Axes lockout.
        reset_path = self._issue_recovery_link(student.username)
        reset_form_url = self.client.get(reset_path).url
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

    def test_staff_must_enrol_and_verify_totp_and_cannot_disable_mfa(self):
        password = "CampusShield-Fictional-Teacher-2026!"
        self.teacher.set_password(password)
        self.teacher.save()
        login_url = reverse("two_factor:login")
        setup_url = reverse("two_factor:setup")

        # First sign-in redirects staff without a device to TOTP setup.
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

        # Complete the TOTP setup wizard.
        self.client.get(setup_url)
        gen = self.client.post(setup_url, {"setup_view-current_step": "welcome"})
        self.assertEqual(gen.status_code, 200)
        key_hex = gen.context["wizard"]["form"].key
        code = str(totp(bytes.fromhex(key_hex))).zfill(6)
        done = self.client.post(
            setup_url,
            {"setup_view-current_step": "generator", "generator-token": code},
        )
        self.assertRedirects(done, reverse("two_factor:setup_complete"))
        device = TOTPDevice.objects.get(user=self.teacher, confirmed=True)

        # Staff cannot disable MFA.
        self.assertEqual(
            self.client.get(reverse("two_factor:disable")).status_code, 403
        )
        self.client.post(reverse("logout"))

        # Fresh sign-in rejects a bad TOTP code and accepts a valid one.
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

        # Clear replay state to simulate the next 30-second window.
        device.refresh_from_db()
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
        good = self.client.post(
            login_url,
            {
                "login_view-current_step": "token",
                "token-otp_token": str(totp(device.bin_key)).zfill(6),
            },
        )
        self.assertRedirects(good, reverse("home"))

    def test_backup_code_is_single_use(self):
        password = "CampusShield-Backup-Code-Test-2026!"
        self.teacher.set_password(password)
        self.teacher.save()
        TOTPDevice.objects.create(user=self.teacher, name="default", confirmed=True)
        backup = StaticDevice.objects.create(user=self.teacher, name="backup")
        token = backup.token_set.create(token="ONCECODE")
        login_url = reverse("two_factor:login")

        self.client.get(login_url)
        challenge = self.client.post(
            login_url,
            {
                "login_view-current_step": "auth",
                "auth-username": self.teacher.username,
                "auth-password": password,
            },
        )
        self.assertContains(challenge, "Use a backup code")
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

        # Replaying the already-used code must fail.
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

    def test_recovery_operator_checks_expiry_and_help_page_link(self):
        login_page = self.client.get(reverse("two_factor:login"))
        help_url = reverse("help")
        self.assertContains(login_page, f'href="{help_url}"')
        help_page = self.client.get(help_url)
        self.assertContains(help_page, "15 minutes")
        self.assertContains(help_page, "lost")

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

        # Non-member OS user is rejected, member succeeds and logs audit row.
        os_creds = self.enterContext(patch(command + ".os"))
        os_creds.getuid.return_value = os_creds.geteuid.return_value = 501
        os_creds.getgid.return_value = 20
        os_creds.getgroups.return_value = [20]
        self.enterContext(patch(command + ".grp.getgrnam")).return_value.gr_gid = 81
        self.enterContext(
            patch(command + ".pwd.getpwuid")
        ).return_value.pw_name = "named.operator"

        output = StringIO()
        with self.assertRaises(CommandError):
            call_command("recovery_link", self.teacher.username, stdout=output)
        self.assertEqual(output.getvalue(), "")

        os_creds.getgroups.return_value = [20, 81]
        with self.captureOnCommitCallbacks(execute=True):
            call_command("recovery_link", self.teacher.username, stdout=output)
        recovery_path = output.getvalue().strip()
        self.assertTrue(recovery_path.startswith("/recovery/"))

        # Link expires after 15 minutes.
        with patch.object(
            default_token_generator,
            "_now",
            return_value=default_token_generator._now() + timedelta(minutes=16),
        ):
            expired = self.client.get(recovery_path)
            self.assertContains(expired, "This recovery link is invalid or expired.")

    def test_lost_authenticator_revokes_sessions_and_factors_immediately(self):
        self.sign_in(self.teacher, verified=True)
        StaticDevice.objects.create(user=self.teacher, name="backup codes")
        earlier_token = default_token_generator.make_token(self.teacher)

        recovery_path = self._issue_recovery_link(
            self.teacher.username, operator="named.operator", lost_authenticator=True
        )
        self.teacher.refresh_from_db()
        self.assertFalse(default_token_generator.check_token(self.teacher, earlier_token))
        self.assertNotIn("_auth_user_id", self.client.get("/").wsgi_request.session)
        self.assertFalse(TOTPDevice.objects.filter(user=self.teacher).exists())
        self.assertFalse(StaticDevice.objects.filter(user=self.teacher).exists())
        self.assertTrue(
            Audit.objects.filter(
                actor="named.operator",
                event="recovery.factors_revoked",
                record=f"account/{self.teacher.pk}",
            ).exists()
        )

        # Completing recovery lets the teacher set a new password and sends them to TOTP setup.
        form_url = self.client.get(recovery_path).url
        new_pw = "Recovered-Staff-Passphrase-2026!"
        self.assertEqual(
            self.client.post(
                form_url, {"new_password1": new_pw, "new_password2": new_pw}
            ).status_code,
            302,
        )
        self.assertTrue(
            self.client.login(
                username=self.teacher.username,
                password=new_pw,
                request=self.client.get("/").wsgi_request,
            )
        )
        self.assertRedirects(
            self.client.get("/"),
            reverse("two_factor:setup"),
            fetch_redirect_response=False,
        )
