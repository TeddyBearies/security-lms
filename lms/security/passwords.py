"""Django loads these classes through PASSWORD_HASHERS and AUTH_PASSWORD_VALIDATORS in campus/settings.py."""

import hashlib
import urllib.error
import urllib.request

from django.conf import settings
from django.contrib.auth.hashers import Argon2PasswordHasher
from django.core.exceptions import ValidationError


class TunedArgon2PasswordHasher(Argon2PasswordHasher):
    """Use stronger Argon2id settings so stolen password hashes are expensive to crack."""

    time_cost = 3
    memory_cost = 65536  # 64 MiB of RAM per hash slows GPU cracking rigs down.
    parallelism = 4


class HIBPPasswordValidator:
    """Block passwords that already appeared in public data breaches.

    Instead of sending the user's password to Have I Been Pwned, we hash it
    locally and only send the first 5 hex characters (k-anonymity). The API
    returns every leaked hash suffix starting with those 5 characters, and we
    check for a match right here on our server.
    """

    api_url = "https://api.pwnedpasswords.com/range/"

    def validate(self, password, user=None):
        if not getattr(settings, "HIBP_CHECK_ENABLED", False):
            return

        # HIBP's range API expects an uppercase SHA-1 hash split at character 5.
        full_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # nosec B324
        prefix = full_hash[:5]
        suffix = full_hash[5:]

        try:
            response_text = self._fetch_range(prefix)
        except (OSError, urllib.error.URLError, TimeoutError):
            # A lookup outage still lets the user set a password that passes Django's other checks.
            return

        for line in response_text.splitlines():
            if ":" not in line:
                continue
            returned_suffix, leak_count = line.strip().split(":", 1)
            if returned_suffix.upper() == suffix and int(leak_count) > 0:
                raise ValidationError(
                    "This password appeared in a known data breach. Choose a different password.",
                    code="password_breached",
                )

    def _fetch_range(self, prefix):
        request = urllib.request.Request(
            f"{self.api_url}{prefix}",
            headers={"Add-Padding": "true", "User-Agent": "CampusShieldLMS/2.0"},
        )
        with urllib.request.urlopen(request, timeout=3) as response:  # nosec B310
            return response.read().decode("utf-8", errors="ignore")

    def get_help_text(self):
        return "Your password cannot be one that has already appeared in a public data breach."
