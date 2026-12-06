"""RecoveryConfirm in views/accounts.py uses these counters for invalid recovery links.
Axes handles failed password sign-ins separately.
"""

from datetime import timedelta

from django.utils import timezone

from ..models import AuthRateLimit
from .fingerprint import client_ip

WINDOW_SECONDS = 900  # 15-minute sliding window
MAX_FAILURES = 5


def _bucket_key(scope, request, identifier=""):
    return f"{scope}:{client_ip(request)}:{identifier.lower()}"[:255]


def check_rate_limit(scope, request, identifier=""):
    """Return `(allowed, retry_after_seconds)` for the caller's 15-minute window."""
    key = _bucket_key(scope, request, identifier)
    now = timezone.now()
    entry = AuthRateLimit.objects.filter(key=key).first()
    if not entry:
        return True, 0

    # Start a fresh window once 15 minutes have passed since the first failure.
    if (now - entry.window_start).total_seconds() > WINDOW_SECONDS:
        entry.failures = 0
        entry.window_start = now
        entry.locked_until = None
        entry.save(update_fields=["failures", "window_start", "locked_until"])
        return True, 0

    if entry.locked_until and now < entry.locked_until:
        wait_seconds = int((entry.locked_until - now).total_seconds()) + 1
        return False, wait_seconds

    if entry.failures >= MAX_FAILURES:
        return False, WINDOW_SECONDS
    return True, 0


def record_rate_limit_failure(scope, request, identifier=""):
    """Count one failed attempt and apply exponential backoff (1s, 2s, 4s, then 15m at 5)."""
    key = _bucket_key(scope, request, identifier)
    now = timezone.now()
    entry, _ = AuthRateLimit.objects.get_or_create(
        key=key, defaults={"window_start": now, "failures": 0}
    )
    if (now - entry.window_start).total_seconds() > WINDOW_SECONDS:
        entry.failures = 0
        entry.window_start = now

    entry.failures += 1
    if entry.failures >= MAX_FAILURES:
        backoff_seconds = WINDOW_SECONDS
    elif entry.failures >= 2:
        # Let one accidental typo retry immediately, then double the wait: 1s, 2s, 4s.
        backoff_seconds = 2 ** (entry.failures - 2)
    else:
        backoff_seconds = 0

    entry.locked_until = (
        now + timedelta(seconds=backoff_seconds) if backoff_seconds > 0 else None
    )
    entry.save(update_fields=["failures", "window_start", "locked_until"])
    return entry.failures, backoff_seconds


def clear_rate_limit(scope, request, identifier=""):
    """Reset the failure counter once recovery succeeds."""
    AuthRateLimit.objects.filter(key=_bucket_key(scope, request, identifier)).delete()
