"""CISO Security & Health telemetry JSON endpoint."""

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET

from ...models import Account, Audit, BackupStatus, RefreshTokenFamily
from .common import jwt_required


@require_GET
@jwt_required(allowed_roles={Account.ROLE_ADMIN, Account.SERVICE_ACCOUNT})
def api_ciso_metrics(request):
    """Return 24-hour failed logins, RBAC denials, replay alerts, backup status, and recent events."""
    since_24h = timezone.now() - timezone.timedelta(hours=24)
    latest_backup = BackupStatus.objects.order_by("-checked_at").first()
    return JsonResponse(
        {
            "failed_logins_24h": Audit.objects.filter(
                event__in=["login.denied", "login.mfa_denied", "login.rate_limited"],
                created__gte=since_24h,
            ).count(),
            "rbac_denials_24h": Audit.objects.filter(
                event="access.denied", created__gte=since_24h
            ).count(),
            "token_replay_alerts_24h": Audit.objects.filter(
                event="token.replay_detected", created__gte=since_24h
            ).count(),
            "active_token_families": RefreshTokenFamily.objects.filter(
                revoked=False, expires_at__gte=timezone.now()
            ).count(),
            "latest_backup": {
                "checked_at": latest_backup.checked_at.isoformat(),
                "status": latest_backup.status,
                "archive_sha256": latest_backup.archive_sha256,
                "rpo_hours": latest_backup.rpo_hours,
                "rto_seconds": latest_backup.rto_seconds,
            }
            if latest_backup
            else None,
            "recent_events": [
                entry.as_structured_dict() for entry in Audit.objects.order_by("-pk")[:50]
            ],
        }
    )
