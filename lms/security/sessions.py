"""Server-side Django session revocation helper."""

from django.contrib.sessions.models import Session


def revoke_user_sessions(account):
    """Immediately delete every active browser session belonging to this account.

    Called whenever an account is deactivated, loses a staff privilege,
    completes recovery, loses an authenticator device, or is anonymised.
    """
    target_id = str(account.pk)
    for session in Session.objects.all():
        session_data = session.get_decoded()
        if str(session_data.get("_auth_user_id")) == target_id:
            session.delete()
