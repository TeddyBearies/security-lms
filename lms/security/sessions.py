"""Server-side Django session revocation helper."""

from django.contrib.sessions.models import Session


def revoke_user_sessions(account):
    """Immediately delete every active browser session belonging to this account.

    Registry calls this when it withdraws staff privileges or disables an account.
    Password recovery, lost-device recovery and privacy erasure also use it to
    sign the account out on other browsers.
    """
    target_id = str(account.pk)
    for session in Session.objects.all():
        session_data = session.get_decoded()
        if str(session_data.get("_auth_user_id")) == target_id:
            session.delete()
