"""Asymmetric RS256/EdDSA JWT tokens, rotating refresh cookies, replay kill switch, and revocation."""

import hashlib
import os
import secrets
from datetime import timedelta
from functools import lru_cache
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from ..events import record
from ..models import Account, RefreshTokenFamily, RefreshTokenRecord, RevokedToken
from .fingerprint import device_fingerprint

# Explicitly allow ONLY asymmetric signing algorithms — never 'none' or 'HS256'.
ALLOWED_JWT_ALGORITHMS = ["RS256", "EdDSA"]


@lru_cache(maxsize=1)
def _jwt_keypair():
    """Load RS256 PEM keys from environment or file, or create one 0600 local keypair.

    Keeping the local dev keypair inside PRIVATE_ROOT ensures all Gunicorn workers
    verify tokens with the exact same RSA public key without ever touching Git.
    """
    private_pem = os.getenv("LMS_JWT_PRIVATE_KEY", "").strip()
    public_pem = os.getenv("LMS_JWT_PUBLIC_KEY", "").strip()
    if private_pem and public_pem:
        return private_pem.encode("utf-8"), public_pem.encode("utf-8")

    key_file_path = os.getenv("LMS_JWT_PRIVATE_KEY_FILE", "").strip()
    if key_file_path and os.path.exists(key_file_path):
        with open(key_file_path, "rb") as key_file:
            private_bytes = key_file.read()
        private_key = serialization.load_pem_private_key(private_bytes, password=None)
        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return private_bytes, public_bytes

    settings.PRIVATE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    local_key_path = settings.PRIVATE_ROOT / ".local_jwt_rsa.pem"

    if not local_key_path.exists():
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Exclusive create (`O_EXCL`) prevents two Gunicorn workers from overwriting each other at boot.
        try:
            fd = os.open(str(local_key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as key_file:
                key_file.write(private_bytes)
        except FileExistsError:
            pass

    private_bytes = local_key_path.read_bytes()
    private_key = serialization.load_pem_private_key(private_bytes, password=None)
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_bytes, public_bytes


def _hash_refresh_token(raw_token):
    """Hash refresh tokens with SHA-256 before storing them so a DB leak can't replay them."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_access_token(account, request):
    """Mint a short-lived RS256 access JWT bound to the client's device fingerprint."""
    private_pem, _ = _jwt_keypair()
    now = timezone.now()
    ttl_seconds = getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600)
    expires_at = now + timedelta(seconds=ttl_seconds)
    token_id = uuid4().hex

    payload = {
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "sub": str(account.pk),
        "username": account.username,
        "role": account.effective_role,
        "jti": token_id,
        "ctx": device_fingerprint(request),
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded_jwt = jwt.encode(payload, private_pem, algorithm="RS256")
    return encoded_jwt, token_id, expires_at


def verify_access_token(token, request):
    """Verify an RS256/EdDSA access JWT, check the jti deny-list, and confirm device binding."""
    if not token:
        return None, "Missing bearer token."

    # Inspect the header first so `alg: none` and symmetric `HS*` tokens fail immediately.
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        return None, "Malformed token header."
    algorithm = header.get("alg", "")
    if algorithm not in ALLOWED_JWT_ALGORITHMS:
        return None, f"Disallowed token algorithm: {algorithm}."

    _, public_pem = _jwt_keypair()
    try:
        claims = jwt.decode(
            token,
            public_pem,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={"require": ["iss", "aud", "exp", "nbf", "sub", "role", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        return None, "Access token expired."
    except jwt.InvalidTokenError as exc:
        return None, f"Invalid access token: {exc}"

    if RevokedToken.objects.filter(jti=claims["jti"]).exists():
        return None, "Token has been revoked."

    if claims.get("ctx") != device_fingerprint(request):
        record(
            claims.get("username", "unknown"),
            "token.device_drift",
            obj=f"jti/{claims['jti'][:12]}",
            request=request,
            outcome="DENIED",
        )
        return None, "Token device context mismatch."

    account = Account.objects.filter(pk=claims["sub"], is_active=True).first()
    if not account:
        return None, "Account is inactive or missing."
    return (account, claims), None


@transaction.atomic
def start_token_family(account, request):
    """Create a new refresh-token family on login and return (access_jwt, raw_refresh, family)."""
    now = timezone.now()
    absolute_ttl = getattr(settings, "JWT_REFRESH_TTL_SECONDS", 8 * 60 * 60)
    access_jwt, token_id, _ = issue_access_token(account, request)

    family = RefreshTokenFamily.objects.create(
        family_id=uuid4(),
        account=account,
        device_hash=device_fingerprint(request),
        last_activity_at=now,
        expires_at=now + timedelta(seconds=absolute_ttl),
    )
    raw_refresh = secrets.token_urlsafe(48)
    RefreshTokenRecord.objects.create(
        family=family,
        token_hash=_hash_refresh_token(raw_refresh),
        access_jti=token_id,
    )
    return access_jwt, raw_refresh, family


@transaction.atomic
def rotate_refresh_token(raw_refresh, request):
    """Swap a single-use refresh cookie for a fresh pair; kill the whole family on replay."""
    if not raw_refresh:
        return None, "Missing refresh cookie."

    token_hash = _hash_refresh_token(raw_refresh)
    token_record = (
        RefreshTokenRecord.objects.select_for_update()
        .select_related("family__account")
        .filter(token_hash=token_hash)
        .first()
    )
    if not token_record:
        return None, "Unknown refresh token."

    family = RefreshTokenFamily.objects.select_for_update().get(pk=token_record.family_id)
    account = family.account
    now = timezone.now()

    if token_record.used:
        # Someone replayed a refresh token that was already rotated — treat it as theft
        # and revoke the entire session family + all of its access tokens immediately.
        _revoke_family(family)
        record(
            account,
            "token.replay_detected",
            obj=f"family/{family.family_id}",
            request=request,
            outcome="DENIED",
            details={"severity": "HIGH", "reason": "Reused refresh token rotated earlier"},
        )
        return None, "Refresh token reuse detected. Session family revoked."

    if family.revoked or not account.is_active:
        return None, "Refresh session has been revoked."

    idle_limit = getattr(settings, "JWT_REFRESH_IDLE_SECONDS", 900)
    idle_elapsed = (now - family.last_activity_at).total_seconds()
    if now > family.expires_at or idle_elapsed > idle_limit:
        _revoke_family(family)
        record(
            account,
            "token.expired",
            obj=f"family/{family.family_id}",
            request=request,
            outcome="DENIED",
        )
        return None, "Refresh session expired."

    if family.device_hash != device_fingerprint(request):
        _revoke_family(family)
        record(
            account,
            "token.device_drift",
            obj=f"family/{family.family_id}",
            request=request,
            outcome="DENIED",
        )
        return None, "Device fingerprint mismatch. Re-authentication required."

    # Mark the old refresh token spent and mint a brand-new access + refresh pair.
    token_record.used = True
    token_record.save(update_fields=["used"])

    access_jwt, new_jti, _ = issue_access_token(account, request)
    new_raw_refresh = secrets.token_urlsafe(48)
    RefreshTokenRecord.objects.create(
        family=family,
        token_hash=_hash_refresh_token(new_raw_refresh),
        access_jti=new_jti,
    )
    family.last_activity_at = now
    family.save(update_fields=["last_activity_at"])
    record(
        account,
        "token.rotated",
        obj=f"family/{family.family_id}",
        request=request,
        outcome="SUCCESS",
    )
    return (access_jwt, new_raw_refresh, account), None


def _revoke_family(family):
    """Mark a refresh family revoked and deny-list every access JWT minted under it."""
    family.revoked = True
    family.save(update_fields=["revoked"])
    expires_at = timezone.now() + timedelta(
        seconds=getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600)
    )
    for token_record in family.tokens.exclude(access_jti=""):
        RevokedToken.objects.get_or_create(
            jti=token_record.access_jti,
            defaults={"account": family.account, "expires_at": expires_at},
        )


def revoke_user_sessions_and_tokens(account, current_jti=None):
    """Immediately kill every browser session and API JWT family belonging to an account."""
    for family in RefreshTokenFamily.objects.filter(account=account, revoked=False):
        _revoke_family(family)
    if current_jti:
        expires_at = timezone.now() + timedelta(
            seconds=getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600)
        )
        RevokedToken.objects.get_or_create(
            jti=current_jti, defaults={"account": account, "expires_at": expires_at}
        )

    user_id_str = str(account.pk)
    for session in Session.objects.filter(expire_date__gte=timezone.now()):
        session_data = session.get_decoded()
        if str(session_data.get("_auth_user_id")) == user_id_str:
            session.delete()


def set_refresh_cookie(response, raw_refresh):
    """Write the refresh token ONLY inside a hardened HttpOnly + SameSite=Strict cookie."""
    response.set_cookie(
        key=settings.JWT_REFRESH_COOKIE_NAME,
        value=raw_refresh,
        max_age=settings.JWT_REFRESH_TTL_SECONDS,
        httponly=True,
        secure=not settings.LOCAL,
        samesite="Strict",
        path="/",
    )


def clear_refresh_cookie(response):
    """Remove the refresh cookie on logout or failed rotation."""
    response.delete_cookie(
        key=settings.JWT_REFRESH_COOKIE_NAME,
        path="/",
        samesite="Strict",
    )
