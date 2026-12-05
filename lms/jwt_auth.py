"""Asymmetric RS256 JWT tokens, refresh rotation with replay detection,
jti revocation, session invalidation, and exponential-backoff auth rate limiting."""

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

from .events import record
from .models import (
    Account,
    AuthRateLimit,
    RefreshTokenFamily,
    RefreshTokenRecord,
    RevokedToken,
)
from .security import client_ip, device_fingerprint

# Explicitly allow ONLY asymmetric algorithms — never 'none' or 'HS256'.
ALLOWED_JWT_ALGORITHMS = ["RS256", "EdDSA"]


@lru_cache(maxsize=1)
def _jwt_keypair():
    """Load RS256 PEM keys from environment/secret file, or cache a 0600 local keypair
    inside PRIVATE_ROOT so multi-worker Gunicorn processes share the exact same RSA key.
    """
    priv_pem = os.getenv("LMS_JWT_PRIVATE_KEY", "").strip()
    pub_pem = os.getenv("LMS_JWT_PUBLIC_KEY", "").strip()
    if priv_pem and pub_pem:
        return priv_pem.encode("utf-8"), pub_pem.encode("utf-8")

    key_file_env = os.getenv("LMS_JWT_PRIVATE_KEY_FILE", "").strip()
    if key_file_env and os.path.exists(key_file_env):
        with open(key_file_env, "rb") as fh:
            priv_bytes = fh.read()
        private_key = serialization.load_pem_private_key(priv_bytes, password=None)
        pub_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return priv_bytes, pub_bytes

    # Never store a signing private key inside Git. In local/test mode, keep one
    # 0600 RSA key inside PRIVATE_ROOT (gitignored/private) so all workers agree.
    root = settings.PRIVATE_ROOT
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    local_key_path = root / ".local_jwt_rsa.pem"

    if not local_key_path.exists():
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Atomic exclusive create prevents two Gunicorn workers from overwriting each other.
        try:
            fd = os.open(str(local_key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(priv_bytes)
        except FileExistsError:
            pass

    priv_bytes = local_key_path.read_bytes()
    private_key = serialization.load_pem_private_key(priv_bytes, password=None)
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_bytes, pub_bytes


def _hash_token(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_access_token(account, request):
    """Mint a short-lived RS256 access JWT bound to the client device fingerprint."""
    priv_pem, _ = _jwt_keypair()
    now = timezone.now()
    ttl = getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600)
    exp = now + timedelta(seconds=ttl)
    jti = uuid4().hex
    payload = {
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "sub": str(account.pk),
        "username": account.username,
        "role": account.effective_role,
        "jti": jti,
        "ctx": device_fingerprint(request),
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, priv_pem, algorithm="RS256")
    return token, jti, exp


def verify_access_token(token, request):
    """Decode and strictly verify an RS256/EdDSA access JWT, jti deny-list and device binding."""
    if not token:
        return None, "Missing bearer token."

    # Check header first so 'alg: none' or symmetric 'HS*' tokens are rejected upfront.
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        return None, "Malformed token header."
    alg = header.get("alg", "")
    if alg not in ALLOWED_JWT_ALGORITHMS:
        return None, f"Disallowed token algorithm: {alg}."

    _, pub_pem = _jwt_keypair()
    try:
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={"require": ["iss", "aud", "exp", "nbf", "sub", "role", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        return None, "Access token expired."
    except jwt.InvalidTokenError as exc:
        return None, f"Invalid access token: {exc}"

    # Check immediate jti revocation deny-list.
    if RevokedToken.objects.filter(jti=claims["jti"]).exists():
        return None, "Token has been revoked."

    # Check browser-family + /24-subnet device binding (M06-05).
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
    """Start a new refresh-token family and return (access_jwt, raw_refresh_token, family)."""
    now = timezone.now()
    abs_ttl = getattr(settings, "JWT_REFRESH_TTL_SECONDS", 8 * 60 * 60)
    access_jwt, jti, _ = issue_access_token(account, request)
    family = RefreshTokenFamily.objects.create(
        family_id=uuid4(),
        account=account,
        device_hash=device_fingerprint(request),
        last_activity_at=now,
        expires_at=now + timedelta(seconds=abs_ttl),
    )
    raw_refresh = secrets.token_urlsafe(48)
    RefreshTokenRecord.objects.create(
        family=family,
        token_hash=_hash_token(raw_refresh),
        access_jti=jti,
    )
    return access_jwt, raw_refresh, family


@transaction.atomic
def rotate_refresh_token(raw_refresh, request):
    """Rotate a single-use refresh token. Replaying a used token revokes the whole family."""
    if not raw_refresh:
        return None, "Missing refresh cookie."

    token_hash = _hash_token(raw_refresh)
    rec = (
        RefreshTokenRecord.objects.select_for_update()
        .select_related("family__account")
        .filter(token_hash=token_hash)
        .first()
    )
    if not rec:
        return None, "Unknown refresh token."

    family = RefreshTokenFamily.objects.select_for_update().get(pk=rec.family_id)
    account = family.account
    now = timezone.now()

    if rec.used:
        # Replay attack detected! Kill the entire token family and deny-list its access tokens.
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

    # Enforce 8-hour absolute cap and 15-minute sliding inactivity timeout (M06-06).
    idle_limit = getattr(settings, "JWT_REFRESH_IDLE_SECONDS", 900)
    if now > family.expires_at or (now - family.last_activity_at).total_seconds() > idle_limit:
        _revoke_family(family)
        record(account, "token.expired", obj=f"family/{family.family_id}", request=request, outcome="DENIED")
        return None, "Refresh session expired."

    # Enforce device/subnet binding on refresh (M06-05).
    if family.device_hash != device_fingerprint(request):
        _revoke_family(family)
        record(account, "token.device_drift", obj=f"family/{family.family_id}", request=request, outcome="DENIED")
        return None, "Device fingerprint mismatch. Re-authentication required."

    # Rotate: mark current token used, mint new refresh token and short-lived access JWT.
    rec.used = True
    rec.save(update_fields=["used"])
    access_jwt, new_jti, _ = issue_access_token(account, request)
    new_raw_refresh = secrets.token_urlsafe(48)
    RefreshTokenRecord.objects.create(
        family=family,
        token_hash=_hash_token(new_raw_refresh),
        access_jti=new_jti,
    )
    family.last_activity_at = now
    family.save(update_fields=["last_activity_at"])
    record(account, "token.rotated", obj=f"family/{family.family_id}", request=request, outcome="SUCCESS")
    return (access_jwt, new_raw_refresh, account), None


def _revoke_family(family):
    """Revoke a refresh family and deny-list all access JWT jtis minted under it."""
    family.revoked = True
    family.save(update_fields=["revoked"])
    exp = timezone.now() + timedelta(seconds=getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600))
    for tok in family.tokens.exclude(access_jti=""):
        RevokedToken.objects.get_or_create(
            jti=tok.access_jti,
            defaults={"account": family.account, "expires_at": exp},
        )


def revoke_user_sessions_and_tokens(account, current_jti=None):
    """Immediately kill all Django browser sessions and API JWT families for an account."""
    # 1. Revoke all refresh families and their access token jtis.
    for family in RefreshTokenFamily.objects.filter(account=account, revoked=False):
        _revoke_family(family)
    if current_jti:
        exp = timezone.now() + timedelta(seconds=getattr(settings, "JWT_ACCESS_TTL_SECONDS", 600))
        RevokedToken.objects.get_or_create(
            jti=current_jti, defaults={"account": account, "expires_at": exp}
        )
    # 2. Delete active Django DB sessions belonging to this user.
    uid = str(account.pk)
    for session in Session.objects.filter(expire_date__gte=timezone.now()):
        data = session.get_decoded()
        if str(data.get("_auth_user_id")) == uid:
            session.delete()


def set_refresh_cookie(response, raw_refresh):
    """Set refresh token strictly as HttpOnly + SameSite=Strict (+ Secure/__Host- in prod)."""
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
    response.delete_cookie(
        key=settings.JWT_REFRESH_COOKIE_NAME,
        path="/",
        samesite="Strict",
    )


# --- Sliding-Window Rate Limiter with Exponential Backoff (M08-02) ---

def check_rate_limit(scope, request, identifier=""):
    """Return (allowed, retry_after_seconds) for a 15-minute sliding window."""
    key = f"{scope}:{client_ip(request)}:{identifier.lower()}"[:255]
    now = timezone.now()
    entry = AuthRateLimit.objects.filter(key=key).first()
    if not entry:
        return True, 0
    if (now - entry.window_start).total_seconds() > 900:
        entry.failures = 0
        entry.window_start = now
        entry.locked_until = None
        entry.save(update_fields=["failures", "window_start", "locked_until"])
        return True, 0
    if entry.locked_until and now < entry.locked_until:
        wait = int((entry.locked_until - now).total_seconds()) + 1
        return False, wait
    if entry.failures >= 5:
        return False, 900
    return True, 0


def record_rate_limit_failure(scope, request, identifier=""):
    """Increment failure count and apply exponential backoff (2^(n-1)s, 15m lock at 5)."""
    key = f"{scope}:{client_ip(request)}:{identifier.lower()}"[:255]
    now = timezone.now()
    entry, _ = AuthRateLimit.objects.get_or_create(
        key=key, defaults={"window_start": now, "failures": 0}
    )
    if (now - entry.window_start).total_seconds() > 900:
        entry.failures = 0
        entry.window_start = now
    entry.failures += 1
    if entry.failures >= 5:
        backoff_seconds = 900  # Full 15-minute lockout at 5 attempts
    elif entry.failures >= 2:
        # Start exponential backoff on repeated failures (1s, 2s, 4s) so a
        # single accidental typo or stale bookmark can retry right away.
        backoff_seconds = 2 ** (entry.failures - 2)
    else:
        backoff_seconds = 0
    entry.locked_until = (
        now + timedelta(seconds=backoff_seconds) if backoff_seconds > 0 else None
    )
    entry.save(update_fields=["failures", "window_start", "locked_until"])
    return entry.failures, backoff_seconds


def clear_rate_limit(scope, request, identifier=""):
    key = f"{scope}:{client_ip(request)}:{identifier.lower()}"[:255]
    AuthRateLimit.objects.filter(key=key).delete()
