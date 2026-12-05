"""Core security helpers: Argon2id tuning, HIBP k-anonymity, AES-256-GCM fields,
device fingerprints, Ed25519 transcript signing, and simple PDF export."""

import base64
import hashlib
import ipaddress
import os
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.contrib.auth.hashers import Argon2PasswordHasher
from django.core.exceptions import ValidationError
from django.db import models


class TunedArgon2PasswordHasher(Argon2PasswordHasher):
    """Stronger Argon2id defaults to slow down offline password cracking."""

    time_cost = 3
    memory_cost = 65536  # 64 MiB per hash
    parallelism = 4


class HIBPPasswordValidator:
    """Reject passwords that appear in known data breaches using k-anonymity.

    We only send the first 5 characters of the SHA-1 hash to the Have I Been Pwned
    range API, so the real password (and full hash) never leaves our server.
    """

    api_url = "https://api.pwnedpasswords.com/range/"

    def validate(self, password, user=None):
        if not getattr(settings, "HIBP_CHECK_ENABLED", False):
            return

        # HIBP range lookup uses uppercase SHA-1 split into 5-char prefix + rest.
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # nosec B324
        prefix = digest[:5]
        suffix = digest[5:]

        try:
            response_text = self._fetch_range(prefix)
        except (OSError, urllib.error.URLError, TimeoutError):
            # Don't lock users out if the external breach service is temporarily unreachable.
            return

        for line in response_text.splitlines():
            if ":" not in line:
                continue
            returned_suffix, count = line.strip().split(":", 1)
            if returned_suffix.upper() == suffix and int(count) > 0:
                raise ValidationError(
                    "This password appeared in a known data breach. Choose a different password.",
                    code="password_breached",
                )

    def _fetch_range(self, prefix):
        req = urllib.request.Request(
            f"{self.api_url}{prefix}",
            headers={"Add-Padding": "true", "User-Agent": "SimpsonsUniversityLMS/3.0"},
        )
        with urllib.request.urlopen(req, timeout=3) as response:  # nosec B310
            return response.read().decode("utf-8", errors="ignore")

    def get_help_text(self):
        return "Your password cannot be one that has already appeared in a public data breach."


def _pii_encryption_key():
    """Return a 32-byte AES-256 key for column-level PII encryption.

    Production sets LMS_PII_KEY (base64 or hex 32-byte key). In local/test mode,
    we derive a deterministic 32-byte key from SECRET_KEY so tests run cleanly.
    """
    raw = os.getenv("LMS_PII_KEY", "").strip()
    if raw:
        try:
            decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return hashlib.sha256((settings.SECRET_KEY + ":pii-aes-256-gcm").encode("utf-8")).digest()


def encrypt_value(plaintext):
    """Encrypt text with AES-256-GCM using a fresh random 96-bit nonce each time."""
    if plaintext is None or plaintext == "":
        return ""
    text = str(plaintext)
    if text.startswith("gcm1:"):
        return text
    aesgcm = AESGCM(_pii_encryption_key())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, text.encode("utf-8"), None)
    packed = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"gcm1:{packed}"


def decrypt_value(stored):
    """Decrypt an AES-256-GCM value back into plain text."""
    if stored is None or stored == "":
        return ""
    if not isinstance(stored, str) or not stored.startswith("gcm1:"):
        # Support reading older unencrypted rows cleanly during upgrades.
        return str(stored)
    blob = base64.urlsafe_b64decode(stored[5:].encode("ascii"))
    nonce = blob[:12]
    ciphertext = blob[12:]
    aesgcm = AESGCM(_pii_encryption_key())
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


class EncryptedTextField(models.TextField):
    """Database text field that transparently stores AES-256-GCM ciphertext."""

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if value is None or value == "":
            return value
        return encrypt_value(value)

    def from_db_value(self, value, expression, connection):
        if value is None or value == "":
            return value
        return decrypt_value(value)

    def to_python(self, value):
        if value is None or value == "":
            return value
        return decrypt_value(value)


def client_ip(request):
    """Read the client IP address safely without trusting arbitrary spoofed chains."""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").strip()
    if forwarded and getattr(settings, "TRUST_PROXY_HEADERS", False):
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "127.0.0.1").strip() or "127.0.0.1"


def _subnet_prefix(ip_text):
    """Reduce an IP to its /24 (IPv4) or /48 (IPv6) subnet for stable device binding."""
    try:
        addr = ipaddress.ip_address(ip_text)
        if isinstance(addr, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
        return str(ipaddress.ip_network(f"{addr}/48", strict=False))
    except ValueError:
        return "unknown-net"


def _ua_family(user_agent):
    """Extract a coarse browser family so minor version updates don't log users out."""
    ua = (user_agent or "").lower()
    for family in ("firefox", "edg", "chrome", "safari", "curl", "python"):
        if family in ua:
            return family
    return "other"


def device_fingerprint(request):
    """Hash browser family + /24 subnet to detect stolen sessions used from another client."""
    ua = _ua_family(request.META.get("HTTP_USER_AGENT", ""))
    subnet = _subnet_prefix(client_ip(request))
    raw = f"{ua}|{subnet}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# --- Ed25519 Institutional Transcript Signing (M04-02 P3 Distinction Control) ---

def _transcript_signing_key():
    """Load the Ed25519 signing key from env, or derive a repeatable local key for dev/test."""
    pem = os.getenv("LMS_TRANSCRIPT_SIGNING_KEY", "").strip()
    if pem:
        return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    seed = hashlib.sha256((settings.SECRET_KEY + ":ed25519-transcript").encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def transcript_public_key_pem():
    """Expose the Ed25519 public key so anyone can independently verify a signed transcript."""
    pub = _transcript_signing_key().public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_transcript_bytes(payload_bytes):
    """Return a base64 Ed25519 signature and SHA-256 digest for a transcript payload."""
    key = _transcript_signing_key()
    signature = key.sign(payload_bytes)
    return (
        base64.urlsafe_b64encode(signature).decode("ascii"),
        hashlib.sha256(payload_bytes).hexdigest(),
    )


def verify_transcript_signature(payload_bytes, signature_b64):
    """Check whether an Ed25519 signature matches the exact transcript bytes."""
    try:
        raw_sig = base64.urlsafe_b64decode(signature_b64.encode("ascii"))
        _transcript_signing_key().public_key().verify(raw_sig, payload_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False


def build_simple_pdf(title, lines):
    """Build a small, valid single-page PDF 1.4 file with plain Helvetica text.

    Keeping this in pure Python avoids heavy native PDF libraries while still
    giving learners real downloadable PDF transcripts and GDPR data exports.
    """
    def _escape(text):
        clean = str(text).encode("latin-1", "replace").decode("latin-1")
        return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    content_ops = [
        "BT",
        "/F1 15 Tf",
        "50 760 Td",
        f"({_escape(title)}) Tj",
        "/F1 10 Tf",
        "0 -22 Td",
    ]
    for line in lines[:52]:
        content_ops.append(f"({_escape(line[:110])}) Tj")
        content_ops.append("0 -14 Td")
    content_ops.append("ET")
    stream = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1")
        + stream
        + b"\nendstream endobj\n",
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)
    xref_pos = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        output.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(output)
