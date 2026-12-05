"""Column-level AES-256-GCM encryption for sensitive PII and grade feedback."""

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import models


def _pii_encryption_key():
    """Return a 32-byte (256-bit) key for AES-256-GCM field encryption.

    In production, load LMS_PII_KEY from the environment or a vault. For local
    dev and automated tests, derive a repeatable 32-byte key from SECRET_KEY.
    """
    raw_key = os.getenv("LMS_PII_KEY", "").strip()
    if raw_key:
        try:
            # Base64 strings must have a length divisible by 4, so add any missing '=' padding first.
            padding = "=" * (-len(raw_key) % 4)
            decoded = base64.urlsafe_b64decode(raw_key + padding)
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return hashlib.sha256(raw_key.encode("utf-8")).digest()

    fallback_seed = f"{settings.SECRET_KEY}:pii-aes-256-gcm".encode("utf-8")
    return hashlib.sha256(fallback_seed).digest()


def encrypt_value(plaintext):
    """Encrypt a string with AES-256-GCM using a brand-new random 96-bit nonce."""
    if plaintext is None or plaintext == "":
        return ""
    text = str(plaintext)
    # Skip values that are already encrypted so saving a model twice never double-encrypts.
    if text.startswith("gcm1:"):
        return text

    cipher = AESGCM(_pii_encryption_key())
    nonce = os.urandom(12)  # 12 bytes = 96 bits, the standard nonce size for GCM.
    ciphertext = cipher.encrypt(nonce, text.encode("utf-8"), None)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"gcm1:{encoded}"


def decrypt_value(stored):
    """Decrypt an AES-256-GCM database value back into plain text."""
    if stored is None or stored == "":
        return ""
    if not isinstance(stored, str) or not stored.startswith("gcm1:"):
        # Allow reading older unencrypted rows cleanly during a rolling upgrade.
        return str(stored)

    raw_bytes = base64.urlsafe_b64decode(stored[5:].encode("ascii"))
    nonce = raw_bytes[:12]
    ciphertext = raw_bytes[12:]
    cipher = AESGCM(_pii_encryption_key())
    return cipher.decrypt(nonce, ciphertext, None).decode("utf-8")


class EncryptedTextField(models.TextField):
    """Django TextField that automatically encrypts on save and decrypts on read."""

    def deconstruct(self):
        # Keep migration paths pointing at `lms.security.EncryptedTextField` so existing
        # migrations stay valid without generating extra schema churn.
        name, _, args, kwargs = super().deconstruct()
        return name, "lms.security.EncryptedTextField", args, kwargs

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
