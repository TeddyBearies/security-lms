"""Grade.feedback uses EncryptedTextField so marking views can read and write ordinary text."""

import base64
import binascii
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import models


def _pii_encryption_key():
    """Return the 32-byte (256-bit) key used for AES-256-GCM field encryption.

    When set in production, LMS_PII_KEY must decode to 32 bytes. When it is
    unset, the key is derived from Django's secret key. Restoring feedback
    requires the same key material that was used to save it.
    """
    raw_key = os.getenv("LMS_PII_KEY", "").strip()
    if raw_key:
        try:
            padding = "=" * (-len(raw_key) % 4)
            decoded = base64.urlsafe_b64decode(raw_key + padding)
        except (ValueError, binascii.Error) as exc:
            if not getattr(settings, "LOCAL", False):
                raise ImproperlyConfigured(
                    "LMS_PII_KEY must be a valid URL-safe base64-encoded 32-byte key."
                ) from exc
            decoded = b""

        if len(decoded) == 32:
            return decoded

        # Allow a long passphrase in local dev, but fail loudly in production if the key is wrong.
        if not getattr(settings, "LOCAL", False):
            raise ImproperlyConfigured(
                "LMS_PII_KEY must decode to exactly 32 bytes (256 bits)."
            )
        return hashlib.sha256(raw_key.encode("utf-8")).digest()

    fallback_seed = f"{settings.SECRET_KEY}:pii-aes-256-gcm".encode("utf-8")
    return hashlib.sha256(fallback_seed).digest()


def encrypt_value(plaintext):
    """Encrypt text with AES-256-GCM using a fresh random 96-bit nonce."""
    if plaintext is None or plaintext == "":
        return ""
    text = str(plaintext)
    # Skip values that are already encrypted so saving a row twice never double-encrypts it.
    if text.startswith("gcm1:"):
        return text

    cipher = AESGCM(_pii_encryption_key())
    nonce = os.urandom(12)  # 12 bytes (96 bits) is the standard nonce size for AES-GCM.
    ciphertext = cipher.encrypt(nonce, text.encode("utf-8"), None)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"gcm1:{encoded}"


def decrypt_value(stored):
    """Decrypt an AES-256-GCM database string back into plain text."""
    if stored is None or stored == "":
        return ""
    if not isinstance(stored, str) or not stored.startswith("gcm1:"):
        # Let older unencrypted rows still read cleanly during a rolling upgrade.
        return str(stored)

    raw_bytes = base64.urlsafe_b64decode(stored[5:].encode("ascii"))
    nonce = raw_bytes[:12]
    ciphertext = raw_bytes[12:]
    cipher = AESGCM(_pii_encryption_key())
    return cipher.decrypt(nonce, ciphertext, None).decode("utf-8")


class EncryptedTextField(models.TextField):
    """TextField that encrypts values before saving to the DB and decrypts them on read."""

    def deconstruct(self):
        # Keep existing migration paths pointing at `lms.security.EncryptedTextField`.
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
