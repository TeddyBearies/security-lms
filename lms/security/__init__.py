"""Security building blocks organized by topic for easy walkthrough and maintenance.

- passwords.py   -> Tuned Argon2id hashing + HIBP k-anonymity breach checks
- encryption.py  -> Column-level AES-256-GCM EncryptedTextField
- fingerprint.py -> Safe client IP + browser/subnet device fingerprinting
- transcripts.py -> Ed25519 transcript signing/verification + pure-Python PDF builder
- tokens.py      -> RS256/EdDSA JWTs, refresh rotation, replay kill switch, revocation
- rate_limit.py  -> Sliding-window exponential-backoff rate limiter
"""

from .encryption import EncryptedTextField, decrypt_value, encrypt_value
from .fingerprint import client_ip, device_fingerprint
from .passwords import HIBPPasswordValidator, TunedArgon2PasswordHasher
from .transcripts import (
    build_simple_pdf,
    sign_transcript_bytes,
    transcript_public_key_pem,
    verify_transcript_signature,
)

__all__ = [
    "EncryptedTextField",
    "HIBPPasswordValidator",
    "TunedArgon2PasswordHasher",
    "build_simple_pdf",
    "client_ip",
    "decrypt_value",
    "device_fingerprint",
    "encrypt_value",
    "sign_transcript_bytes",
    "transcript_public_key_pem",
    "verify_transcript_signature",
]
