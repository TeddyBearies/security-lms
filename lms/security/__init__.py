"""Security helpers grouped by responsibility.

- passwords: Tuned Argon2id hashing and optional HIBP k-anonymity check
- encryption: Column-level AES-256-GCM encryption for grade feedback
- fingerprint: Client IP lookup and browser/subnet drift hashing
- rate_limit: Sliding-window rate limiter with exponential backoff
- sessions: Immediate server-side browser session revocation
"""

from .encryption import EncryptedTextField, decrypt_value, encrypt_value
from .fingerprint import client_ip, device_fingerprint
from .passwords import HIBPPasswordValidator, TunedArgon2PasswordHasher
from .sessions import revoke_user_sessions

__all__ = [
    "EncryptedTextField",
    "HIBPPasswordValidator",
    "TunedArgon2PasswordHasher",
    "client_ip",
    "decrypt_value",
    "device_fingerprint",
    "encrypt_value",
    "revoke_user_sessions",
]
