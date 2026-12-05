"""CampusShield security helpers organized by responsibility.

- passwords: Tuned Argon2id hashing and opt-in HIBP k-anonymity screening
- encryption: Column-level AES-256-GCM encryption for sensitive feedback
- fingerprint: Client IP and browser/subnet drift hashing
- rate_limit: Sliding-window rate limiting with exponential backoff (import directly)
- sessions: Immediate server-side browser session revocation
- pdf: Pure-Python PDF builder for personal data exports
"""

from .encryption import EncryptedTextField, decrypt_value, encrypt_value
from .fingerprint import client_ip, device_fingerprint
from .passwords import HIBPPasswordValidator, TunedArgon2PasswordHasher
from .pdf import build_simple_pdf
from .sessions import revoke_user_sessions

__all__ = [
    "EncryptedTextField",
    "HIBPPasswordValidator",
    "TunedArgon2PasswordHasher",
    "build_simple_pdf",
    "client_ip",
    "decrypt_value",
    "device_fingerprint",
    "encrypt_value",
    "revoke_user_sessions",
]
