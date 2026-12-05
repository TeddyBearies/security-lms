"""JSON API v1 package organized by feature domain for easy navigation.

- common.py      -> Strict Pydantic schema validation & RS256/EdDSA JWT decorator
- auth.py        -> /api/v1/auth/login, /refresh, /logout
- academics.py   -> /api/v1/courses & multi-stage grade transitions
- transcripts.py -> Ed25519-signed transcript export & public verification
- privacy.py     -> GDPR Right of Access export & admin-approved erasure
- ciso.py        -> CISO Security & Health metrics telemetry
"""

from .academics import api_courses, api_grade_transition
from .auth import api_login, api_logout, api_refresh
from .ciso import api_ciso_metrics
from .privacy import api_privacy_erasure, api_privacy_export
from .transcripts import (
    api_transcript_export,
    api_transcript_verify,
    build_signed_transcript_data,
)

__all__ = [
    "api_ciso_metrics",
    "api_courses",
    "api_grade_transition",
    "api_login",
    "api_logout",
    "api_privacy_erasure",
    "api_privacy_export",
    "api_refresh",
    "api_transcript_export",
    "api_transcript_verify",
    "build_signed_transcript_data",
]
