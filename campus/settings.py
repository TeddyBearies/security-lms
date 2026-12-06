import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOCAL = os.getenv("CAMPUS_LOCAL") == "1"
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = False
ALLOWED_HOSTS = os.getenv("CAMPUS_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django_otp",
    "django_otp.plugins.otp_static",
    "django_otp.plugins.otp_totp",
    "two_factor",
    "axes",
    "lms",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_otp.middleware.OTPMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "axes.middleware.AxesMiddleware",
    "lms.middleware.SessionSecurityMiddleware",
    "lms.middleware.SecurityHeadersMiddleware",
    "lms.middleware.StaffMFAMiddleware",
]

ROOT_URLCONF = "campus.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "lms" / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "lms.layout.site_layout",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

WSGI_APPLICATION = "campus.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.getenv("PGDATABASE", "campusshield"),
        "USER": os.getenv("PGUSER", "campusshield"),
        "HOST": os.getenv("PGHOST", ""),
        "PASSWORD": os.getenv("PGPASSWORD", ""),
    }
}
if LOCAL and os.getenv("CAMPUS_SQLITE") == "1":
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "campus.sqlite3",
        }
    }

AUTH_USER_MODEL = "lms.Account"
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
]

# Lock out an account for 15 minutes (0.25 hours) after 5 failed sign-in tries.
AXES_FAILURE_LIMIT = 5
AXES_COOLOFF_TIME = 0.25
AXES_LOCKOUT_PARAMETERS = ["username", ["ip_address", "username"]]

# Prefer our stronger Argon2id hasher for new passwords, while keeping older
# hashers below it so existing accounts can still sign in and upgrade smoothly.
PASSWORD_HASHERS = [
    "lms.security.TunedArgon2PasswordHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

# Breached-password checks stay off by default so campus LAN logins never need
# outbound internet access. Set CAMPUS_HIBP=1 if you want online HIBP checks.
HIBP_CHECK_ENABLED = os.getenv("CAMPUS_HIBP", "0") == "1"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "lms.security.HIBPPasswordValidator"},
]

LOGIN_URL = "two_factor:login"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/"

# Lock cookies down tightly in production; allow plain HTTP only in local dev.
SECURE_SSL_REDIRECT = not LOCAL
SESSION_COOKIE_SECURE = not LOCAL
CSRF_COOKIE_SECURE = not LOCAL
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SAMESITE = "Strict"
SESSION_COOKIE_PATH = "/"
CSRF_COOKIE_PATH = "/"
CSRF_FAILURE_VIEW = "lms.views.accounts.csrf_failure"
if not LOCAL:
    # The __Host- prefix forces browsers to require HTTPS, Path=/, and no Domain.
    SESSION_COOKIE_NAME = "__Host-sessionid"
    CSRF_COOKIE_NAME = "__Host-csrftoken"

SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_HSTS_SECONDS = 0 if LOCAL else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not LOCAL
SECURE_HSTS_PRELOAD = not LOCAL
# "same-origin" strips cross-site referrers while still letting browsers send
# a real Origin header on same-origin form POSTs (instead of "Origin: null").
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CONTENT_TYPE_NOSNIFF = True

# Expire idle sessions after 15 minutes and cap any session at 8 hours total.
SESSION_COOKIE_AGE = 900
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60
PASSWORD_RESET_TIMEOUT = 900
TRUST_PROXY_HEADERS = not LOCAL

USE_TZ = True
TIME_ZONE = "Africa/Cairo"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / ".static"
PRIVATE_ROOT = Path(os.getenv("CAMPUS_PRIVATE", BASE_DIR / ".private"))
FILE_UPLOAD_PERMISSIONS = 0o600
DATA_UPLOAD_MAX_MEMORY_SIZE = 12 * 1024 * 1024
FILE_UPLOAD_HANDLERS = ["django.core.files.uploadhandler.TemporaryFileUploadHandler"]

CLAMDSCAN = os.getenv("CAMPUS_CLAMDSCAN", "/usr/bin/clamdscan")
