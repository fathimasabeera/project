from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "django-insecure-change-me-for-local-use-only")
DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"

ALLOWED_HOSTS = [h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]
CSRF_TRUSTED_ORIGINS = [o.strip() for o in os.environ.get("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(",") if o.strip()]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "monitor",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "filesentinel.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "monitor.context_processors.app_settings",
            ],
        },
    },
]

WSGI_APPLICATION = "filesentinel.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
        "OPTIONS": {
            "timeout": 30,
        },
    }
}

# Background scans use threads; enable WAL for better SQLite concurrency.
if os.environ.get("FILESENTINEL_SQLITE_WAL", "1") == "1":
    DATABASES["default"].setdefault("OPTIONS", {})["check_same_thread"] = False

FILESENTINEL_SCAN_SYNC = os.environ.get("FILESENTINEL_SCAN_SYNC", "0") == "1"

AUTH_PASSWORD_VALIDATORS = []

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "monitor" / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# FileSentinel settings
# Comma-separated absolute paths that scan roots must live under.
# Default allows common local locations; users should tighten this.
_default_roots = os.environ.get("FILESENTINEL_ALLOWED_ROOTS", "").strip()
if _default_roots:
    FILESENTINEL_ALLOWED_ROOTS = [str(Path(p.strip()).expanduser().resolve()) for p in _default_roots.split(",") if p.strip()]
else:
    # Safe-ish local defaults; profiles can only scan inside these roots.
    FILESENTINEL_ALLOWED_ROOTS = [str(Path.home().resolve())]

FILESENTINEL_MAX_FILE_SIZE_MB_DEFAULT = int(os.environ.get("FILESENTINEL_MAX_FILE_SIZE_MB_DEFAULT", "512"))
FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT = int(os.environ.get("FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT", "4096"))
FILESENTINEL_FOLLOW_SYMLINKS = False  # Never follow symlinks outside/into roots by default; see README.

# Security defaults for any non-local deployment (user must opt-in explicitly).
SESSION_COOKIE_SECURE = os.environ.get("DJANGO_SESSION_COOKIE_SECURE", "0") == "1"
CSRF_COOKIE_SECURE = os.environ.get("DJANGO_CSRF_COOKIE_SECURE", "0") == "1"
SECURE_SSL_REDIRECT = os.environ.get("DJANGO_SECURE_SSL_REDIRECT", "0") == "1"
SECURE_HSTS_SECONDS = int(os.environ.get("DJANGO_SECURE_HSTS_SECONDS", "0"))
SECURE_HSTS_INCLUDE_SUBDOMAINS = os.environ.get("DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS", "0") == "1"
SECURE_HSTS_PRELOAD = os.environ.get("DJANGO_SECURE_HSTS_PRELOAD", "0") == "1"
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "[{levelname}] {asctime} {name}: {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "simple"},
    },
    "root": {"handlers": ["console"], "level": os.environ.get("DJANGO_LOG_LEVEL", "INFO")},
    "loggers": {
        "monitor": {"handlers": ["console"], "level": os.environ.get("FILESENTINEL_LOG_LEVEL", "INFO"), "propagate": False},
    },
}
