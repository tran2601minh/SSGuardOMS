import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DEFAULT_DB_PATH = INSTANCE_DIR / "ssguard.db"


class Config:
    SECRET_KEY = os.environ.get("SSGUARD_SECRET_KEY") or os.urandom(32).hex()
    DATABASE_PATH = os.environ.get("SSGUARD_DB_PATH") or str(DEFAULT_DB_PATH)

    # allow vuln mode only in local demo
    ALLOW_VULNERABLE_DEMO = os.environ.get("SSGUARD_ALLOW_VULNERABLE_DEMO", "true").lower() == "true"
    DEFAULT_SECURITY_MODE = "hardened"

    # session settings
    SESSION_COOKIE_NAME = "ssguard_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = os.environ.get("SSGUARD_HTTPS", "false").lower() == "true"
    SESSION_IDLE_TIMEOUT_SECONDS = 900
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = 3600

    # auth and rate limit
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    ACCOUNT_LOCKOUT_SECONDS = 120
    RATELIMIT_STORAGE_URI = "memory://"

    # bulk access alert threshold
    BULK_ACCESS_WINDOW_SECONDS = 60
    BULK_ACCESS_ORDER_THRESHOLD = 5

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    VALID_ROLES = ("customer", "warehouse", "support", "admin")
    STAFF_ROLES = ("warehouse", "support", "admin")
    VALID_ORDER_STATUSES = ("PROCESSING", "PACKED", "DISPATCHED", "DELIVERED", "CANCELLED")
