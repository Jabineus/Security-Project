import os
from dotenv import load_dotenv

load_dotenv()

# ============================================================
# SECURITY TOGGLE
# SECURE_MODE = False  ->  intentionally vulnerable (for demos)
# SECURE_MODE = True   ->  hardened, production-style code
# Set via SECURE_MODE env var or .env file; toggle via the UI.
# ============================================================
SECURE_MODE = os.getenv("SECURE_MODE", "false").lower() == "true"


class Config:
    # INSECURE: hardcoded, predictable key allows session forgery
    # SECURE:   loaded from SECRET_KEY env var
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-do-not-use")

    MYSQL_HOST     = os.getenv("MYSQL_HOST",     "localhost")
    MYSQL_USER     = os.getenv("MYSQL_USER",     "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "password")
    MYSQL_DB       = os.getenv("MYSQL_DB",       "banking_app")

    # INSECURE: JS can read the session cookie -> XSS can steal sessions
    # SECURE:   HttpOnly blocks JS access entirely
    SESSION_COOKIE_HTTPONLY = SECURE_MODE

    # Set True in production behind HTTPS
    SESSION_COOKIE_SECURE = False

    # INSECURE: CSRF disabled -> state-changing forms accept cross-origin posts
    # SECURE:   Flask-WTF generates & validates a per-session CSRF token
    WTF_CSRF_ENABLED = SECURE_MODE

    # INSECURE: sessions never expire -> stolen session is valid forever
    PERMANENT_SESSION_LIFETIME = 1800  # 30 min (only applied in secure mode)
