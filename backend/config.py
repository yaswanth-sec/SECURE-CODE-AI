"""Application configuration loaded from environment variables."""

import os
import secrets
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)


def _env_bool(name, default=False):
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5000"))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    SESSION_LIFETIME_MINUTES = int(os.getenv("SESSION_LIFETIME_MINUTES", "120"))

    DB_PATH = Path(os.getenv("NAVYSHIELD_DB_PATH", str(DATA_DIR / "navyshield.db")))

    # Resource & security limits
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB max upload
    MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
    MAX_EXTRACTED_BYTES = 100 * 1024 * 1024
    MAX_EXTRACTED_FILES = 1500
    MAX_AI_CONTEXT_CHARS = 1600

    # DAST limits
    DAST_REQUEST_TIMEOUT = int(os.getenv("DAST_REQUEST_TIMEOUT", "10"))
    DAST_MAX_REQUESTS = int(os.getenv("DAST_MAX_REQUESTS", "25"))
    DAST_MAX_DEPTH = int(os.getenv("DAST_MAX_DEPTH", "2"))
    DAST_RATE_DELAY = float(os.getenv("DAST_RATE_DELAY", "0.2"))

    # Ollama local AI
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:1.5b")
    OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT_SECONDS", "60"))

    # SMTP Email
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM = os.getenv("SMTP_FROM", "").strip() or SMTP_USERNAME
    SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)

    # Auth / OTP policy
    OTP_EXPIRY_MINUTES = int(os.getenv("OTP_EXPIRY_MINUTES", "10"))
    OTP_MAX_ATTEMPTS = int(os.getenv("OTP_MAX_ATTEMPTS", "5"))
    OTP_RESEND_COOLDOWN_SECONDS = int(os.getenv("OTP_RESEND_COOLDOWN_SECONDS", "60"))

    # Optional OAuth
    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "").strip()
    GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "").strip()

    # Optional OWASP ZAP
    ZAP_API_URL = os.getenv("ZAP_API_URL", "http://127.0.0.1:8080").rstrip("/")
    ZAP_API_KEY = os.getenv("ZAP_API_KEY", "").strip()
