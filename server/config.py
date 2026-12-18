"""Application configuration loaded from environment or local .env file."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    """Parse simple KEY=VALUE pairs from .env without overriding real env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


_load_dotenv(BASE_DIR / ".env")

_CLOUD_PORT = os.environ.get("PORT")
PORT: int = int(_CLOUD_PORT or os.environ.get("AUTH_PORT", "8000"))
HOST: str = os.environ.get("AUTH_HOST", "0.0.0.0" if _CLOUD_PORT else "127.0.0.1")

# Optional PostgreSQL connection string (e.g., Neon / Supabase free tier)
DATABASE_URL: str = os.environ.get("DATABASE_URL", "").strip()
DB_PATH: Path = Path(os.environ.get("AUTH_DB_PATH", str(BASE_DIR / "data" / "auth.db")))
ALLOW_EPHEMERAL_DB: bool = (
    os.environ.get("AUTH_ALLOW_EPHEMERAL_DB", "false").lower() == "true"
)

IS_HTTPS: bool = (
    os.environ.get("AUTH_HTTPS", "false").lower() == "true"
    or os.environ.get("RENDER", "").lower() == "true"
)
IS_PRODUCTION: bool = bool(IS_HTTPS or DATABASE_URL)

_DEMO_SEED_FLAG: str = os.environ.get("AUTH_ENABLE_DEMO_SEED", "").strip().lower()
ENABLE_DEMO_SEED: bool = (
    (_DEMO_SEED_FLAG == "true")
    if _DEMO_SEED_FLAG in ("true", "false")
    else (not IS_PRODUCTION)
)
ADMIN_EMAILS: set[str] = {
    item.strip().lower()
    for item in os.environ.get("AUTH_ADMIN_EMAILS", "demo@example.com").split(",")
    if item.strip()
}

PUBLIC_BASE_URL: str = (
    os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    or os.environ.get("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
)

# Dedicated TOTP encryption-at-rest keyring (comma-separated "kid:secret" or single secret)
TOTP_ENCRYPTION_KEY: str = os.environ.get("TOTP_ENCRYPTION_KEY", "").strip()
TOTP_ENCRYPTION_KEYS: str = os.environ.get("TOTP_ENCRYPTION_KEYS", "").strip()
TOTP_PENDING_TTL_SECONDS: int = int(os.environ.get("TOTP_PENDING_TTL_SECONDS", "600"))

# Optional SMTP email delivery
SMTP_HOST: str = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT: int = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER: str = os.environ.get("SMTP_USER", "").strip()
SMTP_PASS: str = os.environ.get("SMTP_PASS", "").strip()
SMTP_FROM: str = os.environ.get("SMTP_FROM", "").strip()

SESSION_TTL_SECONDS: int = int(os.environ.get("SESSION_TTL_SECONDS", str(15 * 60)))
REMEMBER_SESSION_TTL_SECONDS: int = int(
    os.environ.get("REMEMBER_SESSION_TTL_SECONDS", str(24 * 60 * 60))
)
RESET_TOKEN_TTL_SECONDS: int = int(
    os.environ.get("RESET_TOKEN_TTL_SECONDS", str(15 * 60))
)

MAX_FAILED_ATTEMPTS: int = int(os.environ.get("MAX_FAILED_ATTEMPTS", "5"))
LOCKOUT_SECONDS: int = int(os.environ.get("LOCKOUT_SECONDS", "30"))
