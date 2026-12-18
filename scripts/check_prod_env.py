"""Check production PostgreSQL, TOTP keyring, and SMTP email configuration safely."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import config
from server.db import Database
from server.mailer import is_smtp_configured
from server.security import TotpSecretCipher


def evaluate_environment() -> dict[str, object]:
    """Return redacted production readiness flags without exposing secret values."""
    has_pg_url = config.DATABASE_URL.startswith(("postgres://", "postgresql://"))
    psycopg_ok = False
    if has_pg_url:
        try:
            import psycopg  # type: ignore[import-not-found]  # noqa: F401

            psycopg_ok = True
        except ImportError:
            psycopg_ok = False

    cipher = TotpSecretCipher.from_env_or_dev(
        db_path=config.DB_PATH,
        is_production=True,
    )
    smtp_ok = is_smtp_configured()

    db_live = False
    db_error = ""
    if has_pg_url and psycopg_ok:
        try:
            db = Database(database_url=config.DATABASE_URL, is_production=True)
            db_live = db.check_connectivity()
        except Exception as exc:  # pragma: no cover - network dependent
            db_error = type(exc).__name__

    return {
        "has_database_url": has_pg_url,
        "psycopg_installed": psycopg_ok,
        "postgres_live": db_live,
        "postgres_error": db_error,
        "ephemeral_fallback": bool(config.ALLOW_EPHEMERAL_DB),
        "totp_key_configured": cipher.is_configured,
        "smtp_configured": smtp_ok,
        "https_enabled": bool(config.IS_HTTPS),
        "demo_seed_enabled": bool(config.ENABLE_DEMO_SEED),
    }


def main() -> int:
    report = evaluate_environment()
    print("=== Workspace OS Production Environment Check ===")
    print(f"PostgreSQL URL set   : {report['has_database_url']}")
    print(f"psycopg driver ready : {report['psycopg_installed']}")
    print(f"PostgreSQL connected : {report['postgres_live']}")
    print(f"Ephemeral SQLite flag: {report['ephemeral_fallback']}")
    print(f"TOTP key configured  : {report['totp_key_configured']}")
    print(f"SMTP email configured: {report['smtp_configured']}")
    print(f"HTTPS mode active    : {report['https_enabled']}")
    print(f"Demo user seeded     : {report['demo_seed_enabled']}")
    if report["has_database_url"] and not report["postgres_live"]:
        print(f"[WARN] PostgreSQL check failed ({report['postgres_error'] or 'driver missing'}).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
