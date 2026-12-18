"""Versioned database migration runner for SQLite and PostgreSQL."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass

_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at INTEGER NOT NULL
);
"""

_BASELINE_SQLITE_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL DEFAULT '',
    totp_pending_secret TEXT NOT NULL DEFAULT '',
    totp_pending_expires_at INTEGER NOT NULL DEFAULT 0,
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT -1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    remember_me INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    last_seen_at INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    tx_type TEXT NOT NULL CHECK (tx_type IN ('income', 'expense')),
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    tx_date TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_transactions_user_date
ON transactions(user_id, tx_date DESC);

CREATE TABLE IF NOT EXISTS budgets (
    user_id INTEGER NOT NULL,
    month TEXT NOT NULL,
    limit_paise INTEGER NOT NULL CHECK (limit_paise >= 0),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, month),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS savings_goals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    target_paise INTEGER NOT NULL CHECK (target_paise > 0),
    saved_paise INTEGER NOT NULL DEFAULT 0 CHECK (saved_paise >= 0),
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recurring_bills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    due_day INTEGER NOT NULL CHECK (due_day BETWEEN 1 AND 31),
    last_logged_month TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('todo', 'in_progress', 'done')),
    priority TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    issue_type TEXT NOT NULL CHECK (issue_type IN ('task', 'bug', 'feature')),
    due_date TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tasks_user_status
ON tasks(user_id, status);

CREATE TABLE IF NOT EXISTS task_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    task_id INTEGER,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    remember_me INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vault_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    iv_b64 TEXT NOT NULL,
    salt_b64 TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0
);
"""

_BASELINE_POSTGRES_SQL = (
    _BASELINE_SQLITE_SQL.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
    .replace(" COLLATE NOCASE", "")
    + """
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email));
"""
)

_BASELINE_DOWN_SQL = """
DROP TABLE IF EXISTS rate_limits;
DROP TABLE IF EXISTS vault_notes;
DROP TABLE IF EXISTS security_audit_logs;
DROP TABLE IF EXISTS recovery_codes;
DROP TABLE IF EXISTS mfa_challenges;
DROP TABLE IF EXISTS task_activity;
DROP TABLE IF EXISTS tasks;
DROP TABLE IF EXISTS recurring_bills;
DROP TABLE IF EXISTS savings_goals;
DROP TABLE IF EXISTS budgets;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS password_resets;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;
"""

_V2_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_security_audit_user_created ON security_audit_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_task_activity_user_created ON task_activity(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user_used ON recovery_codes(user_id, used);
"""

_V2_DOWN_SQL = """
DROP INDEX IF EXISTS idx_recovery_codes_user_used;
DROP INDEX IF EXISTS idx_task_activity_user_created;
DROP INDEX IF EXISTS idx_security_audit_user_created;
DROP INDEX IF EXISTS idx_sessions_user_id;
"""

_V3_BILL_IDEMPOTENCY_SQL = """
CREATE TABLE IF NOT EXISTS recurring_bill_logs (
    bill_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    month TEXT NOT NULL,
    transaction_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (bill_id, month),
    FOREIGN KEY (bill_id) REFERENCES recurring_bills(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE CASCADE
);
"""

_V3_DOWN_SQL = """
DROP TABLE IF EXISTS recurring_bill_logs;
"""

_V4_UP_SQL = """
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
"""

_V4_DOWN_SQL = """
DROP INDEX IF EXISTS idx_users_role;
"""

_V5_UP_SQL = """
CREATE INDEX IF NOT EXISTS idx_users_verify_token ON users(email_verify_token_hash);
"""

_V5_DOWN_SQL = """
DROP INDEX IF EXISTS idx_users_verify_token;
"""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    up_sqlite: str
    up_postgres: str
    down_sqlite: str
    down_postgres: str
    sqlite_pre_hook: Callable | None = None
    postgres_pre_hook: Callable | None = None

    @property
    def checksum(self) -> str:
        payload = f"{self.version}:{self.name}:{self.up_sqlite}|{self.up_postgres}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _ensure_sqlite_column(conn, table: str, column: str, definition: str) -> None:
    cols = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table});").fetchall()
    }
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition};")


def _v2_sqlite_hook(conn) -> None:
    _ensure_sqlite_column(conn, "users", "totp_secret", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "users", "totp_pending_secret", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "users", "totp_pending_expires_at", "INTEGER NOT NULL DEFAULT 0")
    _ensure_sqlite_column(conn, "users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0")
    _ensure_sqlite_column(conn, "users", "totp_last_step", "INTEGER NOT NULL DEFAULT -1")
    _ensure_sqlite_column(conn, "sessions", "session_id", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "sessions", "ip_address", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "sessions", "user_agent", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "sessions", "last_seen_at", "INTEGER NOT NULL DEFAULT 0")


def _v2_postgres_hook(conn) -> None:
    conn.execute(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_expires_at INTEGER NOT NULL DEFAULT 0;"
    )


def _v4_sqlite_hook(conn) -> None:
    _ensure_sqlite_column(conn, "users", "role", "TEXT NOT NULL DEFAULT 'user'")


def _v4_postgres_hook(conn) -> None:
    conn.execute(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';"
    )


def _v5_sqlite_hook(conn) -> None:
    _ensure_sqlite_column(conn, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")
    _ensure_sqlite_column(conn, "users", "is_active", "INTEGER NOT NULL DEFAULT 1")
    _ensure_sqlite_column(conn, "users", "email_verify_token_hash", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "users", "email_verify_expires_at", "INTEGER NOT NULL DEFAULT 0")


def _v5_postgres_hook(conn) -> None:
    conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified INTEGER NOT NULL DEFAULT 0;")
    conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active INTEGER NOT NULL DEFAULT 1;")
    conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verify_token_hash TEXT NOT NULL DEFAULT '';")
    conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verify_expires_at INTEGER NOT NULL DEFAULT 0;")


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="baseline_schema",
        up_sqlite=_BASELINE_SQLITE_SQL,
        up_postgres=_BASELINE_POSTGRES_SQL,
        down_sqlite=_BASELINE_DOWN_SQL,
        down_postgres=_BASELINE_DOWN_SQL,
    ),
    Migration(
        version=2,
        name="totp_expiry_and_audit_indexes",
        up_sqlite=_V2_INDEXES_SQL,
        up_postgres=_V2_INDEXES_SQL,
        down_sqlite=_V2_DOWN_SQL,
        down_postgres=_V2_DOWN_SQL,
        sqlite_pre_hook=_v2_sqlite_hook,
        postgres_pre_hook=_v2_postgres_hook,
    ),
    Migration(
        version=3,
        name="recurring_bill_idempotency",
        up_sqlite=_V3_BILL_IDEMPOTENCY_SQL,
        up_postgres=_V3_BILL_IDEMPOTENCY_SQL,
        down_sqlite=_V3_DOWN_SQL,
        down_postgres=_V3_DOWN_SQL,
    ),
    Migration(
        version=4,
        name="user_roles",
        up_sqlite=_V4_UP_SQL,
        up_postgres=_V4_UP_SQL,
        down_sqlite=_V4_DOWN_SQL,
        down_postgres=_V4_DOWN_SQL,
        sqlite_pre_hook=_v4_sqlite_hook,
        postgres_pre_hook=_v4_postgres_hook,
    ),
    Migration(
        version=5,
        name="email_verification_and_account_status",
        up_sqlite=_V5_UP_SQL,
        up_postgres=_V5_UP_SQL,
        down_sqlite=_V5_DOWN_SQL,
        down_postgres=_V5_DOWN_SQL,
        sqlite_pre_hook=_v5_sqlite_hook,
        postgres_pre_hook=_v5_postgres_hook,
    ),
)


def apply_migrations(conn, is_postgres: bool) -> list[int]:
    """Apply all pending migrations in order and return newly applied version numbers."""
    conn.executescript(_MIGRATIONS_TABLE_SQL)
    existing_rows = conn.execute(
        "SELECT version, checksum FROM schema_migrations ORDER BY version ASC;"
    ).fetchall()
    applied = {int(r["version"]): str(r["checksum"]) for r in existing_rows}

    newly_applied: list[int] = []
    now = int(time.time())
    for migration in MIGRATIONS:
        if migration.version in applied:
            if applied[migration.version] != migration.checksum:
                raise RuntimeError(
                    f"Migration v{migration.version} ({migration.name}) checksum mismatch."
                )
            continue

        if is_postgres and migration.postgres_pre_hook is not None:
            migration.postgres_pre_hook(conn)
        elif not is_postgres and migration.sqlite_pre_hook is not None:
            migration.sqlite_pre_hook(conn)

        script = migration.up_postgres if is_postgres else migration.up_sqlite
        if script.strip():
            conn.executescript(script)

        conn.execute(
            """
            INSERT INTO schema_migrations (version, name, checksum, applied_at)
            VALUES (?, ?, ?, ?);
            """,
            (migration.version, migration.name, migration.checksum, now),
        )
        newly_applied.append(migration.version)
    return newly_applied


def rollback_last_migration(conn, is_postgres: bool) -> int | None:
    """Roll back the highest applied migration and return its version, or None."""
    conn.executescript(_MIGRATIONS_TABLE_SQL)
    row = conn.execute(
        "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1;"
    ).fetchone()
    if not row:
        return None
    target_ver = int(row["version"])
    migration = next((m for m in MIGRATIONS if m.version == target_ver), None)
    if migration is None:
        raise RuntimeError(f"Unknown applied migration version: {target_ver}")

    script = migration.down_postgres if is_postgres else migration.down_sqlite
    if script.strip():
        conn.executescript(script)
    conn.execute("DELETE FROM schema_migrations WHERE version = ?;", (target_ver,))
    return target_ver


def list_applied_migrations(conn) -> list[dict[str, object]]:
    """Return applied migration metadata ordered by version."""
    conn.executescript(_MIGRATIONS_TABLE_SQL)
    rows = conn.execute(
        "SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC;"
    ).fetchall()
    return [
        {
            "version": int(r["version"]),
            "name": str(r["name"]),
            "checksum": str(r["checksum"]),
            "applied_at": int(r["applied_at"]),
        }
        for r in rows
    ]
