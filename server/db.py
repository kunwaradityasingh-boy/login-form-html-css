"""SQLite persistence layer using parameterized queries exclusively."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from . import config
from .security import generate_token, hash_password, hash_token


class Database:
    """Encapsulates SQLite auth storage for users, sessions, rate limits, and resets."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or config.DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self._seed_demo_user()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    csrf_token TEXT NOT NULL,
                    remember_me INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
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
                """
            )

    def _seed_demo_user(self) -> None:
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?;", ("demo@example.com",)
            ).fetchone()
            if existing:
                return
            salt_hex, hash_hex = hash_password("Demo@1234")
            conn.execute(
                """
                INSERT INTO users (username, email, password_salt, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                ("demo_user", "demo@example.com", salt_hex, hash_hex, int(time.time())),
            )

    def create_user(self, username: str, email: str, password: str) -> int | None:
        """Create a new user or return None if username/email already exists."""
        salt_hex, hash_hex = hash_password(password)
        now = int(time.time())
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO users (username, email, password_salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    (username.strip(), email.strip().lower(), salt_hex, hash_hex, now),
                )
                return int(cursor.lastrowid)
        except sqlite3.IntegrityError:
            return None

    def find_user_by_identifier(self, identifier: str) -> sqlite3.Row | None:
        normalized = identifier.strip().lower()
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, username, email, password_salt, password_hash
                FROM users
                WHERE email = ? OR username = ?;
                """,
                (normalized, normalized),
            ).fetchone()

    def create_session(self, user_id: int, remember_me: bool) -> dict[str, object]:
        raw_token = generate_token(32)
        csrf_token = generate_token(24)
        now = int(time.time())
        ttl = (
            config.REMEMBER_SESSION_TTL_SECONDS
            if remember_me
            else config.SESSION_TTL_SECONDS
        )
        expires_at = now + ttl

        with self._connect() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?;",
                (now,),
            )
            conn.execute(
                """
                INSERT INTO sessions (token_hash, user_id, csrf_token, remember_me, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    hash_token(raw_token),
                    user_id,
                    csrf_token,
                    1 if remember_me else 0,
                    expires_at,
                    now,
                ),
            )
        return {
            "session_token": raw_token,
            "csrf_token": csrf_token,
            "expires_at": expires_at,
            "remember_me": remember_me,
            "ttl_seconds": ttl,
        }

    def get_session(self, raw_token: str) -> sqlite3.Row | None:
        if not raw_token:
            return None
        now = int(time.time())
        token_digest = hash_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.token_hash, s.user_id, s.csrf_token, s.remember_me, s.expires_at,
                       u.username, u.email
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?;
                """,
                (token_digest,),
            ).fetchone()
            if not row:
                return None
            if int(row["expires_at"]) <= now:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?;", (token_digest,))
                return None
            return row

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?;",
                (hash_token(raw_token),),
            )

    def get_lockout_remaining(self, attempt_key: str) -> int:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT locked_until FROM login_attempts WHERE attempt_key = ?;",
                (attempt_key,),
            ).fetchone()
            if not row:
                return 0
            remaining = int(row["locked_until"]) - now
            if remaining <= 0 and int(row["locked_until"]) > 0:
                conn.execute(
                    "DELETE FROM login_attempts WHERE attempt_key = ?;",
                    (attempt_key,),
                )
                return 0
            return max(0, remaining)

    def record_failed_login(self, attempt_key: str) -> int:
        """Increment failed count and return lockout seconds remaining if triggered."""
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT failed_count FROM login_attempts WHERE attempt_key = ?;",
                (attempt_key,),
            ).fetchone()
            next_count = (int(row["failed_count"]) if row else 0) + 1

            if next_count >= config.MAX_FAILED_ATTEMPTS:
                locked_until = now + config.LOCKOUT_SECONDS
                conn.execute(
                    """
                    INSERT INTO login_attempts (attempt_key, failed_count, locked_until, updated_at)
                    VALUES (?, 0, ?, ?)
                    ON CONFLICT(attempt_key) DO UPDATE SET
                        failed_count = 0,
                        locked_until = excluded.locked_until,
                        updated_at = excluded.updated_at;
                    """,
                    (attempt_key, locked_until, now),
                )
                return config.LOCKOUT_SECONDS

            conn.execute(
                """
                INSERT INTO login_attempts (attempt_key, failed_count, locked_until, updated_at)
                VALUES (?, ?, 0, ?)
                ON CONFLICT(attempt_key) DO UPDATE SET
                    failed_count = excluded.failed_count,
                    locked_until = 0,
                    updated_at = excluded.updated_at;
                """,
                (attempt_key, next_count, now),
            )
            return 0

    def clear_failed_logins(self, attempt_key: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM login_attempts WHERE attempt_key = ?;",
                (attempt_key,),
            )

    def create_password_reset(self, email: str) -> str | None:
        normalized = email.strip().lower()
        now = int(time.time())
        with self._connect() as conn:
            user = conn.execute(
                "SELECT id FROM users WHERE email = ?;",
                (normalized,),
            ).fetchone()
            if not user:
                return None

            raw_token = generate_token(24)
            expires_at = now + config.RESET_TOKEN_TTL_SECONDS
            conn.execute(
                "UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0;",
                (user["id"],),
            )
            conn.execute(
                """
                INSERT INTO password_resets (token_hash, user_id, expires_at, used, created_at)
                VALUES (?, ?, ?, 0, ?);
                """,
                (hash_token(raw_token), user["id"], expires_at, now),
            )
            return raw_token

    def consume_password_reset(self, raw_token: str, new_password: str) -> bool:
        if not raw_token:
            return False
        now = int(time.time())
        token_digest = hash_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT user_id, expires_at, used
                FROM password_resets
                WHERE token_hash = ?;
                """,
                (token_digest,),
            ).fetchone()
            if not row or int(row["used"]) != 0 or int(row["expires_at"]) <= now:
                return False

            salt_hex, hash_hex = hash_password(new_password)
            user_id = int(row["user_id"])
            conn.execute(
                "UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?;",
                (salt_hex, hash_hex, user_id),
            )
            conn.execute(
                "UPDATE password_resets SET used = 1 WHERE token_hash = ?;",
                (token_digest,),
            )
            # Invalidate all active sessions after password reset
            conn.execute("DELETE FROM sessions WHERE user_id = ?;", (user_id,))
            return True
