"""Dual-driver persistence layer supporting local SQLite and cloud PostgreSQL."""

from __future__ import annotations

import calendar
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from . import config
from .migrations import (
    apply_migrations,
    list_applied_migrations,
    rollback_last_migration as run_migration_rollback,
)
from .automation import build_budget_alert_task, format_automation_detail
from .security import (
    TotpSecretCipher,
    generate_token,
    hash_password,
    hash_token,
    verify_password,
    verify_totp_code,
)


class _CompatConn:
    """Normalizes placeholder syntax (? -> %s) and RETURNING id across SQLite & Postgres."""

    def __init__(self, raw_conn, is_postgres: bool) -> None:
        self._conn = raw_conn
        self.is_postgres = is_postgres

    def _adapt_sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_postgres else sql

    def execute(self, sql: str, params: tuple | list = ()):
        return self._conn.execute(self._adapt_sql(sql), params)

    def executemany(self, sql: str, seq) -> None:
        adapted = self._adapt_sql(sql)
        if self.is_postgres:
            with self._conn.cursor() as cur:
                cur.executemany(adapted, seq)
        else:
            self._conn.executemany(adapted, seq)

    def executescript(self, script: str) -> None:
        if not self.is_postgres:
            self._conn.executescript(script)
            return
        for stmt in script.split(";"):
            cleaned = stmt.strip()
            if cleaned:
                self._conn.execute(cleaned)

    def insert_id(self, sql: str, params: tuple = ()) -> int:
        if self.is_postgres:
            cleaned = sql.strip().rstrip(";") + " RETURNING id;"
            row = self.execute(cleaned, params).fetchone()
            return int(row["id"])
        cur = self.execute(sql, params)
        return int(cur.lastrowid)


class Database:
    """Encapsulates SQLite / PostgreSQL auth, FinTech, TaskBoard, and Security storage."""

    def __init__(
        self,
        db_path: Path | None = None,
        database_url: str | None = None,
        enable_demo_seed: bool | None = None,
        totp_keys: str | None = None,
        is_production: bool | None = None,
        allow_ephemeral_db: bool | None = None,
    ) -> None:
        explicit_url = (
            database_url
            if database_url is not None
            else ("" if db_path is not None else config.DATABASE_URL)
        ).strip()
        self.database_url = explicit_url
        self.is_postgres = explicit_url.startswith(("postgres://", "postgresql://"))
        self.db_path = Path(db_path or config.DB_PATH)
        prod_mode = (
            bool(is_production)
            if is_production is not None
            else bool(self.is_postgres or config.IS_HTTPS)
        )
        self.is_production = prod_mode
        effective_allow_ephemeral = (
            config.ALLOW_EPHEMERAL_DB
            if allow_ephemeral_db is None
            else bool(allow_ephemeral_db)
        )
        if prod_mode and not self.is_postgres and not effective_allow_ephemeral:
            raise RuntimeError(
                "Production mode requires DATABASE_URL (PostgreSQL). "
                "Set AUTH_ALLOW_EPHEMERAL_DB=true only for temporary non-persistent previews."
            )
        if enable_demo_seed is not None:
            self.enable_demo_seed = bool(enable_demo_seed)
        elif config._DEMO_SEED_FLAG in ("true", "false"):
            self.enable_demo_seed = config.ENABLE_DEMO_SEED
        else:
            self.enable_demo_seed = not prod_mode

        self.totp_cipher = TotpSecretCipher.from_env_or_dev(
            db_path=self.db_path,
            explicit_keys=totp_keys,
            is_production=prod_mode,
        )
        if not self.is_postgres:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        if self.enable_demo_seed:
            self._seed_demo_user()

    @property
    def backend_name(self) -> str:
        return "postgresql" if self.is_postgres else "sqlite"

    def check_connectivity(self) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT 1 AS ok;").fetchone()
                return bool(row and int(row["ok"]) == 1)
        except Exception:
            return False

    def get_applied_migrations(self) -> list[dict[str, object]]:
        with self._connect() as conn:
            return list_applied_migrations(conn)

    def rollback_last_migration(self) -> int | None:
        with self._connect() as conn:
            return run_migration_rollback(conn, self.is_postgres)

    @contextmanager
    def _connect(self) -> Iterator[_CompatConn]:
        if self.is_postgres:
            import psycopg  # type: ignore[import-not-found]
            from psycopg.rows import dict_row  # type: ignore[import-not-found]

            raw = psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=10)
            wrapped = _CompatConn(raw, is_postgres=True)
            try:
                yield wrapped
                raw.commit()
            except Exception:
                raw.rollback()
                raise
            finally:
                raw.close()
            return

        raw_sqlite = sqlite3.connect(self.db_path, timeout=10)
        raw_sqlite.row_factory = sqlite3.Row
        raw_sqlite.execute("PRAGMA foreign_keys = ON;")
        raw_sqlite.execute("PRAGMA busy_timeout = 5000;")
        raw_sqlite.execute("PRAGMA journal_mode = WAL;")
        wrapped = _CompatConn(raw_sqlite, is_postgres=False)
        try:
            yield wrapped
            raw_sqlite.commit()
        except Exception:
            raw_sqlite.rollback()
            raise
        finally:
            raw_sqlite.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            apply_migrations(conn, self.is_postgres)

    def _seed_demo_user(self) -> None:
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = ?;", ("demo@example.com",)
            ).fetchone()
            now = int(time.time())
            if existing:
                demo_id = int(existing["id"])
                conn.execute(
                    "UPDATE users SET role = 'admin', email_verified = 1 WHERE id = ?;",
                    (demo_id,),
                )
                self._seed_demo_tasks_if_empty(conn, demo_id, now)
                return

            salt_hex, hash_hex = hash_password("Demo@1234")
            demo_id = conn.insert_id(
                """
                INSERT INTO users (username, email, role, email_verified, password_salt, password_hash, created_at)
                VALUES (?, ?, ?, 1, ?, ?, ?);
                """,
                ("demo_user", "demo@example.com", "admin", salt_hex, hash_hex, now),
            )
            month_prefix = date.today().strftime("%Y-%m")
            conn.execute(
                """
                INSERT INTO budgets (user_id, month, limit_paise, updated_at)
                VALUES (?, ?, ?, ?);
                """,
                (demo_id, month_prefix, 35000 * 100, now),
            )
            sample_rows = [
                ("income", 65000 * 100, "Salary", "Monthly Salary Credit", f"{month_prefix}-01"),
                ("expense", 14500 * 100, "Rent & Bills", "Apartment Rent & WiFi", f"{month_prefix}-02"),
                ("expense", 3250 * 100, "Food & Dining", "Weekly Groceries", f"{month_prefix}-04"),
                ("expense", 1450 * 100, "Transport", "Metro & Fuel Top-up", f"{month_prefix}-06"),
                ("expense", 4200 * 100, "Shopping", "Work Desk Accessories", f"{month_prefix}-09"),
                ("income", 8500 * 100, "Freelance", "UI Consulting Payout", f"{month_prefix}-11"),
            ]
            for tx_type, paise, cat, desc, tx_date in sample_rows:
                conn.execute(
                    """
                    INSERT INTO transactions (user_id, tx_type, amount_paise, category, description, tx_date, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (demo_id, tx_type, paise, cat, desc, tx_date, now),
                )
            conn.execute(
                """
                INSERT INTO savings_goals (user_id, title, target_paise, saved_paise, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (demo_id, "Emergency Fund", 100000 * 100, 35000 * 100, now),
            )
            conn.execute(
                """
                INSERT INTO recurring_bills (user_id, title, category, amount_paise, due_day, last_logged_month, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    demo_id, "Fiber Internet", "Rent & Bills", 999 * 100, 5, "", now,
                    demo_id, "Cloud & Learning", "Other", 499 * 100, 15, "", now,
                ),
            )
            self._seed_demo_tasks_if_empty(conn, demo_id, now)

    def _seed_demo_tasks_if_empty(
        self, conn: _CompatConn, demo_id: int, now: int
    ) -> None:
        task_count = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM tasks WHERE user_id = ?;", (demo_id,)
            ).fetchone()["cnt"]
        )
        act_count = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM task_activity WHERE user_id = ?;", (demo_id,)
            ).fetchone()["cnt"]
        )
        if task_count > 0 or act_count > 0:
            return

        due_iso = date.today().isoformat()
        starter_tasks = [
            ("Set up GitHub Actions CI", "Automate unittest run on every push.", "todo", "high", "feature", due_iso),
            ("Verify CSRF protection on forms", "Audit POST/PUT/DELETE endpoints.", "in_progress", "critical", "bug", due_iso),
            ("Launch FinTrack Pro dashboard", "6-month chart, goals, and bills live.", "done", "medium", "task", due_iso),
        ]
        for title, desc, status, prio, itype, due in starter_tasks:
            task_id = conn.insert_id(
                """
                INSERT INTO tasks (user_id, title, description, status, priority, issue_type, due_date, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (demo_id, title, desc, status, prio, itype, due, now, now),
            )
            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, 'created', ?, ?);
                """,
                (demo_id, task_id, f"Created {itype}: {title}", now),
            )

    def create_user(self, username: str, email: str, password: str) -> int | None:
        """Create a new user or return None if username/email already exists."""
        salt_hex, hash_hex = hash_password(password)
        normalized_email = email.strip().lower()
        role = "admin" if normalized_email in config.ADMIN_EMAILS else "user"
        now = int(time.time())
        try:
            with self._connect() as conn:
                return conn.insert_id(
                    """
                    INSERT INTO users (username, email, role, password_salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (username.strip(), normalized_email, role, salt_hex, hash_hex, now),
                )
        except Exception as exc:
            if type(exc).__name__ in ("IntegrityError", "UniqueViolation"):
                return None
            raise

    def find_user_by_identifier(self, identifier: str):
        normalized = identifier.strip().lower()
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT id, username, email, role, email_verified, is_active, password_salt, password_hash,
                       totp_enabled, totp_secret, totp_last_step
                FROM users
                WHERE LOWER(email) = ? OR LOWER(username) = ?;
                """,
                (normalized, normalized),
            ).fetchone()

    def create_session(
        self,
        user_id: int,
        remember_me: bool,
        ip_address: str = "",
        user_agent: str = "",
    ) -> dict[str, object]:
        raw_token = generate_token(32)
        csrf_token = generate_token(24)
        session_id = generate_token(12)
        now = int(time.time())
        ttl = (
            config.REMEMBER_SESSION_TTL_SECONDS
            if remember_me
            else config.SESSION_TTL_SECONDS
        )
        expires_at = now + ttl

        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?;", (now,))
            conn.execute(
                """
                INSERT INTO sessions (
                    token_hash, user_id, csrf_token, remember_me, expires_at,
                    created_at, session_id, ip_address, user_agent, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    hash_token(raw_token),
                    user_id,
                    csrf_token,
                    1 if remember_me else 0,
                    expires_at,
                    now,
                    session_id,
                    ip_address,
                    user_agent,
                    now,
                ),
            )
        return {
            "session_token": raw_token,
            "session_id": session_id,
            "csrf_token": csrf_token,
            "expires_at": expires_at,
            "remember_me": remember_me,
            "ttl_seconds": ttl,
        }

    def get_session(self, raw_token: str):
        if not raw_token:
            return None
        now = int(time.time())
        token_digest = hash_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.token_hash, s.session_id, s.user_id, s.csrf_token, s.remember_me,
                       s.expires_at, s.ip_address, s.user_agent, s.last_seen_at,
                       u.username, u.email, u.role, u.email_verified, u.is_active, u.totp_enabled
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
            if now - int(row["last_seen_at"] or 0) >= 60:
                conn.execute(
                    "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?;",
                    (now, token_digest),
                )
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
                "SELECT id FROM users WHERE LOWER(email) = ?;",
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
            conn.execute("DELETE FROM sessions WHERE user_id = ?;", (user_id,))
            return True

    # ---- FinTech Expense & Budget Methods (Strictly User-Scoped) ----

    def add_transaction(
        self,
        user_id: int,
        tx_type: str,
        amount_paise: int,
        category: str,
        description: str,
        tx_date: str,
    ) -> dict[str, object]:
        now = int(time.time())
        clean_desc = description.strip()
        with self._connect() as conn:
            tx_id = conn.insert_id(
                """
                INSERT INTO transactions (user_id, tx_type, amount_paise, category, description, tx_date, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (user_id, tx_type, amount_paise, category, clean_desc, tx_date, now),
            )
        return {
            "id": tx_id,
            "tx_type": tx_type,
            "amount_paise": amount_paise,
            "category": category,
            "description": clean_desc,
            "tx_date": tx_date,
        }

    def delete_transaction(self, user_id: int, tx_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM transactions WHERE id = ? AND user_id = ?;",
                (tx_id, user_id),
            )
            return cursor.rowcount > 0

    def set_monthly_budget(self, user_id: int, month: str, limit_paise: int) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO budgets (user_id, month, limit_paise, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, month) DO UPDATE SET
                    limit_paise = excluded.limit_paise,
                    updated_at = excluded.updated_at;
                """,
                (user_id, month, limit_paise, now),
            )

    def get_finance_summary(
        self,
        user_id: int,
        month: str,
        tx_type_filter: str = "",
        category_filter: str = "",
        search_query: str = "",
        page: int | None = None,
        limit: int | None = None,
    ) -> dict[str, object]:
        month_like = f"{month}-%"
        with self._connect() as conn:
            monthly_rows = conn.execute(
                """
                SELECT id, tx_type, amount_paise, category, description, tx_date
                FROM transactions
                WHERE user_id = ? AND tx_date LIKE ?
                ORDER BY tx_date DESC, id DESC;
                """,
                (user_id, month_like),
            ).fetchall()

            budget_row = conn.execute(
                "SELECT limit_paise FROM budgets WHERE user_id = ? AND month = ?;",
                (user_id, month),
            ).fetchone()

        total_income = 0
        total_expense = 0
        category_totals: dict[str, int] = {}

        for r in monthly_rows:
            amt = int(r["amount_paise"])
            if r["tx_type"] == "income":
                total_income += amt
            else:
                total_expense += amt
                cat = str(r["category"])
                category_totals[cat] = category_totals.get(cat, 0) + amt

        query_lower = search_query.strip().lower()
        filtered_transactions = []
        for r in monthly_rows:
            if tx_type_filter and r["tx_type"] != tx_type_filter:
                continue
            if category_filter and r["category"] != category_filter:
                continue
            if query_lower:
                haystack = f"{r['description']} {r['category']}".lower()
                if query_lower not in haystack:
                    continue
            filtered_transactions.append(
                {
                    "id": int(r["id"]),
                    "tx_type": str(r["tx_type"]),
                    "amount_paise": int(r["amount_paise"]),
                    "category": str(r["category"]),
                    "description": str(r["description"]),
                    "tx_date": str(r["tx_date"]),
                }
            )

        budget_paise = int(budget_row["limit_paise"]) if budget_row else 0
        savings_rate_pct = (
            round(((total_income - total_expense) / total_income) * 100, 1)
            if total_income > 0
            else 0.0
        )
        breakdown = [
            {"category": cat, "amount_paise": amt}
            for cat, amt in sorted(
                category_totals.items(), key=lambda item: item[1], reverse=True
            )
        ]

        total_tx = len(filtered_transactions)
        pagination = None
        if page is not None or limit is not None:
            eff_limit = max(1, min(100, int(limit or 50)))
            eff_page = max(1, int(page or 1))
            offset = (eff_page - 1) * eff_limit
            paged_transactions = filtered_transactions[offset : offset + eff_limit]
            total_pages = max(1, (total_tx + eff_limit - 1) // eff_limit)
            pagination = {
                "page": eff_page,
                "limit": eff_limit,
                "total": total_tx,
                "total_pages": total_pages,
                "has_more": eff_page < total_pages,
            }
        else:
            paged_transactions = filtered_transactions

        return {
            "month": month,
            "totals": {
                "income_paise": total_income,
                "expense_paise": total_expense,
                "balance_paise": total_income - total_expense,
                "budget_paise": budget_paise,
                "savings_rate_pct": savings_rate_pct,
            },
            "category_breakdown": breakdown,
            "trend_6m": self.get_six_month_trend(user_id, month),
            "savings_goals": self.list_savings_goals(user_id),
            "recurring_bills": self.list_recurring_bills(user_id),
            "transactions": paged_transactions,
            "pagination": pagination,
        }

    def update_transaction(
        self,
        user_id: int,
        tx_id: int,
        tx_type: str,
        amount_paise: int,
        category: str,
        description: str,
        tx_date: str,
    ) -> dict[str, object] | None:
        clean_desc = description.strip()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE transactions
                SET tx_type = ?, amount_paise = ?, category = ?, description = ?, tx_date = ?
                WHERE id = ? AND user_id = ?;
                """,
                (tx_type, amount_paise, category, clean_desc, tx_date, tx_id, user_id),
            )
            if cursor.rowcount == 0:
                return None
        return {
            "id": tx_id,
            "tx_type": tx_type,
            "amount_paise": amount_paise,
            "category": category,
            "description": clean_desc,
            "tx_date": tx_date,
        }

    def bulk_add_transactions(
        self, user_id: int, items: list[dict[str, object]]
    ) -> int:
        now = int(time.time())
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO transactions (user_id, tx_type, amount_paise, category, description, tx_date, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    (
                        user_id,
                        item["tx_type"],
                        item["amount_paise"],
                        item["category"],
                        item["description"],
                        item["tx_date"],
                        now,
                    )
                    for item in items
                ],
            )
        return len(items)

    def get_six_month_trend(
        self, user_id: int, end_month: str
    ) -> list[dict[str, object]]:
        end_year, end_mon = (int(part) for part in end_month.split("-"))
        total_m = end_year * 12 + (end_mon - 1)
        months: list[str] = []
        for offset in range(5, -1, -1):
            y, m0 = divmod(total_m - offset, 12)
            months.append(f"{y:04d}-{m0 + 1:02d}")

        start_date = f"{months[0]}-01"
        last_day = calendar.monthrange(end_year, end_mon)[1]
        end_date = f"{end_month}-{last_day:02d}"

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(tx_date, 1, 7) AS m, tx_type, SUM(amount_paise) AS total
                FROM transactions
                WHERE user_id = ? AND tx_date >= ? AND tx_date <= ?
                GROUP BY m, tx_type;
                """,
                (user_id, start_date, end_date),
            ).fetchall()

        buckets: dict[str, dict[str, int]] = {
            m: {"income_paise": 0, "expense_paise": 0} for m in months
        }
        for r in rows:
            m = str(r["m"])
            if m in buckets:
                key = "income_paise" if r["tx_type"] == "income" else "expense_paise"
                buckets[m][key] = int(r["total"] or 0)

        return [
            {
                "month": m,
                "income_paise": buckets[m]["income_paise"],
                "expense_paise": buckets[m]["expense_paise"],
            }
            for m in months
        ]

    def list_savings_goals(self, user_id: int) -> list[dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, target_paise, saved_paise
                FROM savings_goals
                WHERE user_id = ?
                ORDER BY id DESC;
                """,
                (user_id,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "title": str(r["title"]),
                "target_paise": int(r["target_paise"]),
                "saved_paise": int(r["saved_paise"]),
            }
            for r in rows
        ]

    def create_savings_goal(
        self, user_id: int, title: str, target_paise: int, saved_paise: int = 0
    ) -> dict[str, object]:
        now = int(time.time())
        clean_title = title.strip()
        with self._connect() as conn:
            goal_id = conn.insert_id(
                """
                INSERT INTO savings_goals (user_id, title, target_paise, saved_paise, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (user_id, clean_title, target_paise, saved_paise, now),
            )
        return {
            "id": goal_id,
            "title": clean_title,
            "target_paise": target_paise,
            "saved_paise": saved_paise,
        }

    def contribute_savings_goal(
        self, user_id: int, goal_id: int, amount_paise: int
    ) -> dict[str, object] | None:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE savings_goals
                SET saved_paise = saved_paise + ?
                WHERE id = ? AND user_id = ?;
                """,
                (amount_paise, goal_id, user_id),
            )
            if cursor.rowcount == 0:
                return None
            row = conn.execute(
                """
                SELECT id, title, target_paise, saved_paise
                FROM savings_goals
                WHERE id = ? AND user_id = ?;
                """,
                (goal_id, user_id),
            ).fetchone()
        return {
            "id": int(row["id"]),
            "title": str(row["title"]),
            "target_paise": int(row["target_paise"]),
            "saved_paise": int(row["saved_paise"]),
        }

    def delete_savings_goal(self, user_id: int, goal_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM savings_goals WHERE id = ? AND user_id = ?;",
                (goal_id, user_id),
            )
            return cursor.rowcount > 0

    def list_recurring_bills(self, user_id: int) -> list[dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, category, amount_paise, due_day, last_logged_month
                FROM recurring_bills
                WHERE user_id = ?
                ORDER BY due_day ASC, id ASC;
                """,
                (user_id,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "title": str(r["title"]),
                "category": str(r["category"]),
                "amount_paise": int(r["amount_paise"]),
                "due_day": int(r["due_day"]),
                "last_logged_month": str(r["last_logged_month"]),
            }
            for r in rows
        ]

    def create_recurring_bill(
        self,
        user_id: int,
        title: str,
        category: str,
        amount_paise: int,
        due_day: int,
    ) -> dict[str, object]:
        now = int(time.time())
        clean_title = title.strip()
        with self._connect() as conn:
            bill_id = conn.insert_id(
                """
                INSERT INTO recurring_bills (user_id, title, category, amount_paise, due_day, last_logged_month, created_at)
                VALUES (?, ?, ?, ?, ?, '', ?);
                """,
                (user_id, clean_title, category, amount_paise, due_day, now),
            )
        return {
            "id": bill_id,
            "title": clean_title,
            "category": category,
            "amount_paise": amount_paise,
            "due_day": due_day,
            "last_logged_month": "",
        }

    def _fetch_logged_bill_tx(
        self, conn: _CompatConn, user_id: int, bill_id: int, month: str
    ) -> dict[str, object] | None:
        row = conn.execute(
            """
            SELECT t.id, t.tx_type, t.amount_paise, t.category, t.description, t.tx_date
            FROM recurring_bill_logs l
            JOIN transactions t ON t.id = l.transaction_id
            WHERE l.bill_id = ? AND l.user_id = ? AND l.month = ?;
            """,
            (bill_id, user_id, month),
        ).fetchone()
        if not row:
            return None
        return {
            "id": int(row["id"]),
            "tx_type": str(row["tx_type"]),
            "amount_paise": int(row["amount_paise"]),
            "category": str(row["category"]),
            "description": str(row["description"]),
            "tx_date": str(row["tx_date"]),
        }

    def log_recurring_bill(
        self, user_id: int, bill_id: int, month: str
    ) -> dict[str, object] | None:
        """Idempotently log a recurring bill as an expense at most once per month."""
        year, mon = (int(part) for part in month.split("-"))
        max_day = calendar.monthrange(year, mon)[1]
        now = int(time.time())
        try:
            with self._connect() as conn:
                if not self.is_postgres:
                    conn.execute("BEGIN IMMEDIATE;")
                bill = conn.execute(
                    """
                    SELECT id, title, category, amount_paise, due_day
                    FROM recurring_bills
                    WHERE id = ? AND user_id = ?;
                    """,
                    (bill_id, user_id),
                ).fetchone()
                if not bill:
                    return None

                existing_tx = self._fetch_logged_bill_tx(conn, user_id, bill_id, month)
                if existing_tx is not None:
                    return {"transaction": existing_tx, "already_logged": True}

                day = min(int(bill["due_day"]), max_day)
                tx_date = f"{month}-{day:02d}"
                desc = f"{bill['title']} (Recurring Bill)"
                tx_id = conn.insert_id(
                    """
                    INSERT INTO transactions (user_id, tx_type, amount_paise, category, description, tx_date, created_at)
                    VALUES (?, 'expense', ?, ?, ?, ?, ?);
                    """,
                    (
                        user_id,
                        int(bill["amount_paise"]),
                        str(bill["category"]),
                        desc,
                        tx_date,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO recurring_bill_logs (bill_id, user_id, month, transaction_id, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    (bill_id, user_id, month, tx_id, now),
                )
                conn.execute(
                    "UPDATE recurring_bills SET last_logged_month = ? WHERE id = ? AND user_id = ?;",
                    (month, bill_id, user_id),
                )
                return {
                    "transaction": {
                        "id": tx_id,
                        "tx_type": "expense",
                        "amount_paise": int(bill["amount_paise"]),
                        "category": str(bill["category"]),
                        "description": desc,
                        "tx_date": tx_date,
                    },
                    "already_logged": False,
                }
        except Exception as exc:
            if type(exc).__name__ in ("IntegrityError", "UniqueViolation"):
                with self._connect() as conn:
                    winning = self._fetch_logged_bill_tx(conn, user_id, bill_id, month)
                if winning is not None:
                    return {"transaction": winning, "already_logged": True}
            raise

    def delete_recurring_bill(self, user_id: int, bill_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM recurring_bills WHERE id = ? AND user_id = ?;",
                (bill_id, user_id),
            )
            return cursor.rowcount > 0

    def list_transactions_for_export(
        self, user_id: int, month: str
    ) -> list[dict[str, object]]:
        month_like = f"{month}-%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tx_type, amount_paise, category, description, tx_date
                FROM transactions
                WHERE user_id = ? AND tx_date LIKE ?
                ORDER BY tx_date DESC, id DESC;
                """,
                (user_id, month_like),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "tx_type": str(r["tx_type"]),
                "amount_paise": int(r["amount_paise"]),
                "category": str(r["category"]),
                "description": str(r["description"]),
                "tx_date": str(r["tx_date"]),
            }
            for r in rows
        ]

    # ---- TaskBoard (Mini-Jira) Methods (Strictly User-Scoped) ----

    def _row_to_task(self, r) -> dict[str, object]:
        return {
            "id": int(r["id"]),
            "title": str(r["title"]),
            "description": str(r["description"]),
            "status": str(r["status"]),
            "priority": str(r["priority"]),
            "issue_type": str(r["issue_type"]),
            "due_date": str(r["due_date"]),
            "created_at": int(r["created_at"]),
            "updated_at": int(r["updated_at"]),
        }

    def list_tasks_overview(
        self,
        user_id: int,
        priority_filter: str = "",
        type_filter: str = "",
        search_query: str = "",
        page: int | None = None,
        limit: int | None = None,
    ) -> dict[str, object]:
        with self._connect() as conn:
            all_rows = conn.execute(
                """
                SELECT id, title, description, status, priority, issue_type, due_date, created_at, updated_at
                FROM tasks
                WHERE user_id = ?
                ORDER BY updated_at DESC, id DESC;
                """,
                (user_id,),
            ).fetchall()
            activity_rows = conn.execute(
                """
                SELECT id, task_id, action, details, created_at
                FROM task_activity
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 20;
                """,
                (user_id,),
            ).fetchall()

        counts = {"todo": 0, "in_progress": 0, "done": 0}
        query_lower = search_query.strip().lower()
        filtered: list[dict[str, object]] = []

        for r in all_rows:
            status = str(r["status"])
            if status in counts:
                counts[status] += 1
            if priority_filter and r["priority"] != priority_filter:
                continue
            if type_filter and r["issue_type"] != type_filter:
                continue
            if query_lower:
                haystack = f"{r['title']} {r['description']}".lower()
                if query_lower not in haystack:
                    continue
            filtered.append(self._row_to_task(r))

        activity = [
            {
                "id": int(a["id"]),
                "task_id": a["task_id"],
                "action": str(a["action"]),
                "details": str(a["details"]),
                "created_at": int(a["created_at"]),
            }
            for a in activity_rows
        ]
        total_tasks = len(filtered)
        pagination = None
        if page is not None or limit is not None:
            eff_limit = max(1, min(100, int(limit or 50)))
            eff_page = max(1, int(page or 1))
            offset = (eff_page - 1) * eff_limit
            paged_tasks = filtered[offset : offset + eff_limit]
            total_pages = max(1, (total_tasks + eff_limit - 1) // eff_limit)
            pagination = {
                "page": eff_page,
                "limit": eff_limit,
                "total": total_tasks,
                "total_pages": total_pages,
                "has_more": eff_page < total_pages,
            }
        else:
            paged_tasks = filtered

        return {
            "counts": counts,
            "tasks": paged_tasks,
            "activity": activity,
            "pagination": pagination,
        }

    def create_task(
        self,
        user_id: int,
        title: str,
        description: str,
        status: str,
        priority: str,
        issue_type: str,
        due_date: str,
    ) -> dict[str, object]:
        now = int(time.time())
        with self._connect() as conn:
            task_id = conn.insert_id(
                """
                INSERT INTO tasks (user_id, title, description, status, priority, issue_type, due_date, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (user_id, title, description, status, priority, issue_type, due_date, now, now),
            )
            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, 'created', ?, ?);
                """,
                (user_id, task_id, f"Created {issue_type}: {title}", now),
            )
            row = conn.execute(
                "SELECT id, title, description, status, priority, issue_type, due_date, created_at, updated_at FROM tasks WHERE id = ?;",
                (task_id,),
            ).fetchone()
        return self._row_to_task(row)

    def record_fintrack_automation(
        self,
        user_id: int,
        actor_role: str,
        actor_name: str,
        action: str,
        details: str,
        smart_task: dict[str, str] | None = None,
        budget_month: str | None = None,
    ) -> None:
        """Auto-log FinTrack user/admin activity to TaskBoard and trigger smart budget/goal tasks."""
        now = int(time.time())
        role_tag = "Admin" if actor_role == "admin" else "User"
        full_details = format_automation_detail(actor_role, actor_name, details)

        with self._connect() as conn:
            linked_task_id = None
            if smart_task and smart_task.get("title"):
                title = str(smart_task["title"])[:100]
                existing = conn.execute(
                    "SELECT id FROM tasks WHERE user_id = ? AND title = ? LIMIT 1;",
                    (user_id, title),
                ).fetchone()
                if existing:
                    linked_task_id = int(existing["id"])
                    conn.execute(
                        """
                        UPDATE tasks
                        SET description = ?, status = ?, priority = ?, updated_at = ?
                        WHERE id = ? AND user_id = ?;
                        """,
                        (
                            str(smart_task.get("description", ""))[:500],
                            str(smart_task.get("status", "todo")),
                            str(smart_task.get("priority", "medium")),
                            now,
                            linked_task_id,
                            user_id,
                        ),
                    )
                else:
                    linked_task_id = conn.insert_id(
                        """
                        INSERT INTO tasks (user_id, title, description, status, priority, issue_type, due_date, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            user_id,
                            title,
                            str(smart_task.get("description", ""))[:500],
                            str(smart_task.get("status", "todo")),
                            str(smart_task.get("priority", "medium")),
                            str(smart_task.get("issue_type", "task")),
                            str(smart_task.get("due_date", "")),
                            now,
                            now,
                        ),
                    )

            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (user_id, linked_task_id, f"auto_{action}", full_details, now),
            )

            if budget_month:
                b_row = conn.execute(
                    "SELECT limit_paise FROM budgets WHERE user_id = ? AND month = ?;",
                    (user_id, budget_month),
                ).fetchone()
                if b_row and int(b_row["limit_paise"]) > 0:
                    limit_p = int(b_row["limit_paise"])
                    spent_p = int(
                        conn.execute(
                            """
                            SELECT COALESCE(SUM(amount_paise), 0) AS total
                            FROM transactions
                            WHERE user_id = ? AND tx_type = 'expense' AND tx_date LIKE ?;
                            """,
                            (user_id, f"{budget_month}-%"),
                        ).fetchone()["total"]
                    )
                    alert_spec = build_budget_alert_task(budget_month, spent_p, limit_p)
                    if alert_spec is not None:
                        alert_title = alert_spec["title"]
                        alert_prio = alert_spec["priority"]
                        alert_desc = alert_spec["description"]
                        pct = int((spent_p * 100) // limit_p)
                        existing_alert = conn.execute(
                            "SELECT id FROM tasks WHERE user_id = ? AND title = ? LIMIT 1;",
                            (user_id, alert_title),
                        ).fetchone()
                        if existing_alert:
                            conn.execute(
                                "UPDATE tasks SET description = ?, priority = ?, updated_at = ? WHERE id = ?;",
                                (alert_desc, alert_prio, now, int(existing_alert["id"])),
                            )
                        else:
                            alert_id = conn.insert_id(
                                """
                                INSERT INTO tasks (user_id, title, description, status, priority, issue_type, due_date, created_at, updated_at)
                                VALUES (?, ?, ?, 'todo', ?, 'task', '', ?, ?);
                                """,
                                (user_id, alert_title, alert_desc, alert_prio, now, now),
                            )
                            conn.execute(
                                """
                                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                                VALUES (?, ?, 'auto_budget_alert', ?, ?);
                                """,
                                (user_id, alert_id, f"[Auto · {role_tag}] Budget reached {pct}% for {budget_month}", now),
                            )

    def update_task(
        self,
        user_id: int,
        task_id: int,
        title: str,
        description: str,
        status: str,
        priority: str,
        issue_type: str,
        due_date: str,
    ) -> dict[str, object] | None:
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET title = ?, description = ?, status = ?, priority = ?, issue_type = ?, due_date = ?, updated_at = ?
                WHERE id = ? AND user_id = ?;
                """,
                (title, description, status, priority, issue_type, due_date, now, task_id, user_id),
            )
            if cur.rowcount == 0:
                return None
            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, 'updated', ?, ?);
                """,
                (user_id, task_id, f"Updated {issue_type}: {title} ({status})", now),
            )
            row = conn.execute(
                "SELECT id, title, description, status, priority, issue_type, due_date, created_at, updated_at FROM tasks WHERE id = ? AND user_id = ?;",
                (task_id, user_id),
            ).fetchone()
        return self._row_to_task(row)

    def update_task_status(
        self, user_id: int, task_id: int, new_status: str
    ) -> dict[str, object] | None:
        now = int(time.time())
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT title, status FROM tasks WHERE id = ? AND user_id = ?;",
                (task_id, user_id),
            ).fetchone()
            if not existing:
                return None
            conn.execute(
                "UPDATE tasks SET status = ?, updated_at = ? WHERE id = ? AND user_id = ?;",
                (new_status, now, task_id, user_id),
            )
            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, 'moved', ?, ?);
                """,
                (
                    user_id,
                    task_id,
                    f"Moved '{existing['title']}' from {existing['status']} to {new_status}",
                    now,
                ),
            )
            row = conn.execute(
                "SELECT id, title, description, status, priority, issue_type, due_date, created_at, updated_at FROM tasks WHERE id = ? AND user_id = ?;",
                (task_id, user_id),
            ).fetchone()
        return self._row_to_task(row)

    def delete_task(self, user_id: int, task_id: int) -> bool:
        now = int(time.time())
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT title FROM tasks WHERE id = ? AND user_id = ?;",
                (task_id, user_id),
            ).fetchone()
            if not existing:
                return False
            conn.execute(
                "DELETE FROM tasks WHERE id = ? AND user_id = ?;",
                (task_id, user_id),
            )
            conn.execute(
                """
                INSERT INTO task_activity (user_id, task_id, action, details, created_at)
                VALUES (?, ?, 'deleted', ?, ?);
                """,
                (user_id, task_id, f"Deleted task: {existing['title']}", now),
            )
            return True

    # ---- Cybersecurity Center, 2FA (TOTP), Audit Log & Encrypted Vault ----

    def log_security_event(
        self, user_id: int, event_type: str, ip_address: str, details: str
    ) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO security_audit_logs (user_id, event_type, ip_address, details, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (user_id, event_type, ip_address[:64], details[:200], now),
            )

    def create_mfa_challenge(self, user_id: int, remember_me: bool) -> str:
        raw_token = generate_token(32)
        now = int(time.time())
        expires_at = now + 300
        with self._connect() as conn:
            conn.execute("DELETE FROM mfa_challenges WHERE expires_at <= ?;", (now,))
            conn.execute(
                """
                INSERT INTO mfa_challenges (token_hash, user_id, remember_me, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (hash_token(raw_token), user_id, 1 if remember_me else 0, expires_at, now),
            )
        return raw_token

    def peek_mfa_challenge(self, raw_token: str):
        if not raw_token:
            return None
        now = int(time.time())
        token_digest = hash_token(raw_token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT m.token_hash, m.user_id, m.remember_me, m.expires_at,
                       u.username, u.email, u.role, u.email_verified, u.is_active, u.totp_enabled
                FROM mfa_challenges m
                JOIN users u ON u.id = m.user_id
                WHERE m.token_hash = ?;
                """,
                (token_digest,),
            ).fetchone()
            if not row or int(row["expires_at"]) <= now:
                conn.execute("DELETE FROM mfa_challenges WHERE token_hash = ?;", (token_digest,))
                return None
            return row

    def delete_mfa_challenge(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM mfa_challenges WHERE token_hash = ?;",
                (hash_token(raw_token),),
            )

    def set_pending_totp_secret(self, user_id: int, secret_b32: str) -> None:
        encrypted = self.totp_cipher.encrypt(secret_b32)
        expires_at = int(time.time()) + config.TOTP_PENDING_TTL_SECONDS
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET totp_pending_secret = ?, totp_pending_expires_at = ? WHERE id = ?;",
                (encrypted, expires_at, user_id),
            )

    def clear_pending_totp_secret(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET totp_pending_secret = '', totp_pending_expires_at = 0 WHERE id = ?;",
                (user_id,),
            )

    def get_user_totp_state(self, user_id: int) -> dict[str, object] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, username, email, password_salt, password_hash,
                       totp_secret, totp_pending_secret, totp_pending_expires_at,
                       totp_enabled, totp_last_step
                FROM users
                WHERE id = ?;
                """,
                (user_id,),
            ).fetchone()
        if not row:
            return None
        pending_plain = ""
        pending_raw = str(row["totp_pending_secret"] or "")
        if pending_raw:
            pending_plain, _ = self.totp_cipher.decrypt(pending_raw)
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "email": str(row["email"]),
            "password_salt": str(row["password_salt"]),
            "password_hash": str(row["password_hash"]),
            "totp_pending_secret": pending_plain,
            "totp_pending_expires_at": int(row["totp_pending_expires_at"] or 0),
            "totp_enabled": int(row["totp_enabled"] or 0),
            "totp_last_step": int(row["totp_last_step"] if row["totp_last_step"] is not None else -1),
        }

    def enable_totp(
        self,
        user_id: int,
        secret_b32: str,
        matched_step: int,
        recovery_codes: list[str],
    ) -> None:
        now = int(time.time())
        encrypted = self.totp_cipher.encrypt(secret_b32)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET totp_secret = ?, totp_pending_secret = '', totp_pending_expires_at = 0,
                    totp_enabled = 1, totp_last_step = ?
                WHERE id = ?;
                """,
                (encrypted, matched_step, user_id),
            )
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?;", (user_id,))
            conn.executemany(
                """
                INSERT INTO recovery_codes (user_id, code_hash, used, created_at)
                VALUES (?, ?, 0, ?);
                """,
                [(user_id, hash_token(code.upper()), now) for code in recovery_codes],
            )

    def disable_totp(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET totp_secret = '', totp_pending_secret = '', totp_pending_expires_at = 0,
                    totp_enabled = 0, totp_last_step = -1
                WHERE id = ?;
                """,
                (user_id,),
            )
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?;", (user_id,))

    def verify_second_factor(self, user_id: int, code_or_recovery: str) -> str | None:
        cleaned = code_or_recovery.strip()
        if not cleaned:
            return None

        with self._connect() as conn:
            user = conn.execute(
                "SELECT totp_secret, totp_enabled, totp_last_step FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            if not user or int(user["totp_enabled"]) != 1:
                return None

            stored_secret = str(user["totp_secret"] or "")
            try:
                plain_secret, needs_reencrypt = self.totp_cipher.decrypt(stored_secret)
            except (ValueError, RuntimeError):
                plain_secret, needs_reencrypt = "", False

            matched_step = (
                verify_totp_code(
                    plain_secret,
                    cleaned,
                    last_used_step=int(user["totp_last_step"]),
                )
                if plain_secret
                else None
            )
            if matched_step is not None:
                if needs_reencrypt and self.totp_cipher.is_configured:
                    reencrypted = self.totp_cipher.encrypt(plain_secret)
                    conn.execute(
                        "UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE id = ?;",
                        (reencrypted, matched_step, user_id),
                    )
                else:
                    conn.execute(
                        "UPDATE users SET totp_last_step = ? WHERE id = ?;",
                        (matched_step, user_id),
                    )
                return "totp"

            normalized_code = cleaned.upper()
            code_digest = hash_token(normalized_code)
            row = conn.execute(
                """
                SELECT id FROM recovery_codes
                WHERE user_id = ? AND code_hash = ? AND used = 0;
                """,
                (user_id, code_digest),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE recovery_codes SET used = 1 WHERE id = ?;",
                    (int(row["id"]),),
                )
                return "recovery"
        return None

    def migrate_totp_secrets(self) -> int:
        """Re-encrypt legacy plaintext or old-key TOTP secrets under the primary key."""
        if not self.totp_cipher.is_configured:
            raise RuntimeError("TOTP encryption key is not configured.")
        migrated = 0
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, totp_secret, totp_pending_secret
                FROM users
                WHERE totp_secret != '' OR totp_pending_secret != '';
                """
            ).fetchall()
            for row in rows:
                uid = int(row["id"])
                updates: list[str] = []
                params: list[object] = []
                for col in ("totp_secret", "totp_pending_secret"):
                    raw_val = str(row[col] or "")
                    if not raw_val:
                        continue
                    plain, needs_reencrypt = self.totp_cipher.decrypt(raw_val)
                    if needs_reencrypt:
                        updates.append(f"{col} = ?")
                        params.append(self.totp_cipher.encrypt(plain))
                if updates:
                    params.append(uid)
                    conn.execute(
                        f"UPDATE users SET {', '.join(updates)} WHERE id = ?;",
                        tuple(params),
                    )
                    migrated += 1
        return migrated

    def revoke_session_by_id(self, user_id: int, session_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND session_id = ?;",
                (user_id, session_id),
            )
            return cursor.rowcount > 0

    def revoke_other_sessions(self, user_id: int, current_token_hash: str) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?;",
                (user_id, current_token_hash),
            )
            return int(cursor.rowcount)

    def revoke_all_sessions(self, user_id: int) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ?;",
                (user_id,),
            )
            return int(cursor.rowcount)

    def is_new_client_device(
        self, user_id: int, ip_address: str, user_agent: str
    ) -> bool:
        """Return True if user has signed in before and this IP/UA pair is new."""
        ua_tag = (user_agent or "Unknown Client")[:60]
        with self._connect() as conn:
            prior = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM security_audit_logs
                WHERE user_id = ?
                  AND event_type IN ('login_success', 'login_totp', 'login_recovery');
                """,
                (user_id,),
            ).fetchone()
            if not prior or int(prior["cnt"]) == 0:
                return False

            seen_log = conn.execute(
                """
                SELECT 1 FROM security_audit_logs
                WHERE user_id = ?
                  AND event_type IN ('login_success', 'login_totp', 'login_recovery')
                  AND ip_address = ?
                  AND details LIKE ?
                LIMIT 1;
                """,
                (user_id, ip_address[:64], f"%{ua_tag}%"),
            ).fetchone()
            if seen_log:
                return False

            seen_sess = conn.execute(
                """
                SELECT 1 FROM sessions
                WHERE user_id = ? AND ip_address = ? AND user_agent = ?
                LIMIT 1;
                """,
                (user_id, ip_address, user_agent),
            ).fetchone()
            return seen_sess is None

    def list_vault_notes(self, user_id: int) -> list[dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, ciphertext_b64, iv_b64, salt_b64, created_at
                FROM vault_notes
                WHERE user_id = ?
                ORDER BY id DESC;
                """,
                (user_id,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "title": str(r["title"]),
                "ciphertext_b64": str(r["ciphertext_b64"]),
                "iv_b64": str(r["iv_b64"]),
                "salt_b64": str(r["salt_b64"]),
                "created_at": int(r["created_at"]),
            }
            for r in rows
        ]

    def create_vault_note(
        self,
        user_id: int,
        title: str,
        ciphertext_b64: str,
        iv_b64: str,
        salt_b64: str,
    ) -> dict[str, object]:
        now = int(time.time())
        clean_title = title.strip()
        with self._connect() as conn:
            note_id = conn.insert_id(
                """
                INSERT INTO vault_notes (user_id, title, ciphertext_b64, iv_b64, salt_b64, created_at)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (user_id, clean_title, ciphertext_b64, iv_b64, salt_b64, now),
            )
        return {
            "id": note_id,
            "title": clean_title,
            "ciphertext_b64": ciphertext_b64,
            "iv_b64": iv_b64,
            "salt_b64": salt_b64,
            "created_at": now,
        }

    def delete_vault_note(self, user_id: int, note_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM vault_notes WHERE id = ? AND user_id = ?;",
                (note_id, user_id),
            )
            return cur.rowcount > 0

    def get_security_overview(
        self, user_id: int, current_token_hash: str
    ) -> dict[str, object]:
        now = int(time.time())
        with self._connect() as conn:
            user = conn.execute(
                "SELECT totp_enabled, role, email_verified FROM users WHERE id = ?;", (user_id,)
            ).fetchone()
            totp_enabled = bool(user and int(user["totp_enabled"]) == 1)
            user_role = str(user["role"] or "user") if user else "user"
            email_verified = bool(user and int(user["email_verified"] or 0) == 1)

            codes_left = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM recovery_codes WHERE user_id = ? AND used = 0;",
                    (user_id,),
                ).fetchone()["cnt"]
            )

            session_rows = conn.execute(
                """
                SELECT token_hash, session_id, ip_address, user_agent, created_at, expires_at, last_seen_at
                FROM sessions
                WHERE user_id = ? AND expires_at > ?
                ORDER BY created_at DESC;
                """,
                (user_id, now),
            ).fetchall()

            audit_rows = conn.execute(
                """
                SELECT id, event_type, ip_address, details, created_at
                FROM security_audit_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 25;
                """,
                (user_id,),
            ).fetchall()

            vault_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM vault_notes WHERE user_id = ?;", (user_id,)
                ).fetchone()["cnt"]
            )

        sessions = [
            {
                "session_id": str(s["session_id"]),
                "ip_address": str(s["ip_address"] or "unknown"),
                "user_agent": str(s["user_agent"] or "Unknown Client"),
                "created_at": int(s["created_at"]),
                "expires_at": int(s["expires_at"]),
                "last_seen_at": int(s["last_seen_at"] or s["created_at"]),
                "is_current": str(s["token_hash"]) == current_token_hash,
            }
            for s in session_rows
        ]

        audit_logs = [
            {
                "id": int(a["id"]),
                "event_type": str(a["event_type"]),
                "ip_address": str(a["ip_address"]),
                "details": str(a["details"]),
                "created_at": int(a["created_at"]),
            }
            for a in audit_rows
        ]

        score = 45
        if totp_enabled:
            score += 35
        if codes_left > 0:
            score += 10
        if vault_count > 0:
            score += 10

        return {
            "totp_enabled": totp_enabled,
            "role": user_role,
            "is_admin": user_role == "admin",
            "email_verified": email_verified,
            "recovery_codes_remaining": codes_left,
            "security_score": min(100, score),
            "db_backend": self.backend_name,
            "sessions": sessions,
            "audit_logs": audit_logs,
            "vault_notes": self.list_vault_notes(user_id),
        }

    def create_email_verification_token(self, user_id: int) -> str:
        """Create and store a 24h email verification token hash for `user_id`."""
        raw_token = generate_token(32)
        expires_at = int(time.time()) + 86400
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET email_verify_token_hash = ?, email_verify_expires_at = ?
                WHERE id = ?;
                """,
                (hash_token(raw_token), expires_at, user_id),
            )
        return raw_token

    def verify_email_token(self, raw_token: str) -> bool:
        """Verify and consume an email verification token."""
        if not raw_token:
            return False
        now = int(time.time())
        digest = hash_token(raw_token.strip())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, email_verify_expires_at
                FROM users
                WHERE email_verify_token_hash = ?;
                """,
                (digest,),
            ).fetchone()
            if not row or int(row["email_verify_expires_at"] or 0) <= now:
                return False
            uid = int(row["id"])
            conn.execute(
                """
                UPDATE users
                SET email_verified = 1, email_verify_token_hash = '', email_verify_expires_at = 0
                WHERE id = ?;
                """,
                (uid,),
            )
            conn.execute(
                """
                INSERT INTO security_audit_logs (user_id, event_type, ip_address, details, created_at)
                VALUES (?, 'email_verified', 'system', 'Verified account email address', ?);
                """,
                (uid, now),
            )
        return True

    def delete_user_account(self, user_id: int, password: str) -> str:
        """Verify password and permanently delete a non-demo user account + cascaded records."""
        with self._connect() as conn:
            user = conn.execute(
                "SELECT id, email, password_salt, password_hash FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            if not user:
                return "not_found"
            if self.enable_demo_seed and str(user["email"]).lower() == "demo@example.com":
                return "demo_protected"
            if not verify_password(password, str(user["password_salt"]), str(user["password_hash"])):
                return "invalid_password"
            conn.execute("DELETE FROM users WHERE id = ?;", (user_id,))
        return "deleted"

    def get_admin_overview(self) -> dict[str, object]:
        """Return safe aggregate metrics and user role directory for admin sessions only."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, username, email, role, email_verified, created_at
                FROM users
                ORDER BY id ASC;
                """
            ).fetchall()
        users_list = [
            {
                "id": int(r["id"]),
                "username": str(r["username"]),
                "email": str(r["email"]),
                "role": str(r["role"] or "user"),
                "email_verified": bool(int(r["email_verified"] or 0) == 1),
                "created_at": int(r["created_at"]),
            }
            for r in rows
        ]
        return {
            "total_users": len(users_list),
            "admin_count": sum(1 for u in users_list if u["role"] == "admin"),
            "verified_count": sum(1 for u in users_list if u["email_verified"]),
            "users": users_list,
        }

    def update_user_role(
        self, actor_user_id: int, target_user_id: int, new_role: str
    ) -> str:
        """Promote or demote a user role ('admin' | 'user') with self/demo safeguards."""
        if new_role not in ("admin", "user"):
            return "invalid_role"
        if actor_user_id == target_user_id:
            return "self_protected"
        with self._connect() as conn:
            target = conn.execute(
                "SELECT id, email, role FROM users WHERE id = ?;", (target_user_id,)
            ).fetchone()
            if not target:
                return "not_found"
            if self.enable_demo_seed and str(target["email"]).lower() == "demo@example.com":
                return "demo_protected"
            conn.execute(
                "UPDATE users SET role = ? WHERE id = ?;", (new_role, target_user_id)
            )
            now = int(time.time())
            conn.execute(
                """
                INSERT INTO security_audit_logs (user_id, event_type, ip_address, details, created_at)
                VALUES (?, 'role_updated', 'admin', ?, ?);
                """,
                (actor_user_id, f"Set user #{target_user_id} role to {new_role}", now),
            )
        return "updated"

    def check_shared_rate_limit(
        self, bucket_key: str, limit: int, window_seconds: int = 60
    ) -> int:
        """Database-backed sliding/fixed window rate limiter shared across workers."""
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rate_limits (bucket_key, window_start, hit_count)
                VALUES (?, ?, 1)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    hit_count = CASE
                        WHEN excluded.window_start - rate_limits.window_start >= ? THEN 1
                        ELSE rate_limits.hit_count + 1
                    END,
                    window_start = CASE
                        WHEN excluded.window_start - rate_limits.window_start >= ? THEN excluded.window_start
                        ELSE rate_limits.window_start
                    END;
                """,
                (bucket_key, now, window_seconds, window_seconds),
            )
            row = conn.execute(
                "SELECT window_start, hit_count FROM rate_limits WHERE bucket_key = ?;",
                (bucket_key,),
            ).fetchone()
            if row and int(row["hit_count"]) == 1:
                conn.execute(
                    "DELETE FROM rate_limits WHERE window_start <= ?;",
                    (now - max(window_seconds, 3600),),
                )
        if not row:
            return 0
        if int(row["hit_count"]) > limit:
            elapsed = max(0, now - int(row["window_start"]))
            return max(1, window_seconds - elapsed)
        return 0
