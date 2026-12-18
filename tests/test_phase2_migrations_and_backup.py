"""Phase 2 tests: versioned DB migrations, rollback, AUD-008 guard, DB error boundary, restart & backup/restore."""

from __future__ import annotations

import http.cookiejar
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from scripts.db_backup import backup_sqlite, restore_sqlite
from server.app import create_server
from server.db import Database
from server.migrations import MIGRATIONS


class Phase2DatabaseReliabilityTests(unittest.TestCase):
    """Covers AUD-003, AUD-008, DB-010, TEST-013, and TEST-014."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_phase2.db"

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _new_opener(self) -> urllib.request.OpenerDirector:
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
        )

    def _request(
        self,
        base_url: str,
        opener: urllib.request.OpenerDirector,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        req_headers = dict(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            f"{base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_fresh_migrations_idempotency_and_rollback(self) -> None:
        db = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertTrue(db.check_connectivity())

        applied = db.get_applied_migrations()
        self.assertEqual([m["version"] for m in applied], [m.version for m in MIGRATIONS])

        # Re-initializing on existing migrated DB is idempotent
        db_again = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual(
            [m["version"] for m in db_again.get_applied_migrations()],
            [m.version for m in MIGRATIONS],
        )

        # Roll back migration v5 -> v4 -> v3 -> v2 -> v1 and verify index removed while tables intact
        self.assertEqual(db_again.rollback_last_migration(), 5)
        self.assertEqual([m["version"] for m in db_again.get_applied_migrations()], [1, 2, 3, 4])

        rolled_v4 = db_again.rollback_last_migration()
        self.assertEqual(rolled_v4, 4)
        self.assertEqual([m["version"] for m in db_again.get_applied_migrations()], [1, 2, 3])

        rolled_v3 = db_again.rollback_last_migration()
        self.assertEqual(rolled_v3, 3)
        self.assertEqual([m["version"] for m in db_again.get_applied_migrations()], [1, 2])

        rolled = db_again.rollback_last_migration()
        self.assertEqual(rolled, 2)
        self.assertEqual([m["version"] for m in db_again.get_applied_migrations()], [1])

        with closing(sqlite3.connect(self.db_path)) as raw:
            idx = raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_sessions_user_id';"
            ).fetchone()
        self.assertIsNone(idx)

        # Re-opening DB re-applies v2..v4 cleanly
        db_reapplied = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual(
            [m["version"] for m in db_reapplied.get_applied_migrations()],
            [m.version for m in MIGRATIONS],
        )

    def test_legacy_sqlite_database_upgrades_preserving_data(self) -> None:
        # Build a pre-migration legacy schema missing v2 columns & schema_migrations
        with closing(sqlite3.connect(self.db_path)) as raw:
            raw.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    csrf_token TEXT NOT NULL,
                    remember_me INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO users (id, username, email, password_salt, password_hash, created_at)
                VALUES (1, 'legacy_hero', 'legacy@example.com', 'salt', 'hash', 1700000000);
                """
            )
            raw.commit()

        upgraded = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual(
            [m["version"] for m in upgraded.get_applied_migrations()],
            [m.version for m in MIGRATIONS],
        )
        user = upgraded.find_user_by_identifier("legacy@example.com")
        self.assertIsNotNone(user)
        assert user is not None
        self.assertEqual(user["username"], "legacy_hero")

    def test_aud008_production_requires_postgres_unless_ephemeral_allowed(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            Database(
                db_path=self.db_path,
                is_production=True,
                totp_keys="k1:prod-test",
            )
        self.assertIn("DATABASE_URL", str(ctx.exception))

        ephemeral_db = Database(
            db_path=self.db_path,
            is_production=True,
            allow_ephemeral_db=True,
            totp_keys="k1:prod-test",
        )
        self.assertEqual(ephemeral_db.backend_name, "sqlite")

    def test_db_error_boundary_masks_internal_errors(self) -> None:
        server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            opener = self._new_opener()

            with patch.object(
                server.db,
                "find_user_by_identifier",
                side_effect=RuntimeError("secret sqlite:///internal/path error"),
            ):
                st, body = self._request(
                    base,
                    opener,
                    "POST",
                    "/api/auth/login",
                    {"identifier": "demo@example.com", "password": "Demo@1234"},
                )
            self.assertEqual(st, 500)
            self.assertEqual(body.get("error"), "Internal server error.")
            self.assertIsInstance(body.get("requestId"), str)
            self.assertGreaterEqual(len(body["requestId"]), 8)

            with patch.object(server.db, "check_connectivity", return_value=False):
                st, health = self._request(base, opener, "GET", "/api/health")
            self.assertEqual(st, 503)
            self.assertEqual(health, {"status": "degraded"})
        finally:
            server.shutdown()
            server.server_close()

    def test_test013_and_test014_restart_persistence_and_backup_restore(self) -> None:
        # 1. Start server #1 and persist user + FinTech + TaskBoard records
        s1 = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
        )
        t1 = threading.Thread(target=s1.serve_forever, daemon=True)
        t1.start()
        try:
            b1 = f"http://127.0.0.1:{s1.server_address[1]}"
            op1 = self._new_opener()
            st, _ = self._request(
                b1,
                op1,
                "POST",
                "/api/auth/register",
                {
                    "username": "persist_user",
                    "email": "persist@example.com",
                    "password": "StrongPass1",
                    "terms": True,
                },
            )
            self.assertEqual(st, 201)
            _, login1 = self._request(
                b1,
                op1,
                "POST",
                "/api/auth/login",
                {"identifier": "persist@example.com", "password": "StrongPass1"},
            )
            csrf1 = login1["csrfToken"]
            st, _ = self._request(
                b1,
                op1,
                "POST",
                "/api/finance/transactions",
                {
                    "txType": "expense",
                    "amount": "450.75",
                    "category": "Food & Dining",
                    "description": "Persistence Check Meal",
                    "txDate": time.strftime("%Y-%m-%d"),
                },
                headers={"X-CSRF-Token": csrf1},
            )
            self.assertEqual(st, 201)
            st, _ = self._request(
                b1,
                op1,
                "POST",
                "/api/tasks",
                {
                    "title": "Verify restart survival",
                    "priority": "high",
                    "issueType": "task",
                },
                headers={"X-CSRF-Token": csrf1},
            )
            self.assertEqual(st, 201)
        finally:
            s1.shutdown()
            s1.server_close()

        # 2. Take verified online backup before simulated restart/disaster
        backup_file = Path(self.temp_dir.name) / "backups" / "workspace_backup.db"
        backup_sqlite(self.db_path, backup_file)

        # 3. Start server #2 (TEST-013: restart retains data)
        s2 = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
        )
        t2 = threading.Thread(target=s2.serve_forever, daemon=True)
        t2.start()
        try:
            b2 = f"http://127.0.0.1:{s2.server_address[1]}"
            op2 = self._new_opener()
            st, _ = self._request(
                b2,
                op2,
                "POST",
                "/api/auth/login",
                {"identifier": "persist@example.com", "password": "StrongPass1"},
            )
            self.assertEqual(st, 200)
            st, fin = self._request(b2, op2, "GET", "/api/finance/summary")
            self.assertEqual(st, 200)
            self.assertEqual(fin["totals"]["expense_paise"], 45075)
            st, tasks = self._request(b2, op2, "GET", "/api/tasks")
            self.assertEqual(st, 200)
            self.assertEqual(len(tasks["tasks"]), 1)
            self.assertEqual(tasks["tasks"][0]["title"], "Verify restart survival")
        finally:
            s2.shutdown()
            s2.server_close()

        # 4. Simulate total DB wipe and restore from backup (TEST-014)
        self.db_path.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm"):
            Path(str(self.db_path) + suffix).unlink(missing_ok=True)
        restore_sqlite(backup_file, self.db_path)

        restored_db = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        restored_user = restored_db.find_user_by_identifier("persist@example.com")
        self.assertIsNotNone(restored_user)
        assert restored_user is not None
        uid = int(restored_user["id"])
        self.assertEqual(len(restored_db.list_tasks_overview(uid)["tasks"]), 1)
        summary = restored_db.get_finance_summary(uid, time.strftime("%Y-%m"))
        self.assertEqual(summary["totals"]["expense_paise"], 45075)


if __name__ == "__main__":
    unittest.main()
