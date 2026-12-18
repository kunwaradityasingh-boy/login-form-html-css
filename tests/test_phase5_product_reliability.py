"""Option 1 Product & Backend Reliability tests (FIN-003, FIN-010, TASK-006, BE-006)."""

from __future__ import annotations

import http.cookiejar
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

from server.app import create_server
from server.db import Database
from server.migrations import MIGRATIONS


class Phase5ProductReliabilityTests(unittest.TestCase):
    """Verifies recurring-bill monthly idempotency, pagination, and request IDs."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_phase5.db"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
            global_rate_limit=300,
            strict_rate_limit=50,
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.temp_dir.cleanup()

    def _new_opener(self) -> urllib.request.OpenerDirector:
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
        )

    def _request(
        self,
        opener: urllib.request.OpenerDirector,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        req_headers = dict(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                body = resp.read().decode("utf-8")
                ctype = resp.headers.get_content_type()
                parsed = json.loads(body) if ctype == "application/json" else {"raw": body}
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, parsed
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8")
            parsed = json.loads(body) if body.startswith("{") else {"raw": body}
            return err.code, {k.lower(): v for k, v in err.headers.items()}, parsed

    def _register_and_login(
        self, username: str, email: str, password: str = "StrongPass1!"
    ) -> tuple[urllib.request.OpenerDirector, str]:
        opener = self._new_opener()
        st, _, reg_body = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {"username": username, "email": email, "password": password, "terms": True},
        )
        self.assertEqual(st, 201, reg_body)
        st, _, login_body = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": email, "password": password},
        )
        self.assertEqual(st, 200, login_body)
        return opener, login_body["csrfToken"]

    def test_fin003_and_test015_concurrent_recurring_bill_idempotency(self) -> None:
        opener, csrf = self._register_and_login("billuser", "billuser@example.com")

        st, _, bill_res = self._request(
            opener,
            "POST",
            "/api/finance/bills",
            {
                "title": "Cloud Hosting",
                "category": "Rent & Bills",
                "amount": "19.99",
                "dueDay": 15,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 201, bill_res)
        bill_id = bill_res["bill"]["id"]

        workers = 5
        barrier = threading.Barrier(workers)
        results: list[tuple[int, dict]] = []
        lock = threading.Lock()

        def log_same_month() -> None:
            barrier.wait(timeout=5)
            code, _, body = self._request(
                opener,
                "POST",
                f"/api/finance/bills/{bill_id}/log",
                {"month": "2026-12"},
                headers={"X-CSRF-Token": csrf},
            )
            with lock:
                results.append((code, body))

        threads = [threading.Thread(target=log_same_month) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(len(results), workers)
        created_count = sum(1 for code, b in results if code == 201 and not b.get("alreadyLogged"))
        reused_count = sum(1 for code, b in results if code == 200 and b.get("alreadyLogged") is True)
        self.assertEqual(created_count, 1, results)
        self.assertEqual(reused_count, workers - 1, results)

        tx_ids = {b["transaction"]["id"] for _, b in results}
        self.assertEqual(len(tx_ids), 1)

        # Ledger must contain strictly 1 expense row for 2026-12
        st, _, summary = self._request(opener, "GET", "/api/finance/summary?month=2026-12")
        self.assertEqual(st, 200)
        self.assertEqual(len(summary["transactions"]), 1)
        self.assertIsNone(summary["pagination"])

        # Logging a different month succeeds as a new 201 transaction
        st2, _, next_month = self._request(
            opener,
            "POST",
            f"/api/finance/bills/{bill_id}/log",
            {"month": "2027-01"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st2, 201, next_month)
        self.assertFalse(next_month.get("alreadyLogged"))
        self.assertNotEqual(next_month["transaction"]["id"], next(iter(tx_ids)))

        # Cross-user access cannot touch this bill (IDOR protection)
        other_opener, other_csrf = self._register_and_login("otheruser", "other@example.com")
        st_idor, _, _ = self._request(
            other_opener,
            "POST",
            f"/api/finance/bills/{bill_id}/log",
            {"month": "2026-12"},
            headers={"X-CSRF-Token": other_csrf},
        )
        self.assertEqual(st_idor, 404)

    def test_fin010_and_task006_pagination_contracts(self) -> None:
        opener, csrf = self._register_and_login("pageuser", "pageuser@example.com")

        # Seed 5 transactions in 2026-12
        for idx in range(1, 6):
            st, _, _ = self._request(
                opener,
                "POST",
                "/api/finance/transactions",
                {
                    "txType": "expense",
                    "category": "Food & Dining",
                    "amount": f"{10 * idx}.00",
                    "description": f"Expense #{idx}",
                    "txDate": f"2026-12-0{idx}",
                },
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 201)

        # Page 1, limit 2
        st, _, p1 = self._request(opener, "GET", "/api/finance/summary?month=2026-12&page=1&limit=2")
        self.assertEqual(st, 200, p1)
        self.assertEqual(len(p1["transactions"]), 2)
        self.assertEqual(
            p1["pagination"],
            {"page": 1, "limit": 2, "total": 5, "total_pages": 3, "has_more": True},
        )

        # Page 3, limit 2 -> 1 remaining row, has_more False
        st, _, p3 = self._request(opener, "GET", "/api/finance/summary?month=2026-12&page=3&limit=2")
        self.assertEqual(st, 200, p3)
        self.assertEqual(len(p3["transactions"]), 1)
        self.assertEqual(
            p3["pagination"],
            {"page": 3, "limit": 2, "total": 5, "total_pages": 3, "has_more": False},
        )
        p1_ids = {row["id"] for row in p1["transactions"]}
        p3_ids = {row["id"] for row in p3["transactions"]}
        self.assertTrue(p1_ids.isdisjoint(p3_ids))

        # Invalid pagination parameters return 400
        st_bad, _, err_body = self._request(opener, "GET", "/api/finance/summary?page=0&limit=2")
        self.assertEqual(st_bad, 400)
        self.assertIn("page", err_body["error"].lower())

        st_bad_lim, _, _ = self._request(opener, "GET", "/api/finance/summary?page=1&limit=abc")
        self.assertEqual(st_bad_lim, 400)

        # Seed 5 tasks and verify /api/tasks pagination
        for idx in range(1, 6):
            st, _, _ = self._request(
                opener,
                "POST",
                "/api/tasks",
                {"title": f"Task item {idx}", "priority": "medium", "tag": "Task"},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 201)

        st, _, tp2 = self._request(opener, "GET", "/api/tasks?page=2&limit=2")
        self.assertEqual(st, 200, tp2)
        self.assertEqual(len(tp2["tasks"]), 2)
        self.assertEqual(
            tp2["pagination"],
            {"page": 2, "limit": 2, "total": 5, "total_pages": 3, "has_more": True},
        )

        # Omitting pagination returns all tasks and pagination=None
        st, _, tall = self._request(opener, "GET", "/api/tasks")
        self.assertEqual(st, 200)
        self.assertEqual(len(tall["tasks"]), 5)
        self.assertIsNone(tall["pagination"])

    def test_be006_request_correlation_id_headers(self) -> None:
        opener = self._new_opener()

        # Server generates an X-Request-Id if omitted
        st, hdrs, _ = self._request(opener, "GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertIn("x-request-id", hdrs)
        self.assertGreaterEqual(len(hdrs["x-request-id"]), 12)

        # Valid incoming X-Request-Id is echoed back across static & API responses
        st_echo, hdrs_echo, _ = self._request(
            opener,
            "GET",
            "/",
            headers={"X-Request-Id": "req-client-trace-9988"},
        )
        self.assertEqual(st_echo, 200)
        self.assertEqual(hdrs_echo.get("x-request-id"), "req-client-trace-9988")

        # Unsafe incoming header value is replaced cleanly
        st_safe, hdrs_safe, _ = self._request(
            opener,
            "GET",
            "/api/health",
            headers={"X-Request-Id": "bad value with spaces"},
        )
        self.assertEqual(st_safe, 200)
        self.assertNotEqual(hdrs_safe.get("x-request-id"), "bad value with spaces")

    def test_v3_migration_table_and_rollback(self) -> None:
        db = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual([m["version"] for m in db.get_applied_migrations()], [m.version for m in MIGRATIONS])

        rolled = db.rollback_last_migration()
        self.assertEqual(rolled, 3)
        with closing(sqlite3.connect(self.db_path)) as raw:
            tbl = raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='recurring_bill_logs';"
            ).fetchone()
        self.assertIsNone(tbl)

        reapplied = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual([m["version"] for m in reapplied.get_applied_migrations()], [1, 2, 3])
        with closing(sqlite3.connect(self.db_path)) as raw:
            tbl2 = raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='recurring_bill_logs';"
            ).fetchone()
        self.assertIsNotNone(tbl2)


if __name__ == "__main__":
    unittest.main()
