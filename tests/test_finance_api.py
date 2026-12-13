"""Integration and security tests for the FinTech Expense & Budget Tracker API."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

from server.app import create_server


class FinanceApiTests(unittest.TestCase):
    """Tests user isolation (IDOR), CSRF, integer money precision, budgets, and CSV safety."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_finance.db"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            is_https=False,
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
                return resp.status, dict(resp.headers.items()), parsed
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8")
            parsed = json.loads(body) if body.startswith("{") else {"raw": body}
            return err.code, dict(err.headers.items()), parsed

    def _register_and_login(
        self, username: str, email: str, password: str = "StrongPass1"
    ) -> tuple[urllib.request.OpenerDirector, str]:
        opener = self._new_opener()
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {"username": username, "email": email, "password": password, "terms": True},
        )
        self.assertEqual(st, 201)
        st, _, data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": email, "password": password},
        )
        self.assertEqual(st, 200)
        return opener, data["csrfToken"]

    def test_requires_authentication_and_csrf(self) -> None:
        anon = self._new_opener()
        st, _, _ = self._request(anon, "GET", "/api/finance/summary")
        self.assertEqual(st, 401)
        st, _, _ = self._request(anon, "GET", "/api/finance/export.csv")
        self.assertEqual(st, 401)
        st, _, _ = self._request(anon, "POST", "/api/finance/transactions", {})
        self.assertEqual(st, 401)

        user_a, csrf_a = self._register_and_login("alice", "alice@example.com")
        # Missing CSRF token on state-changing calls must return 403
        st, _, _ = self._request(
            user_a,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "expense",
                "amount": "100.00",
                "category": "Food & Dining",
                "description": "Lunch",
                "txDate": date.today().isoformat(),
            },
        )
        self.assertEqual(st, 403)

        st, _, _ = self._request(
            user_a,
            "PUT",
            "/api/finance/budget",
            {"month": date.today().strftime("%Y-%m"), "limit": "5000"},
        )
        self.assertEqual(st, 403)

        # Succeeds with valid CSRF
        st, _, _ = self._request(
            user_a,
            "PUT",
            "/api/finance/budget",
            {"month": date.today().strftime("%Y-%m"), "limit": "5000"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)

    def test_exact_integer_money_precision_and_budget_totals(self) -> None:
        user, csrf = self._register_and_login("bob", "bob@example.com")
        month = date.today().strftime("%Y-%m")
        today_str = date.today().isoformat()

        for amt in ("0.10", "0.20", "499.50"):
            st, _, created = self._request(
                user,
                "POST",
                "/api/finance/transactions",
                {
                    "txType": "expense",
                    "amount": amt,
                    "category": "Shopping",
                    "description": f"Item {amt}",
                    "txDate": today_str,
                },
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 201)
            self.assertIsInstance(created["transaction"]["amount_paise"], int)

        st, _, summary = self._request(user, "GET", f"/api/finance/summary?month={month}")
        self.assertEqual(st, 200)
        # 10 + 20 + 49950 = 49980 paise (exact, no float drift)
        self.assertEqual(summary["totals"]["expense_paise"], 49980)
        self.assertEqual(summary["totals"]["balance_paise"], -49980)
        self.assertEqual(summary["category_breakdown"][0]["category"], "Shopping")

    def test_idor_isolation_between_users(self) -> None:
        user_a, csrf_a = self._register_and_login("user_a", "a@example.com")
        user_b, csrf_b = self._register_and_login("user_b", "b@example.com")
        today_str = date.today().isoformat()
        month = date.today().strftime("%Y-%m")

        st, _, created = self._request(
            user_a,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "income",
                "amount": "25000",
                "category": "Salary",
                "description": "Alice Private Salary",
                "txDate": today_str,
            },
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)
        alice_tx_id = created["transaction"]["id"]

        # User B must not see User A's transactions
        st, _, b_summary = self._request(user_b, "GET", f"/api/finance/summary?month={month}")
        self.assertEqual(st, 200)
        self.assertEqual(b_summary["transactions"], [])
        self.assertEqual(b_summary["totals"]["income_paise"], 0)

        # User B must not be able to delete User A's transaction
        st, _, _ = self._request(
            user_b,
            "DELETE",
            f"/api/finance/transactions/{alice_tx_id}",
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)

        # User A can delete their own transaction
        st, _, _ = self._request(
            user_a,
            "DELETE",
            f"/api/finance/transactions/{alice_tx_id}",
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)

    def test_csv_export_neutralizes_formula_injection(self) -> None:
        user, csrf = self._register_and_login("csvuser", "csv@example.com")
        today_str = date.today().isoformat()
        month = date.today().strftime("%Y-%m")

        st, _, _ = self._request(
            user,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "expense",
                "amount": "150.00",
                "category": "Other",
                "description": "=CMD('calc')",
                "txDate": today_str,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 201)

        st, headers, body = self._request(
            user, "GET", f"/api/finance/export.csv?month={month}"
        )
        self.assertEqual(st, 200)
        self.assertIn("text/csv", headers.get("Content-Type", ""))
        self.assertIn("'=CMD('calc')", body["raw"])

    def test_edit_transaction_and_idor_protection(self) -> None:
        user_a, csrf_a = self._register_and_login("edita", "edita@example.com")
        user_b, csrf_b = self._register_and_login("editb", "editb@example.com")
        today_str = date.today().isoformat()
        month = date.today().strftime("%Y-%m")

        st, _, created = self._request(
            user_a,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "expense",
                "amount": "100.00",
                "category": "Food & Dining",
                "description": "Initial Coffee",
                "txDate": today_str,
            },
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)
        tx_id = created["transaction"]["id"]

        # User B must not edit User A's transaction
        st, _, _ = self._request(
            user_b,
            "PUT",
            f"/api/finance/transactions/{tx_id}",
            {
                "txType": "expense",
                "amount": "1.00",
                "category": "Other",
                "description": "Tampered",
                "txDate": today_str,
            },
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)

        # User A edits successfully
        st, _, updated = self._request(
            user_a,
            "PUT",
            f"/api/finance/transactions/{tx_id}",
            {
                "txType": "expense",
                "amount": "250.75",
                "category": "Shopping",
                "description": "Updated Coffee Maker",
                "txDate": today_str,
            },
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)
        self.assertEqual(updated["transaction"]["amount_paise"], 25075)

        st, _, summary = self._request(user_a, "GET", f"/api/finance/summary?month={month}")
        self.assertEqual(summary["totals"]["expense_paise"], 25075)

    def test_savings_goals_and_recurring_bills_with_idor(self) -> None:
        user_a, csrf_a = self._register_and_login("goala", "goala@example.com")
        user_b, csrf_b = self._register_and_login("goalb", "goalb@example.com")
        month = date.today().strftime("%Y-%m")

        st, _, goal_res = self._request(
            user_a,
            "POST",
            "/api/finance/goals",
            {"title": "Laptop", "target": "60000"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)
        goal_id = goal_res["goal"]["id"]

        st, _, _ = self._request(
            user_b,
            "POST",
            f"/api/finance/goals/{goal_id}/contribute",
            {"amount": "500"},
            headers={"X-CSRF-Token": csrf_b},
        )
        self.assertEqual(st, 404)

        st, _, contrib = self._request(
            user_a,
            "POST",
            f"/api/finance/goals/{goal_id}/contribute",
            {"amount": "500"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)
        self.assertEqual(contrib["goal"]["saved_paise"], 50000)

        st, _, bill_res = self._request(
            user_a,
            "POST",
            "/api/finance/bills",
            {"title": "Broadband", "category": "Rent & Bills", "amount": "799", "dueDay": "10"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)
        bill_id = bill_res["bill"]["id"]

        st, _, _ = self._request(
            user_a,
            "POST",
            f"/api/finance/bills/{bill_id}/log",
            {"month": month},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 201)

        st, _, summary = self._request(user_a, "GET", f"/api/finance/summary?month={month}")
        self.assertEqual(summary["totals"]["expense_paise"], 79900)
        self.assertEqual(summary["recurring_bills"][0]["last_logged_month"], month)

    def test_csv_bulk_import_and_six_month_trend(self) -> None:
        user, csrf = self._register_and_login("csvimp", "csvimp@example.com")
        month = date.today().strftime("%Y-%m")
        today_str = date.today().isoformat()

        bad_csv = f"Date,Type,Category,Description,Amount\n{today_str},expense,InvalidCat,Bad,100"
        st, _, _ = self._request(
            user,
            "POST",
            "/api/finance/import.csv",
            {"csvText": bad_csv},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 400)

        good_csv = (
            "Date,Type,Category,Description,Amount\n"
            f"{today_str},income,Salary,Paycheck,40000.00\n"
            f"{today_str},expense,Food & Dining,Groceries,1200.50\n"
        )
        st, _, imp = self._request(
            user,
            "POST",
            "/api/finance/import.csv",
            {"csvText": good_csv},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 201)
        self.assertEqual(imp["importedCount"], 2)

        st, _, summary = self._request(user, "GET", f"/api/finance/summary?month={month}")
        self.assertEqual(st, 200)
        self.assertEqual(len(summary["trend_6m"]), 6)
        self.assertEqual(summary["trend_6m"][-1]["month"], month)
        self.assertEqual(summary["trend_6m"][-1]["income_paise"], 4000000)
        self.assertEqual(summary["trend_6m"][-1]["expense_paise"], 120050)
        self.assertEqual(summary["totals"]["savings_rate_pct"], 97.0)


if __name__ == "__main__":
    unittest.main()
