"""Option 1 Product & Backend Reliability tests (FIN-003, FIN-010, TASK-006, BE-006)."""

from __future__ import annotations

import http.cookiejar
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from desktop_app import resolve_app_paths
from server.app import create_server
from server.db import Database
from server.migrations import MIGRATIONS
from server.security import compute_totp_code
from scripts.build_desktop import compute_sha256_manifest
from scripts.check_prod_env import evaluate_environment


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

    def test_v3_and_v4_migrations_and_rollback(self) -> None:
        db = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual(
            [m["version"] for m in db.get_applied_migrations()],
            [m.version for m in MIGRATIONS],
        )

        self.assertEqual(db.rollback_last_migration(), 5)
        self.assertEqual(db.rollback_last_migration(), 4)
        self.assertEqual(db.rollback_last_migration(), 3)
        with closing(sqlite3.connect(self.db_path)) as raw:
            tbl = raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='recurring_bill_logs';"
            ).fetchone()
        self.assertIsNone(tbl)

        reapplied = Database(db_path=self.db_path, enable_demo_seed=False, is_production=False)
        self.assertEqual(
            [m["version"] for m in reapplied.get_applied_migrations()],
            [m.version for m in MIGRATIONS],
        )
        with closing(sqlite3.connect(self.db_path)) as raw:
            tbl2 = raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='recurring_bill_logs';"
            ).fetchone()
        self.assertIsNotNone(tbl2)

    def test_role_based_2fa_mobile_qr_and_email_otp(self) -> None:
        # 1. Seeded demo admin has role=admin & isAdmin=True
        admin_op = self._new_opener()
        st, _, admin_login = self._request(
            admin_op,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 200, admin_login)
        self.assertEqual(admin_login["user"]["role"], "admin")
        self.assertTrue(admin_login["user"]["isAdmin"])

        # 2. Newly registered regular user has role=user & isAdmin=False
        user_op, user_csrf = self._register_and_login("normal_u", "normal_u@example.com")
        st_me, _, me_data = self._request(user_op, "GET", "/api/auth/me")
        self.assertEqual(st_me, 200)
        self.assertEqual(me_data["user"]["role"], "user")
        self.assertFalse(me_data["user"]["isAdmin"])

        st_ov, _, sec_ov = self._request(user_op, "GET", "/api/security/overview")
        self.assertEqual(st_ov, 200)
        self.assertEqual(sec_ov["role"], "user")
        self.assertFalse(sec_ov["is_admin"])

        # 3. 2FA setup returns BOTH otpauth QR matrix and phone-camera mobileOtpUrl + mobileQrMatrix
        st_setup, _, setup = self._request(
            user_op, "POST", "/api/security/totp/setup", {}, headers={"X-CSRF-Token": user_csrf}
        )
        self.assertEqual(st_setup, 200, setup)
        self.assertFalse(setup["isAdmin"])
        self.assertIn("mobileOtpUrl", setup)
        self.assertIn("?mode=mobile-otp#s=", setup["mobileOtpUrl"])
        self.assertIsInstance(setup.get("mobileQrMatrix"), list)
        self.assertGreater(len(setup["mobileQrMatrix"]), 20)

        # 4. Email OTP fails honestly without SMTP and sends exact 6-digit code when SMTP is active
        st_no_smtp, _, no_smtp_body = self._request(
            user_op, "POST", "/api/security/totp/email-otp", {}, headers={"X-CSRF-Token": user_csrf}
        )
        self.assertEqual(st_no_smtp, 400)
        self.assertIn("Phone Camera QR", no_smtp_body["error"])

        with patch("server.app.is_smtp_configured", return_value=True), patch(
            "server.app.send_setup_otp_email", return_value=True
        ) as mock_mail:
            st_mail, _, mail_body = self._request(
                user_op, "POST", "/api/security/totp/email-otp", {}, headers={"X-CSRF-Token": user_csrf}
            )
            self.assertEqual(st_mail, 200, mail_body)
            self.assertTrue(mail_body.get("sent"))
            mock_mail.assert_called_once()
            sent_email, sent_code = mock_mail.call_args.args[:2]
            self.assertEqual(sent_email, "normal_u@example.com")
            self.assertEqual(
                sent_code,
                compute_totp_code(setup["secret"], int(time.time() // 30)),
            )

        # 5. If Chromium/Edge is available, confirm scanning mobileOtpUrl computes live 6-digit code
        browser_bin = next(
            (
                p
                for p in (
                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    shutil.which("msedge"),
                    shutil.which("chromium"),
                )
                if p and Path(p).is_file()
            ),
            None,
        )
        if browser_bin:
            with tempfile.TemporaryDirectory() as profile_dir:
                proc = subprocess.run(
                    [
                        str(browser_bin),
                        "--headless=new",
                        "--disable-gpu",
                        "--no-first-run",
                        f"--user-data-dir={profile_dir}",
                        "--virtual-time-budget=2000",
                        "--dump-dom",
                        setup["mobileOtpUrl"],
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                match = re.search(
                    r'id="mobile-otp-code"[^>]*>(\d{3}\s+\d{3})<', proc.stdout
                )
                self.assertIsNotNone(match, "Mobile OTP screen did not render 6-digit code")
                assert match is not None
                rendered_code = re.sub(r"\s+", "", match.group(1))
                now_step = int(time.time() // 30)
                valid_codes = {
                    compute_totp_code(setup["secret"], now_step + d) for d in (-1, 0, 1)
                }
                self.assertIn(rendered_code, valid_codes)

    def test_fintrack_automates_taskboard_for_user_and_admin_and_login_terms(self) -> None:
        # 1. Explicit terms=False on /api/auth/login must be rejected with 400
        bad_op = self._new_opener()
        st_bad, _, bad_body = self._request(
            bad_op,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234", "terms": False},
        )
        self.assertEqual(st_bad, 400)
        self.assertIn("terms", bad_body.get("fields", {}))

        # 2. Admin login with terms=True succeeds & triggers FinTrack -> TaskBoard auto-tracking
        admin_op = self._new_opener()
        st_adm, _, adm_login = self._request(
            admin_op,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234", "terms": True},
        )
        self.assertEqual(st_adm, 200)
        adm_csrf = adm_login["csrfToken"]

        # Set tight budget (1000) and log expense (900 = 90%) -> triggers budget alert task
        st_b, _, _ = self._request(
            admin_op,
            "PUT",
            "/api/finance/budget",
            {"month": "2026-12", "limit": "1000"},
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(st_b, 200)

        st_tx, _, _ = self._request(
            admin_op,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "expense",
                "amount": "900.00",
                "category": "Food & Dining",
                "description": "Team Dinner",
                "txDate": "2026-12-18",
            },
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(st_tx, 201)

        # Create goal of 500 and contribute 500 -> triggers Goal Completed task
        st_g, _, goal_res = self._request(
            admin_op,
            "POST",
            "/api/finance/goals",
            {"title": "Laptop Upgrade", "target": "500"},
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(st_g, 201)
        st_c, _, _ = self._request(
            admin_op,
            "POST",
            f"/api/finance/goals/{goal_res['goal']['id']}/contribute",
            {"amount": "500"},
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(st_c, 200)

        st_t, _, adm_tasks = self._request(admin_op, "GET", "/api/tasks")
        self.assertEqual(st_t, 200)
        titles = [t["title"] for t in adm_tasks["tasks"]]
        self.assertIn("[Auto] Budget Alert (2026-12)", titles)
        self.assertIn("[Auto] Goal Completed: Laptop Upgrade", titles)
        auto_events = [a["details"] for a in adm_tasks["activity"]]
        self.assertTrue(any("[Auto · Admin]" in d for d in auto_events), auto_events)

        # 3. Regular user FinTrack actions auto-track with [Auto · User] isolated to that user
        usr_op, usr_csrf = self._register_and_login("auto_u", "auto_u@example.com")
        st_utx, _, _ = self._request(
            usr_op,
            "POST",
            "/api/finance/transactions",
            {
                "txType": "income",
                "amount": "2500.00",
                "category": "Salary",
                "description": "Bonus",
                "txDate": "2026-12-18",
            },
            headers={"X-CSRF-Token": usr_csrf},
        )
        self.assertEqual(st_utx, 201)
        st_ut, _, usr_tasks = self._request(usr_op, "GET", "/api/tasks")
        self.assertEqual(st_ut, 200)
        usr_events = [a["details"] for a in usr_tasks["activity"]]
        self.assertTrue(any("[Auto · User]" in d and "Bonus" in d for d in usr_events), usr_events)
        self.assertFalse(any("[Auto · Admin]" in d for d in usr_events))

    def test_option_a_b_c_email_verification_delete_account_and_desktop_tools(self) -> None:
        # 1. Production environment evaluator returns sanitized booleans cleanly
        env_rep = evaluate_environment()
        self.assertIn("has_database_url", env_rep)
        self.assertIn("smtp_configured", env_rep)

        # 2. Desktop SHA-256 manifest & frozen persistent DB resolution
        sums = compute_sha256_manifest([Path(__file__).resolve().parent.parent / "desktop_app.py"])
        self.assertEqual(len(sums), 1)
        self.assertRegex(sums[0], r"^[0-9a-f]{64}\s+desktop_app\.py$")

        with tempfile.TemporaryDirectory() as fake_meipass, tempfile.TemporaryDirectory() as fake_local:
            with patch.object(sys, "frozen", True, create=True), patch.object(
                sys, "_MEIPASS", fake_meipass, create=True
            ), patch.dict(os.environ, {"LOCALAPPDATA": fake_local}):
                static_root, db_path = resolve_app_paths()
                self.assertEqual(static_root, Path(fake_meipass))
                self.assertEqual(db_path, Path(fake_local) / "WorkspaceOS" / "data" / "auth.db")

        # 3. Email verification lifecycle + Self-service account deletion
        op, csrf = self._register_and_login("del_user", "del_user@example.com")
        st_ov, _, sec_ov = self._request(op, "GET", "/api/security/overview")
        self.assertEqual(st_ov, 200)
        self.assertFalse(sec_ov["email_verified"])

        # Resend verification extracts token safely via mocked mailer and verifies email
        captured_urls: list[str] = []

        def fake_send_verify(_to: str, url: str, quiet: bool = False) -> bool:
            captured_urls.append(url)
            return True

        with patch("server.app.send_verification_email", side_effect=fake_send_verify):
            st_re, _, re_body = self._request(
                op, "POST", "/api/auth/resend-verification", {}, headers={"X-CSRF-Token": csrf}
            )
            self.assertEqual(st_re, 200, re_body)
            self.assertTrue(re_body["sent"])
        self.assertEqual(len(captured_urls), 1)
        token = captured_urls[0].split("verify_token=")[-1]

        st_v, _, v_body = self._request(op, "POST", "/api/auth/verify-email", {"token": token})
        self.assertEqual(st_v, 200, v_body)
        self.assertTrue(v_body["verified"])

        st_ov2, _, sec_ov2 = self._request(op, "GET", "/api/security/overview")
        self.assertEqual(st_ov2, 200)
        self.assertTrue(sec_ov2["email_verified"])

        # Wrong password must fail account deletion (403)
        st_bad_del, _, _ = self._request(
            op,
            "POST",
            "/api/auth/delete-account",
            {"password": "WrongPassword1"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st_bad_del, 403)

        # Correct password deletes user cleanly & revokes session
        st_del, _, del_body = self._request(
            op,
            "POST",
            "/api/auth/delete-account",
            {"password": "StrongPass1!"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st_del, 200, del_body)
        self.assertTrue(del_body["deleted"])

        st_after, _, _ = self._request(op, "GET", "/api/auth/me")
        self.assertEqual(st_after, 401)

        # Seeded demo admin is protected from accidental self-delete while demo seeding is active
        adm_op = self._new_opener()
        st_al, _, adm_data = self._request(
            adm_op,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234", "terms": True},
        )
        self.assertEqual(st_al, 200)
        st_adm_del, _, _ = self._request(
            adm_op,
            "POST",
            "/api/auth/delete-account",
            {"password": "Demo@1234"},
            headers={"X-CSRF-Token": adm_data["csrfToken"]},
        )
        self.assertEqual(st_adm_del, 403)

    def test_five_minute_logout_strict_admin_rbac_and_rate_limits(self) -> None:
        from server import config

        self.assertEqual(config.SESSION_TTL_SECONDS, 300)

        # 1. Normal user logs in -> expires in ~300s (5 minutes) & blocked from Admin API (403)
        usr_op, usr_csrf = self._register_and_login("rbac_usr", "rbac_usr@example.com")
        st_me, _, me_body = self._request(usr_op, "GET", "/api/auth/me")
        self.assertEqual(st_me, 200)
        ttl_remaining_sec = (me_body["session"]["expiresAt"] / 1000) - time.time()
        self.assertGreater(ttl_remaining_sec, 250)
        self.assertLessEqual(ttl_remaining_sec, 305)

        st_adm_deny, _, _ = self._request(usr_op, "GET", "/api/admin/users")
        self.assertEqual(st_adm_deny, 403)

        st_role_deny, _, _ = self._request(
            usr_op,
            "PATCH",
            "/api/admin/users/1/role",
            {"role": "admin"},
            headers={"X-CSRF-Token": usr_csrf},
        )
        self.assertEqual(st_role_deny, 403)

        st_ov_usr, _, ov_usr = self._request(usr_op, "GET", "/api/security/overview")
        self.assertEqual(st_ov_usr, 200)
        self.assertNotIn("rate_limiting", ov_usr)

        # 2. Admin logs in -> receives Admin users directory & rate-limit posture, can promote/demote normal user
        adm_op = self._new_opener()
        st_al, _, adm_data = self._request(
            adm_op,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234", "terms": True},
        )
        self.assertEqual(st_al, 200)
        adm_csrf = adm_data["csrfToken"]

        st_ov_adm, _, ov_adm = self._request(adm_op, "GET", "/api/security/overview")
        self.assertEqual(st_ov_adm, 200)
        self.assertTrue(ov_adm["rate_limiting"]["active"])
        self.assertEqual(ov_adm["session_ttl_seconds"], 300)

        st_list, _, list_body = self._request(adm_op, "GET", "/api/admin/users")
        self.assertEqual(st_list, 200)
        target = next(u for u in list_body["users"] if u["email"] == "rbac_usr@example.com")
        self.assertEqual(target["role"], "user")

        st_prom, _, prom_body = self._request(
            adm_op,
            "PATCH",
            f"/api/admin/users/{target['id']}/role",
            {"role": "admin"},
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(st_prom, 200)
        self.assertEqual(prom_body["role"], "admin")

        # 3. Anti-spray rate limiter on /api/auth/login blocks excessive IP bursts with 429
        spray_srv = create_server(
            host="127.0.0.1",
            port=0,
            db_path=Path(self.temp_dir.name) / "spray.db",
            quiet=True,
            is_https=False,
            global_rate_limit=500,
            strict_rate_limit=2,  # max(25, 2*3) = 25 calls allowed before 429
        )
        spray_thread = threading.Thread(target=spray_srv.serve_forever, daemon=True)
        spray_thread.start()
        try:
            spray_base = f"http://127.0.0.1:{spray_srv.server_address[1]}"
            spray_op = self._new_opener()
            statuses: list[int] = []
            for idx in range(27):
                req = urllib.request.Request(
                    f"{spray_base}/api/auth/login",
                    data=json.dumps({"identifier": f"user{idx}@example.com", "password": "BadPassword1"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with spray_op.open(req, timeout=5) as resp:
                        statuses.append(resp.status)
                except urllib.error.HTTPError as err:
                    statuses.append(err.code)
            self.assertIn(429, statuses)
        finally:
            spray_srv.shutdown()
            spray_srv.server_close()


if __name__ == "__main__":
    unittest.main()
