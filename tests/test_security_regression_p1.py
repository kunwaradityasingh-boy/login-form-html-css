"""Phase 1 security regression tests: shared rate limits, expiry, malformed/oversized payloads, enumeration, unauth sweep."""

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

from server.app import create_server


class Phase1SecurityRegressionTests(unittest.TestCase):
    """Covers SEC-012, SEC-013, TEST-003, TEST-010, TEST-016, TEST-017, TEST-018."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_p1_reg.db"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            global_rate_limit=200,
            strict_rate_limit=3,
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
        payload: dict | str | list | None = None,
        headers: dict[str, str] | None = None,
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        req_headers = dict(headers or {})
        data = None
        if isinstance(payload, (dict, list)):
            data = json.dumps(payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(payload, str):
            data = payload.encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(
            f"{base_url or self.base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                body = resp.read().decode("utf-8")
                parsed = (
                    json.loads(body)
                    if resp.headers.get_content_type() == "application/json"
                    else {"raw": body}
                )
                return resp.status, dict(resp.headers.items()), parsed
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8")
            parsed = json.loads(body) if body.startswith("{") else {"raw": body}
            return err.code, dict(err.headers.items()), parsed

    def test_sec012_shared_rate_limit_persists_across_server_instances(self) -> None:
        opener = self._new_opener()
        for _ in range(2):
            st, _, _ = self._request(
                opener,
                "POST",
                "/api/auth/forgot-password",
                {"email": "demo@example.com"},
            )
            self.assertEqual(st, 200)

        # Spin up a second independent server instance pointing at the same database
        server2 = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            global_rate_limit=200,
            strict_rate_limit=3,
            is_https=False,
        )
        t2 = threading.Thread(target=server2.serve_forever, daemon=True)
        t2.start()
        try:
            base2 = f"http://127.0.0.1:{server2.server_address[1]}"
            # 3rd call hits the shared DB quota (allowed)
            st, _, _ = self._request(
                opener,
                "POST",
                "/api/auth/forgot-password",
                {"email": "demo@example.com"},
                base_url=base2,
            )
            self.assertEqual(st, 200)
            # 4th call across instances is blocked with 429 + Retry-After
            st, headers, data = self._request(
                opener,
                "POST",
                "/api/auth/forgot-password",
                {"email": "demo@example.com"},
                base_url=base2,
            )
            self.assertEqual(st, 429)
            self.assertIn("Retry-After", headers)
            self.assertGreater(data["retryAfterSeconds"], 0)
        finally:
            server2.shutdown()
            server2.server_close()

    def test_test003_expired_session_rejected_and_cookie_cleared(self) -> None:
        opener = self._new_opener()
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 200)

        with closing(sqlite3.connect(self.db_path)) as raw:
            raw.execute("UPDATE sessions SET expires_at = ?;", (int(time.time()) - 5,))
            raw.commit()

        st, headers, body = self._request(opener, "GET", "/api/auth/me")
        self.assertEqual(st, 401)
        self.assertEqual(body["error"], "Not authenticated.")
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))

    def test_test010_expired_password_reset_token_rejected(self) -> None:
        reset_token = self.server.db.create_password_reset("demo@example.com")
        self.assertIsNotNone(reset_token)

        with closing(sqlite3.connect(self.db_path)) as raw:
            raw.execute("UPDATE password_resets SET expires_at = ?;", (int(time.time()) - 5,))
            raw.commit()

        opener = self._new_opener()
        st, _, err = self._request(
            opener,
            "POST",
            "/api/auth/reset-password",
            {"token": reset_token, "password": "NewStrongPass99"},
        )
        self.assertEqual(st, 400)
        self.assertIn("expired", err["error"].lower())

        # Original password still works
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 200)

    def test_sec013_account_enumeration_resistance(self) -> None:
        opener = self._new_opener()
        st1, _, d1 = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "WrongPassword1"},
        )
        st2, _, d2 = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "nobody_here_999@example.com", "password": "WrongPassword1"},
        )
        self.assertEqual(st1, 401)
        self.assertEqual(st2, 401)
        self.assertEqual(d1["error"], d2["error"])

        st_f1, _, f1 = self._request(
            opener,
            "POST",
            "/api/auth/forgot-password",
            {"email": "demo@example.com"},
        )
        st_f2, _, f2 = self._request(
            opener,
            "POST",
            "/api/auth/forgot-password",
            {"email": "nonexistent_person@example.com"},
        )
        self.assertEqual(st_f1, 200)
        self.assertEqual(st_f2, 200)
        self.assertIn("If an account exists for", f1["message"])
        self.assertIn("If an account exists for", f2["message"])

    def test_test016_and_test017_malformed_and_oversized_payloads(self) -> None:
        opener = self._new_opener()
        st, _, err = self._request(
            opener, "POST", "/api/auth/login", "{not valid json"
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "Invalid JSON payload.")

        st, _, err = self._request(opener, "POST", "/api/auth/login", ["array", "not", "dict"])
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "JSON object expected.")

        huge_payload = {"identifier": "demo@example.com", "password": "A" * 20000}
        st, _, err = self._request(opener, "POST", "/api/auth/login", huge_payload)
        self.assertEqual(st, 413)
        self.assertEqual(err["error"], "Request body too large.")

    def test_test018_unauthenticated_protected_endpoints_rejected(self) -> None:
        opener = self._new_opener()
        protected_calls = [
            ("GET", "/api/auth/me", None),
            ("GET", "/api/finance/summary", None),
            ("GET", "/api/finance/export.csv", None),
            ("POST", "/api/finance/transactions", {}),
            ("PUT", "/api/finance/budget", {}),
            ("DELETE", "/api/finance/transactions/1", None),
            ("GET", "/api/tasks", None),
            ("POST", "/api/tasks", {}),
            ("PATCH", "/api/tasks/1/status", {}),
            ("DELETE", "/api/tasks/1", None),
            ("GET", "/api/security/overview", None),
            ("POST", "/api/security/totp/setup", {}),
            ("POST", "/api/security/vault", {}),
            ("DELETE", "/api/security/vault/1", None),
        ]
        for method, path, payload in protected_calls:
            st, _, _ = self._request(opener, method, path, payload)
            self.assertEqual(st, 401, f"Expected 401 on {method} {path}, got {st}")


if __name__ == "__main__":
    unittest.main()
