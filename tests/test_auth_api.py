"""Integration and security tests for the Level 2 Authentication API."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from server.app import create_server


class AuthApiTests(unittest.TestCase):
    """Spins up a temporary Auth HTTP server backed by an isolated SQLite DB."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_auth.db"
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
                parsed = (
                    json.loads(body)
                    if (body and resp.headers.get_content_type() == "application/json")
                    else {"raw": body}
                )
                return resp.status, dict(resp.headers.items()), parsed
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8")
            parsed = json.loads(body) if body.startswith("{") else {"raw": body}
            return err.code, dict(err.headers.items()), parsed

    def test_security_headers_and_sensitive_paths_blocked(self) -> None:
        opener = self._new_opener()
        status, headers, body = self._request(opener, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Sign In | Workspace OS", body["raw"])
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""))

        for blocked_path in ("/server/config.py", "/.env", "/app.py", "/data/auth.db"):
            st, _, _ = self._request(opener, "GET", blocked_path)
            self.assertEqual(st, 404, f"Expected 404 for {blocked_path}")

        st_head, head_headers, _ = self._request(opener, "HEAD", "/")
        self.assertEqual(st_head, 200)
        self.assertEqual(head_headers.get("X-Frame-Options"), "DENY")

        st_health, _, _ = self._request(opener, "HEAD", "/api/health")
        self.assertEqual(st_health, 200)

    def test_demo_login_session_and_csrf_protected_logout(self) -> None:
        opener = self._new_opener()
        st, _, _ = self._request(opener, "GET", "/api/auth/me")
        self.assertEqual(st, 401)

        st, headers, data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234", "rememberMe": False},
        )
        self.assertEqual(st, 200)
        self.assertIn("HttpOnly", headers.get("Set-Cookie", ""))
        self.assertIn("SameSite=Lax", headers.get("Set-Cookie", ""))
        csrf_token = data["csrfToken"]
        self.assertTrue(csrf_token)

        st, _, me_data = self._request(opener, "GET", "/api/auth/me")
        self.assertEqual(st, 200)
        self.assertEqual(me_data["user"]["email"], "demo@example.com")

        # Logout without CSRF header must fail with 403
        st, _, _ = self._request(opener, "POST", "/api/auth/logout", {})
        self.assertEqual(st, 403)

        # Logout with valid CSRF token succeeds and invalidates session
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/logout",
            {},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)

        st, _, _ = self._request(opener, "GET", "/api/auth/me")
        self.assertEqual(st, 401)

    def test_register_scrypt_hashing_and_duplicate_conflict(self) -> None:
        opener = self._new_opener()
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {
                "username": "new_coder",
                "email": "coder@example.com",
                "password": "weak",
                "terms": True,
            },
        )
        self.assertEqual(st, 400)

        st, _, reg = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {
                "username": "new_coder",
                "email": "coder@example.com",
                "password": "StrongPass1",
                "terms": True,
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(reg["user"]["username"], "new_coder")

        stored = self.server.db.find_user_by_identifier("coder@example.com")
        self.assertIsNotNone(stored)
        self.assertNotEqual(stored["password_hash"], "StrongPass1")
        self.assertEqual(len(stored["password_hash"]), 64)

        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {
                "username": "new_coder",
                "email": "coder@example.com",
                "password": "StrongPass1",
                "terms": True,
            },
        )
        self.assertEqual(st, 409)

        st, _, login_data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "new_coder", "password": "StrongPass1", "rememberMe": True},
        )
        self.assertEqual(st, 200)
        self.assertTrue(login_data["session"]["remember"])

    def test_bruteforce_lockout_blocks_after_five_failures(self) -> None:
        opener = self._new_opener()
        for attempt in range(4):
            st, _, err = self._request(
                opener,
                "POST",
                "/api/auth/login",
                {"identifier": "demo@example.com", "password": f"WrongPass{attempt}"},
            )
            self.assertEqual(st, 401)
            self.assertEqual(err["error"], "Invalid username/email or password.")

        st, _, lock_data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "WrongPass4"},
        )
        self.assertEqual(st, 429)
        self.assertGreater(lock_data["retryAfterSeconds"], 0)

        # Even correct credentials are rejected while locked out
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 429)

    def test_password_reset_invalidates_active_sessions(self) -> None:
        opener = self._new_opener()
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 200)

        reset_token = self.server.db.create_password_reset("demo@example.com")
        self.assertIsNotNone(reset_token)

        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/reset-password",
            {"token": reset_token, "password": "NewStrong99"},
        )
        self.assertEqual(st, 200)

        # Old session must no longer work
        st, _, _ = self._request(opener, "GET", "/api/auth/me")
        self.assertEqual(st, 401)

        # Old password fails, new password works
        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "Demo@1234"},
        )
        self.assertEqual(st, 401)

        st, _, _ = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "demo@example.com", "password": "NewStrong99"},
        )
        self.assertEqual(st, 200)


if __name__ == "__main__":
    unittest.main()
