"""Tests for Level 8 (v2.0): QR matrix generator, dual DB adapter, and SMTP mailer fallback."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from server import config
from server.app import create_server
from server.db import Database, _CompatConn
from server.mailer import is_smtp_configured, send_password_reset_email
from server.qrcode_svg import generate_qr_matrix


class V2FeaturesTests(unittest.TestCase):
    """Covers pure-Python QR matrix generation, Postgres SQL adaptation, and reset mailer."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_v2.db"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            global_rate_limit=200,
            strict_rate_limit=20,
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
    ) -> tuple[int, dict]:
        req_headers = dict(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_qr_matrix_contains_finder_patterns_for_otpauth_uri(self) -> None:
        uri = "otpauth://totp/WorkspaceOS:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=WorkspaceOS"
        matrix = generate_qr_matrix(uri)
        size = len(matrix)
        self.assertGreaterEqual(size, 21)
        self.assertEqual((size - 21) % 4, 0)
        for row in matrix:
            self.assertEqual(len(row), size)
            self.assertTrue(all(v in (0, 1) for v in row))

        # Top-left, top-right, and bottom-left 7x7 finder outer borders & 3x3 centers
        for r0, c0 in ((0, 0), (0, size - 7), (size - 7, 0)):
            for i in range(7):
                self.assertEqual(matrix[r0][c0 + i], 1)
                self.assertEqual(matrix[r0 + 6][c0 + i], 1)
                self.assertEqual(matrix[r0 + i][c0], 1)
                self.assertEqual(matrix[r0 + i][c0 + 6], 1)
            for dr in range(2, 5):
                for dc in range(2, 5):
                    self.assertEqual(matrix[r0 + dr][c0 + dc], 1)

    def test_compat_conn_sql_adaptation_and_db_backend_name(self) -> None:
        pg_conn = _CompatConn(None, is_postgres=True)
        self.assertEqual(
            pg_conn._adapt_sql("SELECT * FROM users WHERE id = ? AND email = ?;"),
            "SELECT * FROM users WHERE id = %s AND email = %s;",
        )

        sqlite_conn = _CompatConn(None, is_postgres=False)
        self.assertEqual(
            sqlite_conn._adapt_sql("SELECT * FROM users WHERE id = ?;"),
            "SELECT * FROM users WHERE id = ?;",
        )

        db = Database(db_path=self.db_path)
        self.assertEqual(db.backend_name, "sqlite")
        overview = db.get_security_overview(1, "")
        self.assertEqual(overview["db_backend"], "sqlite")

    def test_mailer_unconfigured_falls_back_gracefully(self) -> None:
        with (
            patch.object(config, "SMTP_HOST", ""),
            patch.object(config, "SMTP_USER", ""),
            patch.object(config, "SMTP_PASS", ""),
        ):
            self.assertFalse(is_smtp_configured())
            sent = send_password_reset_email(
                "alice@example.com", "http://127.0.0.1:8000/?reset_token=abc", quiet=True
            )
            self.assertFalse(sent)

    def test_totp_setup_endpoint_returns_valid_qr_matrix(self) -> None:
        opener = self._new_opener()
        st, _ = self._request(
            opener,
            "POST",
            "/api/auth/register",
            {
                "username": "qr_tester",
                "email": "qr_tester@example.com",
                "password": "StrongPass1",
                "terms": True,
            },
        )
        self.assertEqual(st, 201)
        st, login_data = self._request(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "qr_tester@example.com", "password": "StrongPass1"},
        )
        self.assertEqual(st, 200)
        csrf = login_data["csrfToken"]

        st, setup_data = self._request(
            opener,
            "POST",
            "/api/security/totp/setup",
            {},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 200)
        self.assertIn("secret", setup_data)
        self.assertIn("otpauthUri", setup_data)
        self.assertIn("qrMatrix", setup_data)
        matrix = setup_data["qrMatrix"]
        self.assertIsInstance(matrix, list)
        self.assertGreaterEqual(len(matrix), 21)
        self.assertEqual(len(matrix), len(matrix[0]))


if __name__ == "__main__":
    unittest.main()
