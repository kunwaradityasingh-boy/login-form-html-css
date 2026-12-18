"""Phase 1 P0 regression tests: Demo isolation (AUD-001) & TOTP at-rest encryption (AUD-002)."""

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
from server.db import Database
from server.security import TotpSecretCipher, compute_totp_code, generate_totp_secret


class Phase1P0SecurityTests(unittest.TestCase):
    """Verifies AUD-001 demo isolation and AUD-002 encrypted TOTP + rotation + expiry."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_p0.db"

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _start_server(self, **kwargs):
        server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            quiet=True,
            global_rate_limit=200,
            strict_rate_limit=20,
            **kwargs,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server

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
            req_headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{base_url}{path}", data=data, headers=req_headers, method=method
        )
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_demo_account_disabled_in_production_mode(self) -> None:
        prod_db = Database(
            db_path=Path(self.temp_dir.name) / "prod.db",
            is_production=True,
            allow_ephemeral_db=True,
            totp_keys="k1:prod-test-key",
        )
        self.assertFalse(prod_db.enable_demo_seed)
        self.assertIsNone(prod_db.find_user_by_identifier("demo@example.com"))

        server = self._start_server(
            is_https=False, enable_demo_seed=False, totp_keys="k1:prod-test-key"
        )
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            opener = self._new_opener()
            st, cfg = self._request(base, opener, "GET", "/api/auth/config")
            self.assertEqual(st, 200)
            self.assertFalse(cfg["demoEnabled"])
            self.assertTrue(cfg["totpConfigured"])

            st, _ = self._request(
                base,
                opener,
                "POST",
                "/api/auth/login",
                {"identifier": "demo@example.com", "password": "Demo@1234"},
            )
            self.assertEqual(st, 401)
        finally:
            server.shutdown()
            server.server_close()

    def test_totp_secret_encrypted_at_rest_and_tamper_rejected(self) -> None:
        server = self._start_server(
            is_https=False, enable_demo_seed=False, totp_keys="k1:unit-secret-key"
        )
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            opener = self._new_opener()
            self._request(
                base,
                opener,
                "POST",
                "/api/auth/register",
                {
                    "username": "crypto_alice",
                    "email": "crypto_alice@example.com",
                    "password": "StrongPass1",
                    "terms": True,
                },
            )
            _, login_data = self._request(
                base,
                opener,
                "POST",
                "/api/auth/login",
                {"identifier": "crypto_alice@example.com", "password": "StrongPass1"},
            )
            csrf = login_data["csrfToken"]

            st, setup = self._request(
                base,
                opener,
                "POST",
                "/api/security/totp/setup",
                {},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 200)
            secret = setup["secret"]

            with closing(sqlite3.connect(self.db_path)) as raw:
                row = raw.execute(
                    "SELECT totp_pending_secret, totp_pending_expires_at FROM users WHERE email = ?;",
                    ("crypto_alice@example.com",),
                ).fetchone()
            self.assertTrue(row[0].startswith("v1:k1:"))
            self.assertNotIn(secret, row[0])
            self.assertGreater(row[1], int(time.time()))

            code = compute_totp_code(secret, int(time.time() // 30))
            st, _ = self._request(
                base,
                opener,
                "POST",
                "/api/security/totp/enable",
                {"code": code},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 200)

            with closing(sqlite3.connect(self.db_path)) as raw:
                stored, pending, exp = raw.execute(
                    "SELECT totp_secret, totp_pending_secret, totp_pending_expires_at FROM users WHERE email = ?;",
                    ("crypto_alice@example.com",),
                ).fetchone()
            self.assertTrue(stored.startswith("v1:k1:"))
            self.assertNotIn(secret, stored)
            self.assertEqual(pending, "")
            self.assertEqual(exp, 0)

            # Tamper MAC tag in DB directly and verify 2FA rejects tampered ciphertext
            tampered = stored[:-2] + ("AA" if not stored.endswith("AA") else "BB")
            with closing(sqlite3.connect(self.db_path)) as raw:
                raw.execute(
                    "UPDATE users SET totp_secret = ? WHERE email = ?;",
                    (tampered, "crypto_alice@example.com"),
                )
                raw.commit()

            opener2 = self._new_opener()
            _, chal = self._request(
                base,
                opener2,
                "POST",
                "/api/auth/login",
                {"identifier": "crypto_alice@example.com", "password": "StrongPass1"},
            )
            next_code = compute_totp_code(secret, int(time.time() // 30) + 1)
            st, _ = self._request(
                base,
                opener2,
                "POST",
                "/api/auth/verify-2fa",
                {"challengeToken": chal["challengeToken"], "code": next_code},
            )
            self.assertEqual(st, 401)
        finally:
            server.shutdown()
            server.server_close()

    def test_totp_key_rotation_and_legacy_plaintext_migration(self) -> None:
        db_old = Database(
            db_path=self.db_path,
            enable_demo_seed=False,
            is_production=False,
            totp_keys="k1:first-secret",
        )
        uid1 = db_old.create_user("rot_user", "rot@example.com", "StrongPass1")
        uid2 = db_old.create_user("legacy_user", "legacy@example.com", "StrongPass1")
        assert uid1 is not None and uid2 is not None

        secret1 = generate_totp_secret()
        secret2 = generate_totp_secret()
        db_old.enable_totp(uid1, secret1, -1, ["ABCD-1234"])

        # Simulate pre-v2.1 legacy plaintext secret on uid2
        with closing(sqlite3.connect(self.db_path)) as raw:
            raw.execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?;",
                (secret2, uid2),
            )
            raw.commit()

        # Rotate primary key to k2 while keeping k1 in keyring
        db_new = Database(
            db_path=self.db_path,
            enable_demo_seed=False,
            is_production=False,
            totp_keys="k2:second-secret,k1:first-secret",
        )
        step = int(time.time() // 30)
        code1 = compute_totp_code(secret1, step)
        self.assertEqual(db_new.verify_second_factor(uid1, code1), "totp")

        with closing(sqlite3.connect(self.db_path)) as raw:
            rotated_val = raw.execute(
                "SELECT totp_secret FROM users WHERE id = ?;", (uid1,)
            ).fetchone()[0]
        self.assertTrue(rotated_val.startswith("v1:k2:"))

        migrated = db_new.migrate_totp_secrets()
        self.assertEqual(migrated, 1)
        with closing(sqlite3.connect(self.db_path)) as raw:
            legacy_now = raw.execute(
                "SELECT totp_secret FROM users WHERE id = ?;", (uid2,)
            ).fetchone()[0]
        self.assertTrue(legacy_now.startswith("v1:k2:"))
        self.assertEqual(
            TotpSecretCipher.from_raw_keys("k2:second-secret").decrypt(legacy_now)[0],
            secret2,
        )

    def test_totp_pending_secret_expires_and_missing_prod_key_fails_closed(self) -> None:
        prod_nokey = Database(
            db_path=Path(self.temp_dir.name) / "prod_nokey.db",
            is_production=True,
            allow_ephemeral_db=True,
            totp_keys="",
        )
        self.assertFalse(prod_nokey.totp_cipher.is_configured)
        with self.assertRaises(RuntimeError):
            prod_nokey.totp_cipher.encrypt("JBSWY3DPEHPK3PXP")

        server = self._start_server(
            is_https=False, enable_demo_seed=False, totp_keys="k1:expiry-test"
        )
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            opener = self._new_opener()
            self._request(
                base,
                opener,
                "POST",
                "/api/auth/register",
                {
                    "username": "exp_user",
                    "email": "exp@example.com",
                    "password": "StrongPass1",
                    "terms": True,
                },
            )
            _, login_data = self._request(
                base,
                opener,
                "POST",
                "/api/auth/login",
                {"identifier": "exp@example.com", "password": "StrongPass1"},
            )
            csrf = login_data["csrfToken"]
            _, setup = self._request(
                base,
                opener,
                "POST",
                "/api/security/totp/setup",
                {},
                headers={"X-CSRF-Token": csrf},
            )
            code = compute_totp_code(setup["secret"], int(time.time() // 30))

            with closing(sqlite3.connect(self.db_path)) as raw:
                raw.execute(
                    "UPDATE users SET totp_pending_expires_at = ? WHERE email = ?;",
                    (int(time.time()) - 10, "exp@example.com"),
                )
                raw.commit()

            st, err = self._request(
                base,
                opener,
                "POST",
                "/api/security/totp/enable",
                {"code": code},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(st, 400)
            self.assertIn("expired", err["error"].lower())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
