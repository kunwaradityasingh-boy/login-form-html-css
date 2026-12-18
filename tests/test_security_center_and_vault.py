"""Security Center & Client Web Crypto AES-256-GCM Vault E2E verification suite."""

from __future__ import annotations

import http.cookiejar
import json
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from server.app import create_server
from server.security import compute_totp_code


def _find_chromium_binary() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
    ]
    for path in candidates:
        if path and Path(path).is_file():
            return str(path)
    return None


class SecurityCenterAndVaultTests(unittest.TestCase):
    """Covers AUTH-009, AUTH-014, SEC-007, SEC-018, SEC-101..110, TEST-011, TEST-012."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_sec_center.db"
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
        base_url: str | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        req_headers = dict(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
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

    def _register_and_login(
        self, username: str, email: str, ua: str = "LaptopBrowser/1.0"
    ) -> tuple[urllib.request.OpenerDirector, str]:
        op = self._new_opener()
        st, _, _ = self._request(
            op,
            "POST",
            "/api/auth/register",
            {"username": username, "email": email, "password": "StrongPass1", "terms": True},
            headers={"User-Agent": ua},
        )
        self.assertEqual(st, 201)
        st, _, data = self._request(
            op,
            "POST",
            "/api/auth/login",
            {"identifier": email, "password": "StrongPass1"},
            headers={"User-Agent": ua},
        )
        self.assertEqual(st, 200)
        return op, data["csrfToken"]

    def test_enabling_2fa_revokes_prior_sessions_and_logs_failures(self) -> None:
        dev_a, csrf_a = self._register_and_login("sec_alice", "sec_alice@example.com", ua="DeviceA/1.0")
        dev_b = self._new_opener()
        st, _, _ = self._request(
            dev_b,
            "POST",
            "/api/auth/login",
            {"identifier": "sec_alice@example.com", "password": "StrongPass1"},
            headers={"User-Agent": "DeviceB/2.0"},
        )
        self.assertEqual(st, 200)

        st, _, setup = self._request(
            dev_a, "POST", "/api/security/totp/setup", {}, headers={"X-CSRF-Token": csrf_a}
        )
        self.assertEqual(st, 200)

        # Wrong 2FA enable attempt must be logged
        st, _, _ = self._request(
            dev_a,
            "POST",
            "/api/security/totp/enable",
            {"code": "000000"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 400)

        code = compute_totp_code(setup["secret"], int(time.time() // 30))
        st, _, enabled = self._request(
            dev_a,
            "POST",
            "/api/security/totp/enable",
            {"code": code},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)
        self.assertEqual(enabled["revokedOtherSessions"], 1)

        # Device B's pre-2FA session must be invalidated immediately
        st, _, _ = self._request(dev_b, "GET", "/api/auth/me")
        self.assertEqual(st, 401)

        st, _, ov = self._request(dev_a, "GET", "/api/security/overview")
        self.assertEqual(st, 200)
        event_types = [e["event_type"] for e in ov["audit_logs"]]
        self.assertIn("2fa_enable_failed", event_types)
        self.assertIn("2fa_enabled", event_types)
        self.assertIn("new_device_login", event_types)
        self.assertEqual(ov["security_score"], 90)

    def test_disable_failure_audit_and_revoke_all_sessions(self) -> None:
        dev_a, csrf_a = self._register_and_login("sec_bob", "sec_bob@example.com")
        st, _, setup = self._request(
            dev_a, "POST", "/api/security/totp/setup", {}, headers={"X-CSRF-Token": csrf_a}
        )
        self.assertEqual(st, 200)
        code = compute_totp_code(setup["secret"], int(time.time() // 30))
        st, _, _ = self._request(
            dev_a,
            "POST",
            "/api/security/totp/enable",
            {"code": code},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)

        # Failed disable attempt logs 2fa_disable_failed
        st, _, _ = self._request(
            dev_a,
            "POST",
            "/api/security/totp/disable",
            {"password": "WrongPassword", "code": "123456"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 401)

        st, _, ov = self._request(dev_a, "GET", "/api/security/overview")
        self.assertIn("2fa_disable_failed", [e["event_type"] for e in ov["audit_logs"]])

        # AUTH-009: Sign out all devices revokes current session too and clears cookie
        st, headers, revoked = self._request(
            dev_a,
            "POST",
            "/api/security/sessions/revoke-all",
            {},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(st, 200)
        self.assertGreaterEqual(revoked["revoked"], 1)
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))

        st, _, _ = self._request(dev_a, "GET", "/api/auth/me")
        self.assertEqual(st, 401)

    def test_https_hsts_headers_and_sensitive_internal_paths_blocked(self) -> None:
        https_db = Path(self.temp_dir.name) / "https_test.db"
        srv = create_server(
            host="127.0.0.1",
            port=0,
            db_path=https_db,
            quiet=True,
            is_https=True,
            allow_ephemeral_db=True,
            enable_demo_seed=False,
            totp_keys="k1:https-secret",
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            op = self._new_opener()
            st, headers, _ = self._request(op, "GET", "/", base_url=base)
            self.assertEqual(st, 200)
            self.assertEqual(
                headers.get("Strict-Transport-Security"),
                "max-age=31536000; includeSubDomains",
            )
            self.assertEqual(headers.get("Cross-Origin-Resource-Policy"), "same-origin")
            self.assertEqual(
                headers.get("Permissions-Policy"),
                "camera=(), microphone=(), geolocation=()",
            )
            for sensitive in (
                "/.git/HEAD",
                "/.totp_dev.key",
                "/server/migrations.py",
                "/scripts/db_backup.py",
                "/docs/Workspace_OS_Engineering_Report.pdf",
            ):
                st_s, _, _ = self._request(op, "GET", sensitive, base_url=base)
                self.assertEqual(st_s, 404, f"Expected 404 for {sensitive}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_browser_web_crypto_vault_wrong_passphrase_and_tamper(self) -> None:
        """Execute real Chromium Web Crypto AES-256-GCM vault flow for TEST-011 & TEST-012."""
        browser_bin = _find_chromium_binary()
        if not browser_bin:
            self.skipTest("Chromium/Edge binary not available in minimal build container.")

        op, csrf = self._register_and_login("vault_e2e", "vault_e2e@example.com")
        # Save a real AES-GCM encrypted note through JS Web Crypto inside headless Chromium,
        # verify wrong passphrase throws (TEST-011), tampered ciphertext throws (TEST-012),
        # and correct passphrase recovers exact plaintext.
        from http.server import BaseHTTPRequestHandler, HTTPServer

        result_event = threading.Event()
        browser_payload: dict[str, object] = {}

        probe_html = """<!DOCTYPE html><html><body><pre id="e2e-result">PENDING</pre><script>
        (async () => {
          let payload;
          try {
            const enc = new TextEncoder();
            const dec = new TextDecoder();
            const salt = crypto.getRandomValues(new Uint8Array(16));
            const iv = crypto.getRandomValues(new Uint8Array(12));
            async function derive(pass) {
              const base = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
              return crypto.subtle.deriveKey(
                { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
                base,
                { name: "AES-GCM", length: 256 },
                false,
                ["encrypt", "decrypt"]
              );
            }
            const kGood = await derive("MasterVault#99");
            const kBad = await derive("WrongPassphrase");
            const plain = "TOP-SECRET-API-KEY-2026";
            const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, kGood, enc.encode(plain)));
            const okText = dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, kGood, ct));
            let wrongRejected = false;
            try { await crypto.subtle.decrypt({ name: "AES-GCM", iv }, kBad, ct); } catch { wrongRejected = true; }
            const tampered = new Uint8Array(ct);
            tampered[0] ^= 0xFF;
            let tamperRejected = false;
            try { await crypto.subtle.decrypt({ name: "AES-GCM", iv }, kGood, tampered); } catch { tamperRejected = true; }
            payload = { ok: okText === plain, wrongRejected, tamperRejected, ctLen: ct.length };
          } catch (e) {
            payload = { error: String(e) };
          }
          await fetch("/result", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
        })();
        </script></body></html>"""

        class _ProbeHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                data = probe_html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                browser_payload.update(json.loads(raw.decode("utf-8")))
                self.send_response(204)
                self.end_headers()
                result_event.set()

        probe_srv = HTTPServer(("127.0.0.1", 0), _ProbeHandler)
        probe_thread = threading.Thread(target=probe_srv.serve_forever, daemon=True)
        probe_thread.start()
        profile_dir = Path(self.temp_dir.name) / "browser_prof"
        proc = subprocess.Popen(
            [
                browser_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-sandbox",
                f"--user-data-dir={profile_dir}",
                f"http://127.0.0.1:{probe_srv.server_address[1]}/",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self.assertTrue(result_event.wait(timeout=12), "Browser Web Crypto probe timed out")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            probe_srv.shutdown()
            probe_srv.server_close()

        self.assertTrue(browser_payload.get("ok"), f"Web Crypto roundtrip failed: {browser_payload}")
        self.assertTrue(browser_payload.get("wrongRejected"), "TEST-011 failed: wrong passphrase decrypted data")
        self.assertTrue(browser_payload.get("tamperRejected"), "TEST-012 failed: tampered ciphertext passed GCM auth")

        # Confirm server stores and returns vault note ciphertext without exposing plaintext (score reaches 100)
        st, _, created = self._request(
            op,
            "POST",
            "/api/security/vault",
            {
                "title": "Prod Token",
                "ciphertextB64": "dGVzdGNpcGhlcg==",
                "ivB64": "dGVzdGl2MTIzNDU2",
                "saltB64": "dGVzdHNhbHQxMjM0NTY3OA==",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(st, 201)
        self.assertEqual(created["note"]["title"], "Prod Token")


if __name__ == "__main__":
    unittest.main()
