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

    def test_qr_matrix_decodes_roundtrip_iso18004(self) -> None:
        """Independently verify format strips, BCH(15,5), mask, RS parity, and Byte-mode decode."""
        from server.qrcode_svg import _ALIGNMENT_POSITIONS, _VERSION_SPEC_M, _rs_encode

        def read_format_strips(mat: list[list[int]]) -> tuple[int, int]:
            n = len(mat)
            tl_coords = [
                (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
                (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
            ]
            br_coords = [
                (n - 1, 8), (n - 2, 8), (n - 3, 8), (n - 4, 8), (n - 5, 8), (n - 6, 8), (n - 7, 8),
                (8, n - 8), (8, n - 7), (8, n - 6), (8, n - 5), (8, n - 4), (8, n - 3), (8, n - 2), (8, n - 1),
            ]
            f1 = 0
            for r, c in tl_coords:
                f1 = (f1 << 1) | mat[r][c]
            f2 = 0
            for r, c in br_coords:
                f2 = (f2 << 1) | mat[r][c]
            return f1, f2

        mask_fns = (
            lambda r, c: (r + c) % 2 == 0,
            lambda r, c: r % 2 == 0,
            lambda r, c: c % 3 == 0,
            lambda r, c: (r + c) % 3 == 0,
            lambda r, c: (r // 2 + c // 3) % 2 == 0,
            lambda r, c: ((r * c) % 2 + (r * c) % 3) == 0,
            lambda r, c: (((r * c) % 2 + (r * c) % 3) % 2) == 0,
            lambda r, c: (((r + c) % 2 + (r * c) % 3) % 2) == 0,
        )

        samples = [
            "HELLO WORLD",
            "otpauth://totp/FinTrack:kunwar%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FinTrack&algorithm=SHA1&digits=6&period=30",
            "otpauth://totp/WorkspaceOS:very.long.enterprise.account%40subdomain.example.org?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=WorkspaceOS&algorithm=SHA1&digits=6&period=30",
        ]
        for text in samples:
            mat = generate_qr_matrix(text)
            n = len(mat)
            version = (n - 17) // 4
            f1, f2 = read_format_strips(mat)
            self.assertEqual(f1, f2, f"Format strips disagree for v{version}")
            unmasked_fmt = f1 ^ 0b101010000010010
            # Verify BCH(15,5) generator 0b10100110111 gives zero remainder
            rem = unmasked_fmt
            for shift in range(14, 9, -1):
                if (rem >> shift) & 1:
                    rem ^= 0b10100110111 << (shift - 10)
            self.assertEqual(rem, 0, f"Invalid format BCH parity for v{version}")

            fmt_data = unmasked_fmt >> 10
            ec_bits = (fmt_data >> 3) & 0b11
            mask_id = fmt_data & 0b111
            self.assertEqual(ec_bits, 0b00)  # Level M

            # Build reserved map independently
            reserved = [[False] * n for _ in range(n)]
            for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
                for dr in range(-1, 8):
                    for dc in range(-1, 8):
                        if 0 <= r0 + dr < n and 0 <= c0 + dc < n:
                            reserved[r0 + dr][c0 + dc] = True
            for cr in _ALIGNMENT_POSITIONS[version]:
                for cc in _ALIGNMENT_POSITIONS[version]:
                    if any(reserved[cr + dr][cc + dc] for dr in range(-2, 3) for dc in range(-2, 3)):
                        continue
                    for dr in range(-2, 3):
                        for dc in range(-2, 3):
                            reserved[cr + dr][cc + dc] = True
            for idx in range(8, n - 8):
                reserved[6][idx] = True
                reserved[idx][6] = True
            reserved[4 * version + 9][8] = True
            for i in range(9):
                reserved[8][i] = True
                reserved[i][8] = True
            for i in range(8):
                reserved[8][n - 1 - i] = True
                reserved[n - 1 - i][8] = True
            if version >= 7:
                for r in range(6):
                    for c in range(n - 11, n - 8):
                        reserved[r][c] = True
                        reserved[c][r] = True

            # Extract bit stream in zig-zag order
            bits: list[int] = []
            col = n - 1
            upward = True
            while col > 0:
                if col == 6:
                    col -= 1
                rows = range(n - 1, -1, -1) if upward else range(n)
                for r in rows:
                    for dc in (0, -1):
                        c = col + dc
                        if not reserved[r][c]:
                            bits.append(mat[r][c] ^ (1 if mask_fns[mask_id](r, c) else 0))
                col -= 2
                upward = not upward

            total_cw, ec_cw, g1_b, g1_d, g2_b, g2_d = _VERSION_SPEC_M[version]
            stream_cw = [
                sum((bits[i * 8 + b] << (7 - b)) for b in range(8))
                for i in range(total_cw)
            ]

            # De-interleave blocks & verify RS ECC matches recomputed parity
            block_sizes = [g1_d] * g1_b + [g2_d] * g2_b
            blocks = [[] for _ in block_sizes]
            pos = 0
            for col_i in range(max(block_sizes)):
                for b_idx, sz in enumerate(block_sizes):
                    if col_i < sz:
                        blocks[b_idx].append(stream_cw[pos])
                        pos += 1
            for col_i in range(ec_cw):
                for b_idx in range(len(block_sizes)):
                    expected_ec = _rs_encode(blocks[b_idx], ec_cw)[col_i]
                    self.assertEqual(stream_cw[pos], expected_ec)
                    pos += 1

            data_bits: list[int] = []
            for blk in blocks:
                for byte_val in blk:
                    for shift in range(7, -1, -1):
                        data_bits.append((byte_val >> shift) & 1)

            mode = sum((data_bits[i] << (3 - i)) for i in range(4))
            self.assertEqual(mode, 0b0100)  # Byte mode
            len_bits = 8 if version <= 9 else 16
            byte_len = sum((data_bits[4 + i] << (len_bits - 1 - i)) for i in range(len_bits))
            start = 4 + len_bits
            decoded_bytes = bytes(
                sum((data_bits[start + j * 8 + b] << (7 - b)) for b in range(8))
                for j in range(byte_len)
            )
            self.assertEqual(decoded_bytes.decode("utf-8"), text)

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

        db = Database(db_path=self.db_path, is_production=False)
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
