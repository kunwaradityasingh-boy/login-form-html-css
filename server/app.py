"""Production-hardened HTTP server for static assets and Auth REST API."""

from __future__ import annotations

import hmac
import json
import mimetypes
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from . import config
from .db import Database
from .security import (
    validate_email,
    validate_login_identifier,
    validate_password_strength,
    validate_username,
    verify_password,
)

MAX_JSON_BODY_BYTES = 16 * 1024
SESSION_COOKIE_NAME = "auth_session"
PUBLIC_PREFIXES = ("css/", "js/", "assets/")
PUBLIC_FILES = {"index.html"}

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class AuthRequestHandler(BaseHTTPRequestHandler):
    """Handles static asset delivery and JSON authentication endpoints."""

    server_version = "AuthApp/2.0"

    @property
    def db(self) -> Database:
        return self.server.db  # type: ignore[attr-defined]

    @property
    def static_root(self) -> Path:
        return self.server.static_root  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if config.IS_HTTPS:
            self.send_header(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )

    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        cookies: list[str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        for cookie_header in cookies or []:
            self.send_header("Set-Cookie", cookie_header)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, object] | None:
        content_length_raw = self.headers.get("Content-Length", "0")
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
            return None

        if content_length < 0 or content_length > MAX_JSON_BODY_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "Request body too large."},
            )
            return None

        raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload."})
            return None

        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON object expected."})
            return None
        return parsed

    def _get_session_cookie(self) -> str:
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return ""
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else ""

    def _build_session_cookie(self, value: str, max_age: int | None) -> str:
        parts = [f"{SESSION_COOKIE_NAME}={value}", "Path=/", "HttpOnly", "SameSite=Lax"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if config.IS_HTTPS:
            parts.append("Secure")
        return "; ".join(parts)

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _serve_static(self, raw_path: str) -> None:
        rel_path = "index.html" if raw_path in ("", "/") else raw_path.lstrip("/")
        if rel_path not in PUBLIC_FILES and not rel_path.startswith(PUBLIC_PREFIXES):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return

        target = (self.static_root / rel_path).resolve()
        try:
            target.relative_to(self.static_root.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden."})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found."})
            return

        content_type, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", content_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path == "/api/auth/me":
            self._handle_me()
            return
        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        routes = {
            "/api/auth/register": self._handle_register,
            "/api/auth/login": self._handle_login,
            "/api/auth/logout": self._handle_logout,
            "/api/auth/forgot-password": self._handle_forgot_password,
            "/api/auth/reset-password": self._handle_reset_password,
        }
        handler = routes.get(path)
        if not handler:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            return
        handler()

    def _handle_register(self) -> None:
        body = self._read_json_body()
        if body is None:
            return

        username = str(body.get("username", ""))
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        terms = bool(body.get("terms", False))

        errors: dict[str, str] = {}
        if err := validate_username(username):
            errors["username"] = err
        if err := validate_email(email):
            errors["email"] = err
        if err := validate_password_strength(password):
            errors["password"] = err
        if not terms:
            errors["terms"] = "You must agree to continue."

        if errors:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Please fix the highlighted fields.", "fields": errors},
            )
            return

        user_id = self.db.create_user(username, email, password)
        if user_id is None:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "error": "Could not create account with those details. Please try a different username or email."
                },
            )
            return

        self._send_json(
            HTTPStatus.CREATED,
            {
                "message": "Account created securely! You can now sign in.",
                "user": {
                    "id": user_id,
                    "username": username.strip(),
                    "email": email.strip().lower(),
                },
            },
        )

    def _handle_login(self) -> None:
        body = self._read_json_body()
        if body is None:
            return

        identifier = str(body.get("identifier", ""))
        password = str(body.get("password", ""))
        remember_me = bool(body.get("rememberMe", False))

        if err := validate_login_identifier(identifier):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": err, "fields": {"identifier": err}},
            )
            return
        if not password or len(password) < 6 or len(password) > 128:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Password must be between 6 and 128 characters.",
                    "fields": {"password": "Password must be at least 6 characters."},
                },
            )
            return

        attempt_key = f"{self._client_ip()}:{identifier.strip().lower()}"
        lock_remaining = self.db.get_lockout_remaining(attempt_key)
        if lock_remaining > 0:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": f"Too many failed attempts. Try again in {lock_remaining}s.",
                    "retryAfterSeconds": lock_remaining,
                },
            )
            return

        user = self.db.find_user_by_identifier(identifier)
        is_valid = bool(
            user
            and verify_password(
                password, str(user["password_salt"]), str(user["password_hash"])
            )
        )

        if not is_valid:
            triggered_lock = self.db.record_failed_login(attempt_key)
            if triggered_lock > 0:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Too many failed attempts. Try again in {triggered_lock}s.",
                        "retryAfterSeconds": triggered_lock,
                    },
                )
                return
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Invalid username/email or password."},
            )
            return

        self.db.clear_failed_logins(attempt_key)
        session = self.db.create_session(int(user["id"]), remember_me)

        max_age = int(session["ttl_seconds"]) if remember_me else None
        cookie = self._build_session_cookie(str(session["session_token"]), max_age)

        self._send_json(
            HTTPStatus.OK,
            {
                "message": "Login successful!",
                "csrfToken": session["csrf_token"],
                "session": {
                    "expiresAt": int(session["expires_at"]) * 1000,
                    "remember": remember_me,
                },
                "user": {
                    "id": int(user["id"]),
                    "username": str(user["username"]),
                    "email": str(user["email"]),
                },
            },
            cookies=[cookie],
        )

    def _handle_me(self) -> None:
        raw_token = self._get_session_cookie()
        session = self.db.get_session(raw_token)
        if not session:
            expired_cookie = self._build_session_cookie("", 0)
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Not authenticated."},
                cookies=[expired_cookie] if raw_token else None,
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "csrfToken": str(session["csrf_token"]),
                "session": {
                    "expiresAt": int(session["expires_at"]) * 1000,
                    "remember": bool(session["remember_me"]),
                },
                "user": {
                    "id": int(session["user_id"]),
                    "username": str(session["username"]),
                    "email": str(session["email"]),
                },
            },
        )

    def _handle_logout(self) -> None:
        raw_token = self._get_session_cookie()
        session = self.db.get_session(raw_token)
        if session:
            provided_csrf = self.headers.get("X-CSRF-Token", "")
            expected_csrf = str(session["csrf_token"])
            if not hmac.compare_digest(provided_csrf, expected_csrf):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Invalid CSRF token."},
                )
                return
            self.db.delete_session(raw_token)

        clear_cookie = self._build_session_cookie("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"message": "You have been signed out."},
            cookies=[clear_cookie],
        )

    def _handle_forgot_password(self) -> None:
        body = self._read_json_body()
        if body is None:
            return

        email = str(body.get("email", ""))
        if err := validate_email(email):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": err, "fields": {"email": err}},
            )
            return

        raw_token = self.db.create_password_reset(email)
        if raw_token and not getattr(self.server, "quiet", False):
            print(
                f"\n[DEV RESET LINK] http://{config.HOST}:{config.PORT}/?reset_token={raw_token}\n"
            )

        self._send_json(
            HTTPStatus.OK,
            {
                "message": (
                    f"If an account exists for {email.strip()}, "
                    "password reset instructions have been sent (check server console in local dev)."
                )
            },
        )

    def _handle_reset_password(self) -> None:
        body = self._read_json_body()
        if body is None:
            return

        token = str(body.get("token", "")).strip()
        new_password = str(body.get("password", ""))

        if not token:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"error": "Reset token is required."}
            )
            return
        if err := validate_password_strength(new_password):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": err, "fields": {"password": err}},
            )
            return

        if not self.db.consume_password_reset(token, new_password):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Reset link is invalid or has expired."},
            )
            return

        clear_cookie = self._build_session_cookie("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"message": "Password updated! Please sign in with your new password."},
            cookies=[clear_cookie],
        )


def create_server(
    host: str = config.HOST,
    port: int = config.PORT,
    db_path: Path | None = None,
    static_root: Path | None = None,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create and configure the multi-threaded Auth HTTP server."""
    httpd = ThreadingHTTPServer((host, port), AuthRequestHandler)
    httpd.db = Database(db_path)  # type: ignore[attr-defined]
    httpd.static_root = static_root or config.BASE_DIR  # type: ignore[attr-defined]
    httpd.quiet = quiet  # type: ignore[attr-defined]
    return httpd
