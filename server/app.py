"""Production-hardened HTTP server for static assets and Auth REST API."""

from __future__ import annotations

import hmac
import json
import mimetypes
import re
import secrets
import time
from datetime import date
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from . import config
from .automation import build_goal_completed_task, build_paid_bill_task
from .db import Database
from .finance import (
    CATEGORIES,
    TX_TYPES,
    build_transactions_csv,
    parse_amount_to_paise,
    parse_budget_to_paise,
    parse_transactions_csv,
    validate_month,
    validate_tx_date,
)
from .mailer import (
    is_smtp_configured,
    send_password_reset_email,
    send_setup_otp_email,
    send_verification_email,
)
from .qrcode_svg import generate_qr_matrix
from .security import (
    RateLimiter,
    build_otpauth_uri,
    compute_totp_code,
    generate_recovery_codes,
    generate_totp_secret,
    sanitize_user_agent,
    validate_email,
    validate_login_identifier,
    validate_password_strength,
    validate_username,
    verify_password,
    verify_totp_code,
)
from .tasks import (
    TASK_PRIORITIES,
    TASK_STATUSES,
    TASK_TYPES,
    validate_task_payload,
)

MAX_JSON_BODY_BYTES = 16 * 1024
MAX_CSV_BODY_BYTES = 72 * 1024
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

    @property
    def rate_limiter(self) -> RateLimiter:
        return self.server.rate_limiter  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: object) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _request_id(self) -> str:
        rid = getattr(self, "_cached_request_id", None)
        if rid is not None:
            return rid
        raw = self.headers.get("X-Request-Id", "").strip()
        rid = raw if re.fullmatch(r"[a-zA-Z0-9_-]{8,48}", raw) else secrets.token_hex(8)
        self._cached_request_id = rid
        return rid

    def _send_security_headers(self) -> None:
        self.send_header("X-Request-Id", self._request_id())
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if getattr(self.server, "is_https", config.IS_HTTPS):
            self.send_header(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )

    def _drain_small_unread_body(self) -> None:
        if getattr(self, "_body_consumed", False):
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return
        if 0 < content_length <= MAX_JSON_BODY_BYTES:
            try:
                self.rfile.read(content_length)
            except Exception:
                pass
            self._body_consumed = True

    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        cookies: list[str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if status >= 400 and status != HTTPStatus.REQUEST_ENTITY_TOO_LARGE:
            self._drain_small_unread_body()
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        for cookie_header in cookies or []:
            self.send_header("Set-Cookie", cookie_header)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _check_rate_limit(
        self, bucket: str, limit: int, window_seconds: int = 60, shared: bool = False
    ) -> bool:
        """Return True if request is allowed; sends 429 + Retry-After and returns False if blocked."""
        key = f"{self._client_ip()}:{bucket}"
        retry = (
            self.db.check_shared_rate_limit(key, limit, window_seconds)
            if shared
            else self.rate_limiter.check(key, limit, window_seconds)
        )
        if retry > 0:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": f"Rate limit exceeded. Try again in {retry}s.",
                    "retryAfterSeconds": retry,
                },
                extra_headers={"Retry-After": str(retry)},
            )
            return False
        return True

    def _verify_origin_and_content_type(self, require_json: bool = False) -> bool:
        """Defense-in-depth CSRF check on Origin header and Content-Type."""
        origin = self.headers.get("Origin", "").strip()
        host = self.headers.get("Host", "").strip()
        if origin and host:
            origin_netloc = urlparse(origin).netloc.lower()
            if origin_netloc != host.lower():
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Cross-origin request blocked."},
                )
                return False

        if require_json:
            ctype = self.headers.get("Content-Type", "").lower()
            if not ctype.startswith("application/json"):
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"error": "Content-Type must be application/json."},
                )
                return False
        return True

    def _read_json_body(
        self, max_bytes: int = MAX_JSON_BODY_BYTES
    ) -> dict[str, object] | None:
        content_length_raw = self.headers.get("Content-Length", "0")
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
            return None

        if content_length < 0 or content_length > max_bytes:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "Request body too large."},
            )
            return None

        raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
        self._body_consumed = True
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
        if getattr(self.server, "is_https", config.IS_HTTPS):
            parts.append("Secure")
        return "; ".join(parts)

    def _require_session(self, require_csrf: bool = False):
        """Authenticate HttpOnly session cookie and optionally verify CSRF token."""
        raw_token = self._get_session_cookie()
        session = self.db.get_session(raw_token)
        if not session:
            expired_cookie = self._build_session_cookie("", 0)
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Not authenticated."},
                cookies=[expired_cookie] if raw_token else None,
            )
            return None

        if require_csrf:
            provided_csrf = self.headers.get("X-CSRF-Token", "")
            expected_csrf = str(session["csrf_token"])
            if not hmac.compare_digest(provided_csrf, expected_csrf):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Invalid CSRF token."},
                )
                return None

        return session

    def _require_admin(self, require_csrf: bool = False):
        """Enforce admin role strictly server-side; reject regular users with 403."""
        session = self._require_session(require_csrf=require_csrf)
        if not session:
            return None
        if str(session["role"] or "user") != "admin":
            self.db.log_security_event(
                int(session["user_id"]),
                "unauthorized_admin_probe",
                self._client_ip(),
                f"Blocked non-admin access to {urlparse(self.path).path}",
            )
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Admin access required."})
            return None
        return session

    def _client_ip(self) -> str:
        if getattr(self.server, "is_https", False):
            forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if forwarded:
                return forwarded[:64]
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
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self) -> None:
        self.do_GET()

    def _safe_dispatch(self, fn) -> None:
        try:
            self._cached_request_id = None
            fn()
        except Exception as exc:
            req_id = self._request_id()
            if not getattr(self.server, "quiet", False):
                print(f"[req={req_id}] [INTERNAL ERROR] {type(exc).__name__}")
            try:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "Internal server error.", "requestId": req_id},
                )
            except Exception:
                pass

    def do_GET(self) -> None:
        self._safe_dispatch(self._dispatch_get)

    def _dispatch_get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/"):
            if not self._check_rate_limit("api_global", getattr(self.server, "global_rate_limit", 120)):
                return
        if path == "/api/health":
            if self.db.check_connectivity():
                self._send_json(HTTPStatus.OK, {"status": "ok"})
            else:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"status": "degraded"})
            return
        if path == "/api/auth/config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "demoEnabled": bool(self.db.enable_demo_seed),
                    "totpConfigured": bool(self.db.totp_cipher.is_configured),
                },
            )
            return
        if path == "/api/auth/me":
            self._handle_me()
            return
        if path == "/api/finance/summary":
            self._handle_finance_summary(parse_qs(parsed.query))
            return
        if path == "/api/finance/export.csv":
            self._handle_finance_export(parse_qs(parsed.query))
            return
        if path == "/api/tasks":
            self._handle_list_tasks(parse_qs(parsed.query))
            return
        if path == "/api/security/overview":
            self._handle_security_overview()
            return
        if path == "/api/admin/users":
            self._handle_admin_users()
            return
        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        self._safe_dispatch(self._dispatch_post)

    def _dispatch_post(self) -> None:
        path = urlparse(self.path).path
        if not self._verify_origin_and_content_type(require_json=True):
            return
        if not self._check_rate_limit("api_global", getattr(self.server, "global_rate_limit", 120)):
            return

        strict_paths = {
            "/api/auth/register",
            "/api/auth/forgot-password",
            "/api/auth/reset-password",
            "/api/auth/verify-2fa",
            "/api/auth/verify-email",
            "/api/auth/resend-verification",
            "/api/auth/delete-account",
            "/api/security/totp/setup",
            "/api/security/totp/enable",
            "/api/security/totp/disable",
            "/api/security/totp/email-otp",
        }
        if path in strict_paths:
            if not self._check_rate_limit(
                f"strict:{path}",
                getattr(self.server, "strict_rate_limit", 12),
                shared=True,
            ):
                return

        routes = {
            "/api/auth/register": self._handle_register,
            "/api/auth/login": self._handle_login,
            "/api/auth/verify-2fa": self._handle_verify_2fa,
            "/api/auth/verify-email": self._handle_verify_email,
            "/api/auth/resend-verification": self._handle_resend_verification,
            "/api/auth/delete-account": self._handle_delete_account,
            "/api/auth/logout": self._handle_logout,
            "/api/auth/forgot-password": self._handle_forgot_password,
            "/api/auth/reset-password": self._handle_reset_password,
            "/api/finance/transactions": self._handle_add_transaction,
            "/api/finance/import.csv": self._handle_import_csv,
            "/api/finance/goals": self._handle_create_goal,
            "/api/finance/bills": self._handle_create_bill,
            "/api/tasks": self._handle_create_task,
            "/api/security/totp/setup": self._handle_totp_setup,
            "/api/security/totp/email-otp": self._handle_totp_email_otp,
            "/api/security/totp/enable": self._handle_totp_enable,
            "/api/security/totp/disable": self._handle_totp_disable,
            "/api/security/sessions/revoke-others": self._handle_revoke_other_sessions,
            "/api/security/sessions/revoke-all": self._handle_revoke_all_sessions,
            "/api/security/vault": self._handle_create_vault_note,
        }
        handler = routes.get(path)
        if handler:
            handler()
            return

        if path.startswith("/api/finance/goals/") and path.endswith("/contribute"):
            raw_id = path[len("/api/finance/goals/") : -len("/contribute")].strip("/")
            self._handle_contribute_goal(raw_id)
            return

        if path.startswith("/api/finance/bills/") and path.endswith("/log"):
            raw_id = path[len("/api/finance/bills/") : -len("/log")].strip("/")
            self._handle_log_bill(raw_id)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_PUT(self) -> None:
        self._safe_dispatch(self._dispatch_put)

    def _dispatch_put(self) -> None:
        if not self._verify_origin_and_content_type(require_json=True):
            return
        if not self._check_rate_limit("api_global", getattr(self.server, "global_rate_limit", 120)):
            return
        path = urlparse(self.path).path
        if path == "/api/finance/budget":
            self._handle_set_budget()
            return
        tx_prefix = "/api/finance/transactions/"
        if path.startswith(tx_prefix):
            raw_id = path[len(tx_prefix) :].strip("/")
            self._handle_update_transaction(raw_id)
            return
        task_prefix = "/api/tasks/"
        if path.startswith(task_prefix):
            raw_id = path[len(task_prefix) :].strip("/")
            self._handle_update_task(raw_id)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_PATCH(self) -> None:
        self._safe_dispatch(self._dispatch_patch)

    def _dispatch_patch(self) -> None:
        if not self._verify_origin_and_content_type(require_json=True):
            return
        if not self._check_rate_limit("api_global", getattr(self.server, "global_rate_limit", 120)):
            return
        path = urlparse(self.path).path
        if path.startswith("/api/tasks/") and path.endswith("/status"):
            raw_id = path[len("/api/tasks/") : -len("/status")].strip("/")
            self._handle_patch_task_status(raw_id)
            return
        if path.startswith("/api/admin/users/") and path.endswith("/role"):
            raw_id = path[len("/api/admin/users/") : -len("/role")].strip("/")
            self._handle_admin_update_role(raw_id)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_DELETE(self) -> None:
        self._safe_dispatch(self._dispatch_delete)

    def _dispatch_delete(self) -> None:
        if not self._verify_origin_and_content_type(require_json=False):
            return
        if not self._check_rate_limit("api_global", getattr(self.server, "global_rate_limit", 120)):
            return
        path = urlparse(self.path).path
        tx_prefix = "/api/finance/transactions/"
        if path.startswith(tx_prefix):
            raw_id = path[len(tx_prefix) :].strip("/")
            self._handle_delete_transaction(raw_id)
            return
        goal_prefix = "/api/finance/goals/"
        if path.startswith(goal_prefix):
            raw_id = path[len(goal_prefix) :].strip("/")
            self._handle_delete_goal(raw_id)
            return
        bill_prefix = "/api/finance/bills/"
        if path.startswith(bill_prefix):
            raw_id = path[len(bill_prefix) :].strip("/")
            self._handle_delete_bill(raw_id)
            return
        task_prefix = "/api/tasks/"
        if path.startswith(task_prefix):
            raw_id = path[len(task_prefix) :].strip("/")
            self._handle_delete_task(raw_id)
            return
        sess_prefix = "/api/security/sessions/"
        if path.startswith(sess_prefix):
            raw_sid = path[len(sess_prefix) :].strip("/")
            self._handle_revoke_session(raw_sid)
            return
        vault_prefix = "/api/security/vault/"
        if path.startswith(vault_prefix):
            raw_id = path[len(vault_prefix) :].strip("/")
            self._handle_delete_vault_note(raw_id)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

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

        verify_token = self.db.create_email_verification_token(user_id)
        verify_url = f"{self._public_base_url()}/?verify_token={verify_token}"
        send_verification_email(
            email.strip().lower(),
            verify_url,
            quiet=bool(getattr(self.server, "quiet", False)),
        )

        self._send_json(
            HTTPStatus.CREATED,
            {
                "message": "Account created securely! You can now sign in.",
                "user": {
                    "id": user_id,
                    "username": username.strip(),
                    "email": email.strip().lower(),
                    "emailVerified": False,
                },
            },
        )

    def _handle_login(self) -> None:
        login_spray_limit = max(25, getattr(self.server, "strict_rate_limit", 12) * 3)
        if not self._check_rate_limit("strict:/api/auth/login", login_spray_limit, shared=True):
            return
        body = self._read_json_body()
        if body is None:
            return

        identifier = str(body.get("identifier", ""))
        password = str(body.get("password", ""))
        remember_me = bool(body.get("rememberMe", False))

        if "terms" in body and body.get("terms") is not True:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Please accept the Terms & Conditions to sign in.",
                    "fields": {"terms": "You must accept the Terms & Conditions to sign in."},
                },
            )
            return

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
            if user:
                self.db.log_security_event(
                    int(user["id"]),
                    "login_failed",
                    self._client_ip(),
                    "Failed password attempt",
                )
            triggered_lock = self.db.record_failed_login(attempt_key)
            if triggered_lock > 0:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Too many failed attempts. Try again in {triggered_lock}s.",
                        "retryAfterSeconds": triggered_lock,
                    },
                    extra_headers={"Retry-After": str(triggered_lock)},
                )
                return
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Invalid username/email or password."},
            )
            return

        self.db.clear_failed_logins(attempt_key)

        if int(user["totp_enabled"] or 0) == 1:
            challenge_token = self.db.create_mfa_challenge(int(user["id"]), remember_me)
            self.db.log_security_event(
                int(user["id"]),
                "mfa_challenge",
                self._client_ip(),
                "Password verified; 2FA verification required",
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "mfaRequired": True,
                    "challengeToken": challenge_token,
                    "message": "Enter your 6-digit authenticator or backup recovery code.",
                },
            )
            return

        self._issue_authenticated_session(user, remember_me, event_type="login_success")

    def _issue_authenticated_session(
        self, user, remember_me: bool, event_type: str = "login_success"
    ) -> None:
        user_id = int(user["id"]) if "id" in user.keys() else int(user["user_id"])
        ip = self._client_ip()
        ua = sanitize_user_agent(self.headers.get("User-Agent", ""))
        is_new_device = self.db.is_new_client_device(user_id, ip, ua)
        session = self.db.create_session(
            user_id, remember_me, ip_address=ip, user_agent=ua
        )
        self.db.log_security_event(
            user_id,
            event_type,
            ip,
            f"Signed in ({'Persistent' if remember_me else 'Tab Session'}) [{ua[:80]}]",
        )
        if is_new_device:
            self.db.log_security_event(
                user_id,
                "new_device_login",
                ip,
                f"New device or IP login detected [{ua[:100]}]",
            )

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
                    "id": user_id,
                    "username": str(user["username"]),
                    "email": str(user["email"]),
                    "role": str(user["role"] or "user"),
                    "isAdmin": str(user["role"] or "user") == "admin",
                    "emailVerified": bool(int(user["email_verified"] or 0)),
                    "totpEnabled": bool(int(user["totp_enabled"] or 0)),
                },
            },
            cookies=[cookie],
        )

    def _handle_verify_2fa(self) -> None:
        body = self._read_json_body()
        if body is None:
            return

        challenge_token = str(body.get("challengeToken", "")).strip()
        code = str(body.get("code", "")).strip()
        if not challenge_token or not code:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Challenge token and verification code are required."},
            )
            return

        challenge = self.db.peek_mfa_challenge(challenge_token)
        if not challenge:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "2FA challenge expired or invalid. Please sign in again."},
            )
            return

        user_id = int(challenge["user_id"])
        guard_key = f"mfa:{self._client_ip()}:{user_id}"
        if self.db.get_lockout_remaining(guard_key) > 0:
            self.db.delete_mfa_challenge(challenge_token)
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed 2FA attempts. Please login again later."},
            )
            return

        method = self.db.verify_second_factor(user_id, code)
        if not method:
            self.db.log_security_event(
                user_id, "mfa_failed", self._client_ip(), "Invalid 2FA code attempt"
            )
            locked = self.db.record_failed_login(guard_key)
            if locked > 0:
                self.db.delete_mfa_challenge(challenge_token)
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Invalid or already-used authenticator code."},
            )
            return

        self.db.clear_failed_logins(guard_key)
        self.db.delete_mfa_challenge(challenge_token)
        self._issue_authenticated_session(
            challenge,
            bool(int(challenge["remember_me"])),
            event_type=f"login_{method}",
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
                    "role": str(session["role"] or "user"),
                    "isAdmin": str(session["role"] or "user") == "admin",
                    "emailVerified": bool(int(session["email_verified"] or 0)),
                    "totpEnabled": bool(int(session["totp_enabled"] or 0)),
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
        if raw_token:
            reset_url = f"{self._public_base_url()}/?reset_token={raw_token}"
            send_password_reset_email(
                email.strip().lower(),
                reset_url,
                quiet=bool(getattr(self.server, "quiet", False)),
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

    def _handle_verify_email(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        token = str(body.get("token", "")).strip()
        if not token or not self.db.verify_email_token(token):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Verification link is invalid or has expired."},
            )
            return
        self._send_json(
            HTTPStatus.OK,
            {"verified": True, "message": "Email verified successfully!"},
        )

    def _handle_resend_verification(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if int(session["email_verified"] or 0) == 1:
            self._send_json(
                HTTPStatus.OK,
                {"verified": True, "message": "Your email is already verified."},
            )
            return
        raw_token = self.db.create_email_verification_token(int(session["user_id"]))
        verify_url = f"{self._public_base_url()}/?verify_token={raw_token}"
        sent = send_verification_email(
            str(session["email"]),
            verify_url,
            quiet=bool(getattr(self.server, "quiet", False)),
        )
        msg = (
            f"Verification link sent to {session['email']}."
            if sent
            else "Verification link prepared (SMTP not configured on server — check server logs locally)."
        )
        self._send_json(HTTPStatus.OK, {"sent": sent, "message": msg})

    def _handle_delete_account(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return
        password = str(body.get("password", ""))
        if not password:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Enter your current password to permanently delete your account."},
            )
            return
        outcome = self.db.delete_user_account(int(session["user_id"]), password)
        if outcome == "demo_protected":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Demo preview account cannot be deleted while demo mode is enabled."},
            )
            return
        if outcome == "invalid_password":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Incorrect password. Account was not deleted."},
            )
            return
        if outcome != "deleted":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Account not found."})
            return
        clear_cookie = self._build_session_cookie("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"deleted": True, "message": "Your account and personal records have been permanently deleted."},
            cookies=[clear_cookie],
        )

    # ---- FinTech Expense & Budget Endpoints ----

    def _resolve_month_param(self, query: dict[str, list[str]]) -> str | None:
        raw_month = (query.get("month") or [date.today().strftime("%Y-%m")])[0]
        month = validate_month(raw_month)
        if not month:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"error": "Invalid month format (expected YYYY-MM)."}
            )
            return None
        return month

    def _parse_pagination(
        self, query: dict[str, list[str]]
    ) -> tuple[int | None, int | None, bool]:
        raw_page = (query.get("page") or [""])[0].strip()
        raw_limit = (query.get("limit") or [""])[0].strip()
        page = None
        limit = None
        if raw_page:
            if not raw_page.isdigit() or int(raw_page) < 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid page parameter."})
                return None, None, False
            page = int(raw_page)
        if raw_limit:
            if not raw_limit.isdigit() or int(raw_limit) < 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid limit parameter."})
                return None, None, False
            limit = min(100, int(raw_limit))
        return page, limit, True

    def _handle_finance_summary(self, query: dict[str, list[str]]) -> None:
        session = self._require_session(require_csrf=False)
        if not session:
            return
        month = self._resolve_month_param(query)
        if not month:
            return

        tx_type = (query.get("type") or [""])[0].strip()
        if tx_type and tx_type not in TX_TYPES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid transaction type filter."})
            return

        category = (query.get("category") or [""])[0].strip()
        if category and category not in CATEGORIES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid category filter."})
            return

        page, limit, ok = self._parse_pagination(query)
        if not ok:
            return

        search_q = (query.get("q") or [""])[0][:80]
        summary = self.db.get_finance_summary(
            int(session["user_id"]),
            month,
            tx_type_filter=tx_type,
            category_filter=category,
            search_query=search_q,
            page=page,
            limit=limit,
        )
        self._send_json(HTTPStatus.OK, summary)

    def _handle_finance_export(self, query: dict[str, list[str]]) -> None:
        session = self._require_session(require_csrf=False)
        if not session:
            return
        month = self._resolve_month_param(query)
        if not month:
            return

        rows = self.db.list_transactions_for_export(int(session["user_id"]), month)
        csv_bytes = build_transactions_csv(rows).encode("utf-8")
        self._auto_track_fintrack(
            session,
            "export_csv",
            f"Exported {len(rows)} transaction(s) to CSV for {month}",
        )

        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header(
            "Content-Disposition", f'attachment; filename="expenses-{month}.csv"'
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(csv_bytes)))
        self.end_headers()
        self.wfile.write(csv_bytes)

    def _parse_transaction_payload(
        self, body: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, str]]:
        tx_type = str(body.get("txType", "")).strip()
        amount_paise = parse_amount_to_paise(body.get("amount"))
        category = str(body.get("category", "")).strip()
        description = str(body.get("description", "")).strip()
        tx_date = validate_tx_date(str(body.get("txDate", "")))

        errors: dict[str, str] = {}
        if tx_type not in TX_TYPES:
            errors["txType"] = "Choose income or expense."
        if amount_paise is None:
            errors["amount"] = "Enter a valid positive amount."
        if category not in CATEGORIES:
            errors["category"] = "Select a valid category."
        if not description or len(description) > 120:
            errors["description"] = "Enter a description (1-120 characters)."
        if tx_date is None:
            errors["txDate"] = "Select a valid date."

        if errors:
            return None, errors
        return {
            "tx_type": tx_type,
            "amount_paise": int(amount_paise),
            "category": category,
            "description": description,
            "tx_date": str(tx_date),
        }, {}

    def _auto_track_fintrack(
        self,
        session,
        action: str,
        details: str,
        smart_task: dict[str, str] | None = None,
        budget_month: str | None = None,
    ) -> None:
        self.db.record_fintrack_automation(
            int(session["user_id"]),
            str(session["role"] or "user"),
            str(session["username"]),
            action,
            details,
            smart_task=smart_task,
            budget_month=budget_month,
        )

    def _handle_add_transaction(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        parsed, errors = self._parse_transaction_payload(body)
        if errors or parsed is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Please fix the highlighted fields.", "fields": errors},
            )
            return

        created = self.db.add_transaction(
            int(session["user_id"]),
            str(parsed["tx_type"]),
            int(parsed["amount_paise"]),
            str(parsed["category"]),
            str(parsed["description"]),
            str(parsed["tx_date"]),
        )
        amt_inr = int(parsed["amount_paise"]) / 100
        self._auto_track_fintrack(
            session,
            "tx_added",
            f"Added {parsed['tx_type']} INR {amt_inr:,.2f} ({parsed['category']}) — {parsed['description']}",
            budget_month=str(parsed["tx_date"])[:7] if parsed["tx_type"] == "expense" else None,
        )
        self._send_json(
            HTTPStatus.CREATED,
            {"message": "Transaction added.", "transaction": created},
        )

    def _handle_update_transaction(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid transaction ID."})
            return

        body = self._read_json_body()
        if body is None:
            return

        parsed, errors = self._parse_transaction_payload(body)
        if errors or parsed is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Please fix the highlighted fields.", "fields": errors},
            )
            return

        updated = self.db.update_transaction(
            int(session["user_id"]),
            int(raw_id),
            str(parsed["tx_type"]),
            int(parsed["amount_paise"]),
            str(parsed["category"]),
            str(parsed["description"]),
            str(parsed["tx_date"]),
        )
        if not updated:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Transaction not found."})
            return

        amt_inr = int(parsed["amount_paise"]) / 100
        self._auto_track_fintrack(
            session,
            "tx_updated",
            f"Updated {parsed['tx_type']} INR {amt_inr:,.2f} ({parsed['category']}) — {parsed['description']}",
            budget_month=str(parsed["tx_date"])[:7] if parsed["tx_type"] == "expense" else None,
        )
        self._send_json(
            HTTPStatus.OK,
            {"message": "Transaction updated.", "transaction": updated},
        )

    def _handle_import_csv(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body(max_bytes=MAX_CSV_BODY_BYTES)
        if body is None:
            return

        raw_csv = str(body.get("csvText", ""))
        items, err = parse_transactions_csv(raw_csv)
        if err:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": err})
            return

        count = self.db.bulk_add_transactions(int(session["user_id"]), items)
        self._auto_track_fintrack(
            session,
            "csv_imported",
            f"Imported {count} CSV transaction(s)",
        )
        self._send_json(
            HTTPStatus.CREATED,
            {"message": f"Imported {count} transactions.", "importedCount": count},
        )

    def _handle_create_goal(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        title = str(body.get("title", "")).strip()
        target_paise = parse_amount_to_paise(body.get("target"))
        saved_paise = parse_budget_to_paise(body.get("saved", "0"))

        if not title or len(title) > 80:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Goal title must be 1-80 characters."})
            return
        if target_paise is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Enter a valid positive target amount."})
            return
        if saved_paise is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Saved amount must be 0 or greater."})
            return

        goal = self.db.create_savings_goal(
            int(session["user_id"]), title, target_paise, saved_paise
        )
        self._auto_track_fintrack(
            session,
            "goal_created",
            f"Created savings goal '{title}' (Target INR {target_paise / 100:,.2f})",
        )
        self._send_json(
            HTTPStatus.CREATED, {"message": "Savings goal created.", "goal": goal}
        )

    def _handle_contribute_goal(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid goal ID."})
            return
        body = self._read_json_body()
        if body is None:
            return

        amount_paise = parse_amount_to_paise(body.get("amount"))
        if amount_paise is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Enter a positive contribution amount."})
            return

        updated = self.db.contribute_savings_goal(
            int(session["user_id"]), int(raw_id), amount_paise
        )
        if not updated:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Savings goal not found."})
            return
        smart_task = build_goal_completed_task(updated)
        self._auto_track_fintrack(
            session,
            "goal_contributed",
            f"Contributed INR {amount_paise / 100:,.2f} to '{updated['title']}'",
            smart_task=smart_task,
        )
        self._send_json(
            HTTPStatus.OK, {"message": "Goal updated!", "goal": updated}
        )

    def _handle_delete_goal(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid goal ID."})
            return
        if not self.db.delete_savings_goal(int(session["user_id"]), int(raw_id)):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Savings goal not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": "Savings goal deleted."})

    def _handle_create_bill(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        title = str(body.get("title", "")).strip()
        category = str(body.get("category", "")).strip()
        amount_paise = parse_amount_to_paise(body.get("amount"))
        try:
            due_day = int(str(body.get("dueDay", "")).strip())
        except ValueError:
            due_day = 0

        if not title or len(title) > 80:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Bill title must be 1-80 characters."})
            return
        if category not in CATEGORIES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Select a valid category."})
            return
        if amount_paise is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Enter a valid positive bill amount."})
            return
        if due_day < 1 or due_day > 31:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Due day must be between 1 and 31."})
            return

        bill = self.db.create_recurring_bill(
            int(session["user_id"]), title, category, amount_paise, due_day
        )
        self._auto_track_fintrack(
            session,
            "bill_created",
            f"Scheduled recurring bill '{title}' (INR {amount_paise / 100:,.2f}, Day {due_day})",
        )
        self._send_json(
            HTTPStatus.CREATED, {"message": "Recurring bill added.", "bill": bill}
        )

    def _handle_log_bill(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid bill ID."})
            return
        body = self._read_json_body()
        if body is None:
            return

        month = validate_month(str(body.get("month", ""))) or date.today().strftime("%Y-%m")
        result = self.db.log_recurring_bill(int(session["user_id"]), int(raw_id), month)
        if not result:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Recurring bill not found."})
            return
        already = bool(result["already_logged"])
        if not already:
            tx = result["transaction"]
            self._auto_track_fintrack(
                session,
                "bill_logged",
                f"Logged recurring bill '{tx['description']}' for {month} (INR {int(tx['amount_paise']) / 100:,.2f})",
                smart_task=build_paid_bill_task(tx, month),
                budget_month=month,
            )
        self._send_json(
            HTTPStatus.OK if already else HTTPStatus.CREATED,
            {
                "message": (
                    f"Bill already logged for {month}."
                    if already
                    else "Bill logged as expense."
                ),
                "alreadyLogged": already,
                "transaction": result["transaction"],
            },
        )

    def _handle_delete_bill(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid bill ID."})
            return
        if not self.db.delete_recurring_bill(int(session["user_id"]), int(raw_id)):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Recurring bill not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": "Recurring bill deleted."})

    def _handle_delete_transaction(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid transaction ID."})
            return

        deleted = self.db.delete_transaction(int(session["user_id"]), int(raw_id))
        if not deleted:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Transaction not found."})
            return
        self._auto_track_fintrack(
            session,
            "tx_deleted",
            f"Deleted transaction #{raw_id}",
        )
        self._send_json(HTTPStatus.OK, {"message": "Transaction deleted."})

    def _handle_set_budget(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        month = validate_month(str(body.get("month", "")))
        limit_paise = parse_budget_to_paise(body.get("limit"))
        if not month:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Valid month (YYYY-MM) required."})
            return
        if limit_paise is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Enter a valid non-negative budget."})
            return

        self.db.set_monthly_budget(int(session["user_id"]), month, limit_paise)
        self._auto_track_fintrack(
            session,
            "budget_set",
            f"Updated {month} budget limit to INR {limit_paise / 100:,.2f}",
            budget_month=month,
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "message": f"Budget updated for {month}.",
                "month": month,
                "budget_paise": limit_paise,
            },
        )

    # ---- TaskBoard (Mini-Jira) Endpoints ----

    def _handle_list_tasks(self, query: dict[str, list[str]]) -> None:
        session = self._require_session(require_csrf=False)
        if not session:
            return

        priority = (query.get("priority") or [""])[0].strip().lower()
        if priority and priority not in TASK_PRIORITIES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid priority filter."})
            return

        issue_type = (query.get("type") or [""])[0].strip().lower()
        if issue_type and issue_type not in TASK_TYPES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid issue type filter."})
            return

        page, limit, ok = self._parse_pagination(query)
        if not ok:
            return

        search_q = (query.get("q") or [""])[0][:80]
        overview = self.db.list_tasks_overview(
            int(session["user_id"]),
            priority_filter=priority,
            type_filter=issue_type,
            search_query=search_q,
            page=page,
            limit=limit,
        )
        self._send_json(HTTPStatus.OK, overview)

    def _handle_create_task(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        parsed, errors = validate_task_payload(body)
        if errors or parsed is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Please check task fields.", "fields": errors},
            )
            return

        created = self.db.create_task(
            int(session["user_id"]),
            str(parsed["title"]),
            str(parsed["description"]),
            str(parsed["status"]),
            str(parsed["priority"]),
            str(parsed["issue_type"]),
            str(parsed["due_date"]),
        )
        self._send_json(
            HTTPStatus.CREATED,
            {"message": "Task created.", "task": created},
        )

    def _handle_update_task(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid task ID."})
            return
        body = self._read_json_body()
        if body is None:
            return

        parsed, errors = validate_task_payload(body)
        if errors or parsed is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Please check task fields.", "fields": errors},
            )
            return

        updated = self.db.update_task(
            int(session["user_id"]),
            int(raw_id),
            str(parsed["title"]),
            str(parsed["description"]),
            str(parsed["status"]),
            str(parsed["priority"]),
            str(parsed["issue_type"]),
            str(parsed["due_date"]),
        )
        if not updated:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": "Task updated.", "task": updated})

    def _handle_patch_task_status(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid task ID."})
            return
        body = self._read_json_body()
        if body is None:
            return

        new_status = str(body.get("status", "")).strip().lower()
        if new_status not in TASK_STATUSES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid status."})
            return

        updated = self.db.update_task_status(
            int(session["user_id"]), int(raw_id), new_status
        )
        if not updated:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": "Task moved.", "task": updated})

    def _handle_delete_task(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid task ID."})
            return
        if not self.db.delete_task(int(session["user_id"]), int(raw_id)):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": "Task deleted."})

    # ---- Cybersecurity Center, 2FA TOTP & Encrypted Vault Endpoints ----

    def _handle_security_overview(self) -> None:
        session = self._require_session(require_csrf=False)
        if not session:
            return
        overview = self.db.get_security_overview(
            int(session["user_id"]), str(session["token_hash"])
        )
        overview["smtp_configured"] = is_smtp_configured()
        overview["is_ephemeral_db"] = bool(
            overview.get("db_backend") == "sqlite"
            and getattr(self.db, "is_production", False)
        )
        overview["session_ttl_seconds"] = config.SESSION_TTL_SECONDS
        if overview.get("is_admin"):
            overview["rate_limiting"] = {
                "active": True,
                "global_per_min": getattr(self.server, "global_rate_limit", 120),
                "strict_per_min": getattr(self.server, "strict_rate_limit", 12),
                "login_lockout_attempts": config.MAX_FAILED_ATTEMPTS,
            }
        self._send_json(HTTPStatus.OK, overview)

    def _handle_admin_users(self) -> None:
        session = self._require_admin(require_csrf=False)
        if not session:
            return
        self._send_json(HTTPStatus.OK, self.db.get_admin_overview())

    def _handle_admin_update_role(self, raw_id: str) -> None:
        if not self._check_rate_limit(
            "strict:/api/admin/role",
            getattr(self.server, "strict_rate_limit", 12),
            shared=True,
        ):
            return
        session = self._require_admin(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid user ID."})
            return
        body = self._read_json_body()
        if body is None:
            return
        new_role = str(body.get("role", "")).strip().lower()
        outcome = self.db.update_user_role(int(session["user_id"]), int(raw_id), new_role)
        if outcome == "invalid_role":
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Role must be 'admin' or 'user'."})
            return
        if outcome in ("self_protected", "demo_protected"):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Cannot modify role for your own active session or seeded demo admin."},
            )
            return
        if outcome == "not_found":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
            return
        self._send_json(HTTPStatus.OK, {"message": f"Updated user role to {new_role}.", "role": new_role})

    def _public_base_url(self) -> str:
        """Resolve public base URL from env config or validated Host header."""
        if config.PUBLIC_BASE_URL:
            return config.PUBLIC_BASE_URL
        raw_host = (self.headers.get("Host") or "").strip()
        if raw_host and re.fullmatch(r"[a-zA-Z0-9._:-]{1,120}", raw_host):
            scheme = "https" if getattr(self.server, "is_https", config.IS_HTTPS) else "http"
            return f"{scheme}://{raw_host}"
        return f"http://{config.HOST}:{config.PORT}"

    def _handle_totp_setup(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not self.db.totp_cipher.is_configured:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "2FA encryption key is not configured on this server."},
            )
            return
        secret = generate_totp_secret()
        account_email = str(session["email"])
        self.db.set_pending_totp_secret(int(session["user_id"]), secret)
        otpauth_uri = build_otpauth_uri(secret, account_email)

        base_url = self._public_base_url().rstrip("/")
        mobile_otp_url = f"{base_url}/?mode=mobile-otp#s={quote(secret)}&a={quote(account_email)}"
        if len(mobile_otp_url.encode("utf-8")) > 195:
            mobile_otp_url = f"{base_url}/?mode=mobile-otp#s={quote(secret)}"

        is_admin = str(session["role"] or "user") == "admin"
        self._send_json(
            HTTPStatus.OK,
            {
                "secret": secret,
                "otpauthUri": otpauth_uri,
                "qrMatrix": generate_qr_matrix(otpauth_uri),
                "mobileOtpUrl": mobile_otp_url,
                "mobileQrMatrix": generate_qr_matrix(mobile_otp_url),
                "emailOtpAvailable": is_smtp_configured(),
                "isAdmin": is_admin,
                "message": "Scan the QR code with your phone camera to open a live 6-digit code, or switch to Authenticator App QR.",
            },
        )

    def _handle_totp_email_otp(self) -> None:
        """Email the current 6-digit setup OTP to the signed-in user when SMTP is configured."""
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not self.db.totp_cipher.is_configured:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "2FA encryption key is not configured on this server."},
            )
            return

        user_id = int(session["user_id"])
        try:
            user = self.db.get_user_totp_state(user_id)
        except (ValueError, RuntimeError):
            self.db.clear_pending_totp_secret(user_id)
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Pending 2FA setup is invalid. Please generate a new QR code."},
            )
            return

        if not user or not user["totp_pending_secret"]:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Start 2FA setup first before requesting an email code."},
            )
            return

        pending_expires = int(user["totp_pending_expires_at"] or 0)
        if pending_expires and int(time.time()) > pending_expires:
            self.db.clear_pending_totp_secret(user_id)
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "2FA setup expired. Please generate a new QR code and try again."},
            )
            return

        if not is_smtp_configured():
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Email OTP delivery is not configured on this server. Scan the Phone Camera QR code above to get your 6-digit code directly on your mobile."
                },
            )
            return

        code = compute_totp_code(str(user["totp_pending_secret"]), int(time.time() // 30))
        to_email = str(session["email"])
        send_setup_otp_email(
            to_email,
            code,
            quiet=bool(getattr(self.server, "quiet", False)),
        )
        self.db.log_security_event(
            user_id, "2fa_email_otp_sent", self._client_ip(), f"Sent setup OTP to {to_email}"
        )
        self._send_json(
            HTTPStatus.OK,
            {"sent": True, "message": f"6-digit verification code sent to {to_email}."},
        )

    def _handle_totp_enable(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not self.db.totp_cipher.is_configured:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "2FA encryption key is not configured on this server."},
            )
            return
        body = self._read_json_body()
        if body is None:
            return

        code = str(body.get("code", "")).strip()
        user_id = int(session["user_id"])
        try:
            user = self.db.get_user_totp_state(user_id)
        except (ValueError, RuntimeError):
            self.db.clear_pending_totp_secret(user_id)
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Pending 2FA setup is invalid. Please generate a new QR code."},
            )
            return
        if not user or not user["totp_pending_secret"]:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Start 2FA setup first before enabling."},
            )
            return

        pending_expires = int(user["totp_pending_expires_at"] or 0)
        if pending_expires and int(time.time()) > pending_expires:
            self.db.clear_pending_totp_secret(user_id)
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "2FA setup expired. Please generate a new QR code and try again."},
            )
            return

        pending_secret = str(user["totp_pending_secret"])
        matched_step = verify_totp_code(pending_secret, code, last_used_step=-1)
        if matched_step is None:
            self.db.log_security_event(
                user_id,
                "2fa_enable_failed",
                self._client_ip(),
                "Invalid 6-digit code during 2FA activation",
            )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Invalid 6-digit authenticator code."},
            )
            return

        recovery_codes = generate_recovery_codes(6)
        self.db.enable_totp(user_id, pending_secret, matched_step, recovery_codes)
        revoked_others = self.db.revoke_other_sessions(user_id, str(session["token_hash"]))
        self.db.log_security_event(
            user_id,
            "2fa_enabled",
            self._client_ip(),
            f"Enabled TOTP 2FA (revoked {revoked_others} prior session(s))",
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "message": "2FA enabled! Save these backup recovery codes safely.",
                "recoveryCodes": recovery_codes,
                "revokedOtherSessions": revoked_others,
            },
        )

    def _handle_totp_disable(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        password = str(body.get("password", ""))
        code = str(body.get("code", "")).strip()
        user_id = int(session["user_id"])
        user = self.db.get_user_totp_state(user_id)
        if not user or int(user["totp_enabled"]) != 1:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "2FA is not enabled."})
            return

        if not verify_password(
            password, str(user["password_salt"]), str(user["password_hash"])
        ):
            self.db.log_security_event(
                user_id,
                "2fa_disable_failed",
                self._client_ip(),
                "Incorrect password during 2FA disable attempt",
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Current password is incorrect."},
            )
            return

        if not self.db.verify_second_factor(user_id, code):
            self.db.log_security_event(
                user_id,
                "2fa_disable_failed",
                self._client_ip(),
                "Invalid 2FA or recovery code during 2FA disable attempt",
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Valid 2FA or recovery code required to disable 2FA."},
            )
            return

        self.db.disable_totp(user_id)
        self.db.log_security_event(
            user_id, "2fa_disabled", self._client_ip(), "Disabled TOTP 2FA"
        )
        self._send_json(HTTPStatus.OK, {"message": "2FA has been disabled."})

    def _handle_revoke_session(self, raw_sid: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_sid or len(raw_sid) > 64:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid session ID."})
            return
        if raw_sid == str(session["session_id"]):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Use Sign Out to end your current session."},
            )
            return
        user_id = int(session["user_id"])
        if not self.db.revoke_session_by_id(user_id, raw_sid):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Session not found."})
            return
        self.db.log_security_event(
            user_id, "session_revoked", self._client_ip(), f"Revoked session {raw_sid[:8]}..."
        )
        self._send_json(HTTPStatus.OK, {"message": "Device session revoked."})

    def _handle_revoke_other_sessions(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        user_id = int(session["user_id"])
        revoked = self.db.revoke_other_sessions(user_id, str(session["token_hash"]))
        self.db.log_security_event(
            user_id,
            "sessions_revoked_others",
            self._client_ip(),
            f"Revoked {revoked} other active session(s)",
        )
        self._send_json(
            HTTPStatus.OK,
            {"message": f"Signed out of {revoked} other device(s).", "revoked": revoked},
        )

    def _handle_revoke_all_sessions(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        user_id = int(session["user_id"])
        revoked = self.db.revoke_all_sessions(user_id)
        self.db.log_security_event(
            user_id,
            "sessions_revoked_all",
            self._client_ip(),
            f"Signed out of all {revoked} active session(s)",
        )
        clear_cookie = self._build_session_cookie("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"message": f"Signed out of all {revoked} device(s).", "revoked": revoked},
            cookies=[clear_cookie],
        )

    def _handle_create_vault_note(self) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        body = self._read_json_body()
        if body is None:
            return

        title = str(body.get("title", "")).strip()
        ciphertext_b64 = str(body.get("ciphertextB64", "")).strip()
        iv_b64 = str(body.get("ivB64", "")).strip()
        salt_b64 = str(body.get("saltB64", "")).strip()

        if not title or len(title) > 80:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Note title must be 1-80 characters."})
            return
        if not ciphertext_b64 or not iv_b64 or not salt_b64 or len(ciphertext_b64) > 8192:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"error": "Encrypted payload is invalid or too large."}
            )
            return

        user_id = int(session["user_id"])
        note = self.db.create_vault_note(
            user_id, title, ciphertext_b64, iv_b64, salt_b64
        )
        self.db.log_security_event(
            user_id, "vault_note_added", self._client_ip(), f"Stored encrypted note: {title}"
        )
        self._send_json(
            HTTPStatus.CREATED, {"message": "Encrypted note saved to vault.", "note": note}
        )

    def _handle_delete_vault_note(self, raw_id: str) -> None:
        session = self._require_session(require_csrf=True)
        if not session:
            return
        if not raw_id.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid note ID."})
            return
        user_id = int(session["user_id"])
        if not self.db.delete_vault_note(user_id, int(raw_id)):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault note not found."})
            return
        self.db.log_security_event(
            user_id, "vault_note_deleted", self._client_ip(), f"Deleted vault note #{raw_id}"
        )
        self._send_json(HTTPStatus.OK, {"message": "Vault note deleted."})


def create_server(
    host: str = config.HOST,
    port: int = config.PORT,
    db_path: Path | None = None,
    static_root: Path | None = None,
    quiet: bool = False,
    global_rate_limit: int = 120,
    strict_rate_limit: int = 12,
    is_https: bool | None = None,
    enable_demo_seed: bool | None = None,
    totp_keys: str | None = None,
    allow_ephemeral_db: bool | None = None,
) -> ThreadingHTTPServer:
    """Create and configure the multi-threaded Auth HTTP server."""
    effective_https = config.IS_HTTPS if is_https is None else is_https
    effective_demo = (
        enable_demo_seed
        if enable_demo_seed is not None
        else ((not effective_https) if is_https is not None else None)
    )
    httpd = ThreadingHTTPServer((host, port), AuthRequestHandler)
    httpd.db = Database(
        db_path,
        enable_demo_seed=effective_demo,
        totp_keys=totp_keys,
        is_production=effective_https if is_https is not None else None,
        allow_ephemeral_db=allow_ephemeral_db,
    )  # type: ignore[attr-defined]
    httpd.static_root = static_root or config.BASE_DIR  # type: ignore[attr-defined]
    httpd.quiet = quiet  # type: ignore[attr-defined]
    httpd.rate_limiter = RateLimiter()  # type: ignore[attr-defined]
    httpd.global_rate_limit = global_rate_limit  # type: ignore[attr-defined]
    httpd.strict_rate_limit = strict_rate_limit  # type: ignore[attr-defined]
    httpd.is_https = effective_https  # type: ignore[attr-defined]
    return httpd
