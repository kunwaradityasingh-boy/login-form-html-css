"""Production-hardened HTTP server for static assets and Auth REST API."""

from __future__ import annotations

import hmac
import json
import mimetypes
from datetime import date
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import config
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
from .security import (
    validate_email,
    validate_login_identifier,
    validate_password_strength,
    validate_username,
    verify_password,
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
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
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
            "/api/finance/transactions": self._handle_add_transaction,
            "/api/finance/import.csv": self._handle_import_csv,
            "/api/finance/goals": self._handle_create_goal,
            "/api/finance/bills": self._handle_create_bill,
            "/api/tasks": self._handle_create_task,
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
        path = urlparse(self.path).path
        if path.startswith("/api/tasks/") and path.endswith("/status"):
            raw_id = path[len("/api/tasks/") : -len("/status")].strip("/")
            self._handle_patch_task_status(raw_id)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_DELETE(self) -> None:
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

        search_q = (query.get("q") or [""])[0][:80]
        summary = self.db.get_finance_summary(
            int(session["user_id"]),
            month,
            tx_type_filter=tx_type,
            category_filter=category,
            search_query=search_q,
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
        tx = self.db.log_recurring_bill(int(session["user_id"]), int(raw_id), month)
        if not tx:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Recurring bill not found."})
            return
        self._send_json(
            HTTPStatus.CREATED, {"message": "Bill logged as expense.", "transaction": tx}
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

        search_q = (query.get("q") or [""])[0][:80]
        overview = self.db.list_tasks_overview(
            int(session["user_id"]),
            priority_filter=priority,
            type_filter=issue_type,
            search_query=search_q,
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
