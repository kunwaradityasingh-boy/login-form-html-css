# ARCHITECTURE.md — System Architecture

**Document ID:** Core Doc #3 (`ARCHITECTURE.md`)  
**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

## 1. High-Level Architecture

```text
Browser (index.html + css/style.css + js/main.js, dashboard.js, taskboard.js, security.js)
   |  (HTTPS / Same-Origin JSON + HttpOnly auth_session cookie + X-CSRF-Token)
   v
Python ThreadingHTTPServer (app.py -> server/app.py: AuthRequestHandler)
   |-- Origin/Content-Type CSRF Guard + Security Headers + X-Request-Id + _safe_dispatch
   |-- In-memory Global Limiter & DB-backed Shared Strict Limiter (RateLimiter / rate_limits)
   v
Domain & Security Modules
   |-- server/security.py    (scrypt, RFC 6238 TOTP, TotpSecretCipher, validators)
   |-- server/finance.py     (Decimal -> integer paise, CSV export/import sanitization)
   |-- server/tasks.py       (Kanban validation)
   |-- server/qrcode_svg.py  (Pure-Python ISO/IEC 18004 Byte-mode QR matrix)
   |-- server/mailer.py      (Optional SMTP password reset & setup OTP emails)
   v
Persistence & Migration Layer (server/db.py + server/migrations.py)
   |-- Dual _CompatConn abstraction (? -> %s placeholder translation for PostgreSQL)
   |-- SQLite (WAL mode, local/dev) OR PostgreSQL (psycopg >= 3.2, production DATABASE_URL)
```

## 2. Technology Stack Justification
- **Python Stdlib HTTP (`ThreadingHTTPServer`):** Zero external runtime framework attack surface, fast cold starts on free-tier hosting, straightforward auditability.
- **Vanilla ES Modules / IIFE JS (`0` build tools, `0` npm dependencies):** Strictly avoids `.innerHTML` and inline event attributes; enforces `Content-Security-Policy: script-src 'self'`.
- **Dual Database Backend:** SQLite enables offline/local zero-setup runs; PostgreSQL via `DATABASE_URL` provides cloud persistence without rewriting SQL callers.
