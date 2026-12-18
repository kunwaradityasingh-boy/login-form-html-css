# PRD — Workspace OS (Product Requirements Document)

**Document ID:** Core Doc #1 (`PRD.md`)  
**Applicability:** Applicable  
**Status:** Active — Grounded in Commit `9675bac`  
**Owner:** Workspace OS Engineering  

---

## 1. Executive Summary & Vision
Workspace OS is a full-stack, zero-framework personal productivity, personal finance (`FinTrack`), Kanban workflow (`TaskBoard`), and account security (`Security Center`) web application powered by a Python standard-library HTTP server and dual SQLite/PostgreSQL persistence.

## 2. Core Modules & Functional Requirements

| Module | Req ID | Requirement Summary | Implemented Evidence |
|---|---|---|---|
| Auth & Identity | `FR-AUTH-01` | Registration (`username`, `email`, password strength, Terms consent) | `server/app.py:_handle_register`, `js/main.js` |
| Auth & Identity | `FR-AUTH-02` | Login with `scrypt`, Remember Me (24h vs 15m tab), Login Terms acceptance | `server/app.py:_handle_login`, `index.html:#login-terms` |
| Auth & Identity | `FR-AUTH-03` | Password reset tokens (15m expiry, single-use, revokes sessions) | `server/db.py:consume_password_reset` |
| Auth & Identity | `FR-AUTH-04` | Role separation (`admin` vs `user`) enforced server-side | `server/migrations.py` v4 (`role`), `server/config.py:ADMIN_EMAILS` |
| FinTrack | `FR-FIN-01` | Integer paise arithmetic (`amount_paise`) for income/expenses & budgets | `server/finance.py`, `server/db.py` |
| FinTrack | `FR-FIN-02` | Savings goals, 6-month trend & category charts, CSV import/export | `server/app.py`, `js/dashboard.js` |
| FinTrack | `FR-FIN-03` | Monthly idempotent recurring bill logging (`(bill_id, month)` PK) | `server/migrations.py` v3, `server/db.py:log_recurring_bill` |
| FinTrack | `FR-FIN-04` | Server-side pagination (`page`, `limit <= 100`) on ledger summary | `server/app.py:_parse_pagination` |
| TaskBoard | `FR-TASK-01` | 3-column Kanban (`todo`, `in_progress`, `done`), types, priorities, filters | `server/tasks.py`, `js/taskboard.js` |
| TaskBoard | `FR-TASK-02` | Automated FinTrack activity tracking (`[Auto · Admin/User]`) & smart alerts | `server/db.py:record_fintrack_automation` |
| TaskBoard | `FR-TASK-03` | Live Status Donut & Priority/Type Bar analytics charts | `js/taskboard.js:renderTaskAnalytics` |
| Security Center | `FR-SEC-01` | RFC 6238 TOTP 2FA with phone-camera live OTP screen & app QR modes | `server/qrcode_svg.py`, `js/main.js`, `js/security.js` |
| Security Center | `FR-SEC-02` | Backup single-use recovery codes + session revocation (`others`/`all`) | `server/db.py`, `server/app.py` |
| Security Center | `FR-SEC-03` | Client-side Zero-Knowledge AES-256-GCM Encrypted Notes Vault | `js/security.js:encryptSecret`, `server/db.py` |
| Legal Compliance | `FR-LEG-01` | In-app Terms, Privacy (DPDP/GDPR), Security & Desktop Compliance modal | `index.html:#legal-dialog` |

## 3. Non-Functional Requirements
- **Security:** Default-deny authentication, CSRF tokens (`X-CSRF-Token`), strict `Origin` checks, `CSP` (`script-src 'self'`), `0` `.innerHTML`, `0` inline `on*=` handlers, encrypted TOTP seeds at rest.
- **Data Integrity:** Parameterized SQL queries only; atomic transactions for recurring bills and TOTP replay counters.
- **Portability:** Zero third-party Python frameworks required for local SQLite execution (`psycopg` optional for PostgreSQL).
- **Accessibility & UX:** Semantic HTML, native `<dialog>`, keyboard focus management, `@media (prefers-reduced-motion: reduce)`.

## 4. Scope Boundaries & Non-Goals
- Payment gateway processing, Open Banking APIs, native mobile binaries, and AI chatbots are **out of scope** (marked `N/A`).
- See [REQUIREMENTS.md](./REQUIREMENTS.md) and [CONSOLIDATED](../05-production/COMPLIANCE.md) for legal constraints.
