# 🛡️ Workspace OS — FinTrack, TaskBoard & Security Center

[![Workspace OS CI](https://github.com/kunwaradityasingh-boy/login-form-html-css/actions/workflows/ci.yml/badge.svg)](https://github.com/kunwaradityasingh-boy/login-form-html-css/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-10b981)](https://login-form-html-css.onrender.com)

**Live Application:** https://login-form-html-css.onrender.com *(24×7 monitored)*

![Workspace OS Preview](assets/preview.jpg)

A 100% free, zero-dependency, security-hardened full-stack web application combining **FinTech Expense & Budget Analytics (`FinTrack`)**, **Kanban Issue Tracking (`TaskBoard`)**, and a **Zero-Knowledge Cybersecurity Center (`Security`)** behind a production-grade authentication engine.

---

## ✨ Architecture & Completed Levels

- **Level 1 & 2 — Hardened Auth & Python/SQLite Backend:**
  - Salted `scrypt` password hashing (`hashlib.scrypt`) + constant-time verification (`hmac.compare_digest`).
  - `HttpOnly; SameSite=Lax` session cookies, SHA-256 hashed DB tokens, `X-CSRF-Token` validation, and parameterized SQLite queries.
  - Server-side brute-force lockout (`429`) and password reset flow that invalidates old sessions.
- **Level 3 & 4 — `FinTrack` (FinTech Expense & Budget Tracker):**
  - Exact integer minor-unit (`amount_paise`) math via `Decimal` (zero float rounding bugs).
  - Add / Edit / Delete transactions, Monthly Budget progress bar, **6-Month Cashflow SVG Chart**, Category breakdown, **Savings Goals** (`+ ₹500`), **Savings Rate %**, **Recurring Bills**, formula-injection-safe **CSV Export / Bulk Import**, and **Printable PDF Report** (`@media print`).
- **Level 5 — `TaskBoard` (Mini-Jira Productivity Workspace):**
  - 3-column Kanban board (`To Do` → `In Progress` → `Done`) with issue types (`task`, `bug`, `feature`), priority badges, search/filters, and automatic **Activity Audit Log**.
- **Level 6 — Cybersecurity Center, Red-Team Hardening & Editorial SaaS UI:**
  - Global & strict endpoint sliding-window `RateLimiter` (`429` + `Retry-After`), `Origin`/`Host` & `Content-Type: application/json` CSRF enforcement (`403`/`415`), and `COOP`/`CORP`/CSP headers.
  - **RFC 6238 Two-Factor Authentication (TOTP)** with anti-replay (`totp_last_step`), two-stage login challenge, and single-use SHA-256 backup recovery codes.
  - **Active Device Sessions** (IP/User-Agent tracking + revoke), **Security Posture Score**, **Security Audit Log**, and **Zero-Knowledge Client-Side `AES-256-GCM` Encrypted Vault**.
  - Split-screen Auth & Sidebar App Shell UI (`Inter` + `JetBrains Mono` tabular numbers).
- **Level 7 — Industry CI/CD & Cloud Deployment Readiness:**
  - Single-command CI verifier ([scripts/verify.py](file:///c:/Users/kunwa/login-form-html-css/scripts/verify.py)) + **GitHub Actions CI** ([.github/workflows/ci.yml](file:///c:/Users/kunwa/login-form-html-css/.github/workflows/ci.yml)).
  - Non-root [Dockerfile](file:///c:/Users/kunwa/login-form-html-css/Dockerfile) and free-tier [render.yaml](file:///c:/Users/kunwa/login-form-html-css/render.yaml) blueprint with graceful `SIGTERM` handling.
- **Level 8 (v2.0) — Cloud PostgreSQL, Scannable 2FA QR & Real SMTP Emails:**
  - **Dual SQLite + PostgreSQL Persistence (`DATABASE_URL`):** Zero-dependency SQLite locally, automatic `postgresql://` support (Neon / Supabase free tier) in production via [server/db.py](file:///c:/Users/kunwa/login-form-html-css/server/db.py).
  - **Pure-Python ISO/IEC 18004 2FA QR Code SVG:** Offline Reed-Solomon QR generator ([server/qrcode_svg.py](file:///c:/Users/kunwa/login-form-html-css/server/qrcode_svg.py)) rendered safely via `document.createElementNS` (zero third-party QR APIs, strict CSP).
  - **Optional SMTP Password Reset Mailer:** Built-in `smtplib` TLS/STARTTLS delivery ([server/mailer.py](file:///c:/Users/kunwa/login-form-html-css/server/mailer.py)) with clean console fallback in local dev.

---

## 🧪 Demo Credentials

- **Email:** `demo@example.com`
- **Password:** `Demo@1234`
- Pre-loaded with sample FinTech data and starter Kanban tasks, or register your own private account.

---

## 📂 Project Structure

```text
login-form-html-css/
├── .github/workflows/
│   └── ci.yml
├── assets/
│   └── image.jpg
├── css/
│   └── style.css
├── js/
│   ├── dashboard.js
│   ├── main.js
│   ├── security.js
│   └── taskboard.js
├── scripts/
│   └── verify.py
├── server/
│   ├── __init__.py
│   ├── app.py
│   ├── config.py
│   ├── db.py
│   ├── finance.py
│   ├── mailer.py
│   ├── qrcode_svg.py
│   ├── security.py
│   └── tasks.py
├── tests/
│   ├── test_auth_api.py
│   ├── test_finance_api.py
│   ├── test_security_pentest.py
│   ├── test_tasks_api.py
│   └── test_v2_features.py
├── .dockerignore
├── .editorconfig
├── .env.example
├── .gitignore
├── _headers
├── app.py
├── Dockerfile
├── index.html
├── README.md
├── render.yaml
├── requirements.txt
└── vercel.json
```

---

## 🚀 Running Locally & Verification

1. Start the full-stack application:
   ```bash
   python app.py
   ```
2. Open `http://127.0.0.1:8000` in your browser.
3. Run the complete CI verification suite (syntax, DOM/XSS audit, and all automated integration, red-team pentest, & v2.0 tests):
   ```bash
   python scripts/verify.py
   ```

---

## ☁️ Free Cloud Deployment (Render + Neon Postgres + SMTP)

- **Render (Free Tier):** Connect your GitHub repo on [Render](https://render.com) using `render.yaml` (Blueprint) — automatically installs `requirements.txt`, runs `python scripts/verify.py`, and starts `python app.py` with `/api/health` checks.
- **Permanent Free Cloud Database (Neon / Supabase PostgreSQL):** Set `DATABASE_URL` in Render Environment Variables to your free `postgresql://...` URI so accounts and FinTech/TaskBoard data never reset on redeploy.
- **Optional Free SMTP Email Reset:** Set `PUBLIC_BASE_URL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM` (e.g. Brevo / Gmail App Password) to send real password reset emails.
- **Docker:**
  ```bash
  docker build -t workspace-os .
  docker run -p 8000:8000 -e AUTH_HTTPS=false workspace-os
  ```

---

## 👨‍💻 Author

**Kunwar Aditya Singh**
