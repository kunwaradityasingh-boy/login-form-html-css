# 🛡️ Workspace OS — FinTrack, TaskBoard & Security Center

[![Workspace OS CI](https://github.com/kunwaradityasingh-boy/login-form-html-css/actions/workflows/ci.yml/badge.svg)](https://github.com/kunwaradityasingh-boy/login-form-html-css/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-10b981)](https://login-form-html-css.onrender.com)

**Live Application:** https://login-form-html-css.onrender.com *(24×7 monitored)*

![Workspace OS Preview](assets/preview.jpg)

| Auth & Editorial Split Canvas | Phone Camera QR -> Live Mobile OTP |
|---|---|
| ![Workspace OS Auth](assets/preview.jpg) | ![Mobile QR Live OTP](assets/mobile_otp_preview.jpg) |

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
- **Level 8 & 9 (v2.0–v2.5) — Cloud Postgres, Mobile QR 2FA, Automation, Desktop App & 5-Layer Docs:**
  - **Dual SQLite + PostgreSQL Persistence (`DATABASE_URL`) & Versioned Migrations (`v1`–`v5`):** Local zero-dependency SQLite (`WAL`), production PostgreSQL (`psycopg`), online backup utility (`scripts/db_backup.py`), and environment diagnostics (`scripts/check_prod_env.py`).
  - **Role-Based 2FA + Phone Camera QR OTP + Email Verification:** Pure-Python ISO 18004 QR generator (`server/qrcode_svg.py`), live browser RFC 6238 mobile OTP screen (`?mode=mobile-otp#s=...`), optional SMTP setup OTP / email verification links, and self-service permanent account deletion.
  - **Automated FinTrack → TaskBoard Sync & Analytics:** Every FinTrack transaction, budget (`>=80%` alerts), goal completion, and monthly-idempotent bill log (`recurring_bill_logs`) automatically tracks onto TaskBoard with SVG Donut & Priority/Type Bar charts.
  - **Legal & Compliance Center:** Mandatory Terms & Conditions on Login/Signup plus `<dialog>` Compliance modal (`Terms`, `Privacy`, `Security & Vault`, `Desktop`).
  - **Windows Desktop Launcher & 5-Layer Documentation Pack:** Native App-Mode desktop runner (`desktop_app.py`), one-click Desktop shortcut & SHA-256 manifest builder (`scripts/build_desktop.py`), and full 5-layer documentation under `docs/`.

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
│   └── preview.jpg
├── css/
│   └── style.css
├── docs/
│   ├── 01-research/ ... 05-production/
│   ├── audits/
│   └── CHANGELOG.md
├── js/
│   ├── dashboard.js
│   ├── main.js
│   ├── security.js
│   └── taskboard.js
├── scripts/
│   ├── build_desktop.py
│   ├── check_prod_env.py
│   ├── db_backup.py
│   └── verify.py
├── server/
│   ├── app.py
│   ├── automation.py
│   ├── config.py
│   ├── db.py
│   ├── finance.py
│   ├── mailer.py
│   ├── migrations.py
│   ├── qrcode_svg.py
│   ├── security.py
│   └── tasks.py
├── tests/
├── AGENTS.md
├── app.py
├── desktop_app.py
├── Dockerfile
├── index.html
├── README.md
├── render.yaml
├── requirements.txt
└── vercel.json
```

---

## 🚀 Running Locally, Desktop Mode & Verification

1. **Web Mode:** Run `python app.py` and open `http://127.0.0.1:8000`.
2. **Desktop App Mode:** Run `python desktop_app.py` (or build standalone `dist/WorkspaceOS.exe` + Desktop launcher & `dist/SHA256SUMS.txt` via `python scripts/build_desktop.py --build-exe`).
3. **Production Env Check:** Run `python scripts/check_prod_env.py`.
4. **Full Verification Suite:** Run `python scripts/verify.py`.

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
