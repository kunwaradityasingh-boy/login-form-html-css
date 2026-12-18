# CHANGELOG.md — Workspace OS Release History

All notable milestones implemented and verified via `scripts/verify.py`:

## v2.5.0 — Options A, B & C (Cloud Env Diagnostics, Identity Lifecycle, Desktop App & Preview Refresh)
- **Option A:** Added `scripts/check_prod_env.py`, Admin Security Center DB/SMTP status badges (`smtp_configured`, `is_ephemeral_db`), and `render.yaml` deployment guidance.
- **Option B:** Migration `v5` (`email_verification_and_account_status`), `/api/auth/verify-email`, `/api/auth/resend-verification`, password-confirmed `/api/auth/delete-account`, and modular extraction of `server/automation.py`.
- **Option C:** Windows App-Mode standalone Desktop launcher (`desktop_app.py`), Desktop shortcut & SHA-256 manifest builder (`scripts/build_desktop.py`), and refreshed `assets/preview.jpg` + `README.md`.

## v2.4.0 — Global 5-Layer Documentation Pack
- Added complete 5-layer documentation structure across `docs/01-research/`, `docs/02-design/`, `docs/03-implementation/`, `docs/04-testing/`, `docs/05-production/`, `docs/audits/`, `docs/CHANGELOG.md`, and `AGENTS.md` (with explicit `N/A` markers where applicable).

## v2.3.0 — FinTrack Automation, Login Terms & Compliance Center (`9675bac`)
- Automated FinTrack -> TaskBoard synchronization (`record_fintrack_automation()` `[Auto · Admin/User]` audit entries + `[Auto]` Budget Alerts, Goal Completions, and Paid Bill cards).
- Enforced Terms & Conditions on Login (`#login-terms` + backend `terms` check) and added interactive `<dialog id="legal-dialog">` Compliance Center.

## v2.2.0 — Role-Based 2FA, Phone Camera QR OTP & TaskBoard Charts (`f9ae3dd`)
- Migration `v4` (`user_roles`): server-enforced `admin` vs `user`; hidden technical 2FA setup secrets (`#totp-admin-diagnostics`) from standard users.
- Added Phone Camera QR live 6-digit Web Crypto OTP view (`/?mode=mobile-otp#s=...`) + `POST /api/security/totp/email-otp`.
- Redesigned TaskBoard with 4 KPI cards, SVG Status Donut chart, Priority/Type Bar chart, and smooth motion transitions.

## v2.1.0 — Product Reliability & Human-Crafted UI Redesign (`53af989`)
- Migration `v3` (`recurring_bill_logs`) enforcing idempotent single monthly bill expense logging.
- Added server-side pagination (`FIN-010`, `TASK-006`) and `X-Request-Id` correlation headers (`BE-006`).
- Redesigned UI to Warm Archival Stone & Editorial Forest Emerald (`index.html`, `css/style.css`).

## v2.0.0 — Security Hardening & Migrations (`7512a02`, `a803d8c`, `93a23c5`)
- Added production demo isolation, encrypted TOTP at rest + key rotation, DB-backed rate limiter, `v1`–`v2` migrations, `scripts/db_backup.py`, ISO 18004 QR encoder, and Web Crypto AES-256-GCM Chromium E2E tests.
