# Requirements & Feasibility Matrix — Workspace OS

**Layer:** Layer 1 — Research & Problem Definition  
**Applicability:** Applicable  

## 1. Functional & Non-Functional Requirements Summary
- **Authentication & Sessions:** Registration, login + T&C enforcement, brute-force IP+identifier lockout (`MAX_FAILED_ATTEMPTS=5`, `LOCKOUT_SECONDS=30`), MFA challenge tokens (300s TTL), session timeouts (`15m` tab / `24h` remember-me).
- **FinTrack Ledger:** Positive integer `amount_paise`, `9` allowed categories (`CATEGORIES`), 6-month cashflow aggregation, CSV formula-injection neutralization (`build_transactions_csv`), monthly recurring bill idempotency (`recurring_bill_logs`).
- **TaskBoard:** Kanban CRUD (`todo`, `in_progress`, `done`), priorities (`low`, `medium`, `high`, `critical`), issue types (`task`, `bug`, `feature`), automated FinTrack audit trail & smart budget/goal/bill tasks, SVG Donut + Bar analytics charts.
- **Security Center:** Role-gated 2FA setup (`mobileQrMatrix` + `qrMatrix`), email OTP endpoint (SMTP optional), session list & revocation, 25-event audit log, Web Crypto AES-256-GCM vault.

## 2. Constraints & Feasibility
- **Zero-framework stdlib backend:** Chosen for auditability and zero dependency bloat; `psycopg` is optional for PostgreSQL.
- **Cloud free-tier constraint:** Render Free Tier uses ephemeral storage unless external PostgreSQL (`DATABASE_URL`) is attached and sleeps after inactivity (~30–50s cold start).
- **SMTP constraint:** Email password resets and setup OTPs require explicit `SMTP_*` env configuration; fail gracefully otherwise.
