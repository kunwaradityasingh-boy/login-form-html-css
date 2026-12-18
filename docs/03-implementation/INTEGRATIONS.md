# INTEGRATIONS.md & PAYMENT.md — External Services

**Document ID:** Core Doc #12 (`INTEGRATIONS.md` + Supporting `PAYMENT.md` / `NOTIFICATION.md`)  
**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable (SMTP/PostgreSQL/Hosting); **Payment Integration: `N/A`**  

## 1. Active & Optional Integrations
| Integration | Type | Purpose | Fallback if Unconfigured |
|---|---|---|---|
| **PostgreSQL (`psycopg`)** | Database (`DATABASE_URL`) | Persistent cloud DB (Neon/Supabase) | Local SQLite (`AUTH_DB_PATH`) if dev or `AUTH_ALLOW_EPHEMERAL_DB=true` |
| **SMTP (`server/mailer.py`)** | Email (`SMTP_*`) | Password reset links & 6-digit 2FA setup OTP (`2fa_email_otp_sent`) | Logs dev reset link locally; Email OTP button returns `400` guidance pointing to Phone Camera QR |
| **Render (`render.yaml`)** | Hosting | Cloud Python web service (`python app.py`) + auto-deploy on `main` | Docker / local execution |
| **GitHub Actions (`.github/workflows/ci.yml`)** | CI | Runs `scripts/verify.py` + `pip check` on Python `3.11` & `3.12` | Local `python scripts/verify.py` |

## 2. Explicit `N/A` Evaluations
- **`PAYMENT.md` (Payment Gateways — Stripe/Razorpay):** **`N/A`** — Workspace OS tracks user-entered ledger entries only and processes zero live card/UPI payments.
- **`CACHE.md` (Redis/Distributed Cache):** **`N/A`** — Shared state (sessions, rate limits, idempotency locks) lives directly in SQLite/PostgreSQL.
