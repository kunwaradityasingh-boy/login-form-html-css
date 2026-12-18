# SETUP.md — Local Development Environment Setup

**Document ID:** Core Doc #9 (`SETUP.md`)  
**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable  

## 1. Prerequisites
- Python **3.11+** (zero pip packages required for SQLite local mode)
- Git (Windows/macOS/Linux)
- Optional: Microsoft Edge / Chrome (enables browser E2E checks in `scripts/verify.py`)
- Optional: `pip install -r requirements.txt` (`psycopg[binary]`) only if connecting PostgreSQL

## 2. Run Locally
```powershell
git clone https://github.com/kunwaradityasingh-boy/login-form-html-css.git
cd login-form-html-css
python app.py
```
Open `http://127.0.0.1:8000`. Default local preview seeds `demo@example.com` / `Demo@1234` (`role: admin`).

## 3. Environment Variables (`.env.example`)
- `AUTH_HOST`, `AUTH_PORT`, `AUTH_HTTPS`, `PUBLIC_BASE_URL`
- `AUTH_DB_PATH` (default `data/auth.db`), `DATABASE_URL`, `AUTH_ALLOW_EPHEMERAL_DB`
- `AUTH_ENABLE_DEMO_SEED`, `AUTH_ADMIN_EMAILS` (default `demo@example.com`)
- `TOTP_ENCRYPTION_KEY` / `TOTP_ENCRYPTION_KEYS`, `TOTP_PENDING_TTL_SECONDS` (`600`)
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`
- `SESSION_TTL_SECONDS` (`900`), `REMEMBER_SESSION_TTL_SECONDS` (`86400`), `RESET_TOKEN_TTL_SECONDS` (`900`), `MAX_FAILED_ATTEMPTS` (`5`), `LOCKOUT_SECONDS` (`30`)

## 4. Verify Suite
```powershell
python scripts/verify.py
```
