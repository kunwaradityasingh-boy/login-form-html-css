# DEPLOYMENT.md — Container, Render & CI/CD Guide

**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

## 1. Render Deployment (`render.yaml`)
- **Build Command:** `pip install -r requirements.txt && python scripts/verify.py`
- **Start Command:** `python app.py`
- **Healthcheck Path:** `/api/health`
- **Recommended Production Env Vars:**
  - `AUTH_HTTPS=true`
  - `TOTP_ENCRYPTION_KEY=<32+ byte secret>`
  - `DATABASE_URL=postgresql://...` (Neon/Supabase persistent Postgres)
  - `AUTH_ENABLE_DEMO_SEED=false` (unless public demo preview is explicitly desired)
  - `AUTH_ADMIN_EMAILS=<admin@domain.com>`
  - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` (optional for real email delivery)

## 2. Docker (`Dockerfile`)
- Base image: `python:3.11-slim` running as non-root `appuser` on port `8000` with `HEALTHCHECK` polling `/api/health`.

## 3. GitHub Actions (`.github/workflows/ci.yml`)
- Runs on `push`/`pull_request` to `main` across Python `3.11` & `3.12`: executes `python scripts/verify.py` and `pip check`.
