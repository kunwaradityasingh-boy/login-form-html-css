# PLAN.md — Master Engineering Roadmap & Completion Tracker

**Document ID:** Core Doc #8 (`PLAN.md`)  
**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable  

## 1. Master Phase Status (Evidence-Based Assessment at Commit `9675bac`)

| Phase | Scope | Status | Completion % | Evidence / Remaining Gaps |
|---|---|---|---|---|
| **Phase 0** | Baseline & Repo Safety | Completed | **100%** | Git history, `scripts/verify.py`, `.gitignore`, `.env.example` |
| **Phase 1** | Critical Security & Auth Hardening | Completed | **100%** | Demo isolation, encrypted TOTP at rest, key rotation, DB rate limiter, pentest & regression tests |
| **Phase 2** | Database & Data Reliability | Completed Locally (Cloud Pending) | **85%** | SQLite/Postgres parity, `v1`–`v4` migrations, `scripts/db_backup.py`. **Remaining:** Attach managed Neon/Supabase `DATABASE_URL` in Render + run live restore drill |
| **Phase 3** | Backend Maintainability | Partially Completed | **70%** | `X-Request-Id`, `500` masking, pagination, standardized errors. **Remaining:** Splitting monolithic `server/app.py` / `server/db.py` into service/repository modules |
| **Phase 4** | Identity Lifecycle | Core Completed | **75%** | Auth, 2FA, Mobile QR OTP, Reset, Roles, Session Revocation, Login Terms. **Remaining:** Email verification workflow & self-service account deletion |
| **Phase 5** | FinTrack Improvements | Completed | **95%** | Integer paise, CSV sanitization, goals, recurring bill `(bill_id, month)` idempotency, pagination |
| **Phase 6** | TaskBoard Improvements | Completed | **95%** | Kanban CRUD, filters, pagination, Donut/Bar charts, automatic FinTrack tracking |
| **Phase 7** | Security Center & Vault | Completed | **100%** | 2FA lifecycle, anti-replay, recovery codes, device revocation, Chromium AES-256-GCM tests |
| **Phase 8** | Frontend Quality | Completed | **90%** | Human-crafted UI, animations, `155` DOM ID audit, `<dialog>`, responsive CSS |
| **Phase 9** | Testing & QA (`verify.py`) | Core Completed | **85%** | `50/50` automated tests pass (incl. Chromium Web Crypto & Mobile QR OTP). **Remaining:** External Strix DAST scan |
| **Phase 10** | DevOps & Cloud Ops | Partial / Free Tier | **60%** | Docker, `render.yaml`, CI (`3.11`/`3.12`), health endpoint. **Remaining:** Persistent Neon Postgres, real SMTP credentials, uptime/alerting, staging env |

## 2. Overall Project Completion Summary
- **Core Product, Features, Security Controls & Local Automated Verification:** **~90% Complete**
- **Documentation & Compliance Pack:** **100% Complete** (with Global 5-Layer `docs/` + Desktop PDFs)
- **Full Enterprise Cloud Production Operations (Managed DB, SMTP, Monitoring, Staging, Strix):** **~70% Complete** (Overall combined readiness: **~84%**)
