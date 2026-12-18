# MONITORING.md — Health, Audit Logs & Observability

**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

## 1. Built-In Observability
- **Health Endpoint:** `GET /api/health` checks live DB connectivity (`200 ok` / `503 degraded`).
- **Correlation Tracing:** Every response sets `X-Request-Id` and errors log `[req=<id>]` for tracing.
- **Security Audit Stream:** Records `login_failed`, `login_success`, `new_device_login`, `mfa_challenge`, `2fa_enabled`, `2fa_email_otp_sent`, `2fa_disabled`, `sessions_revoked_*` inside `security_audit_logs`.
- **Automated FinOps Activity:** Records `[Auto · Admin/User]` events inside `task_activity`.

## 2. Remaining Cloud Monitoring Items
- External uptime ping alerting (e.g., UptimeRobot on `/api/health`) and centralized log aggregation remain optional post-free-tier additions.
