# DEBUGGING.md — Troubleshooting, Correlation IDs & Known Issues

**Document ID:** Core Doc #14 (`DEBUGGING.md`)  
**Layer:** Layer 4 — Testing & Validation  
**Applicability:** Applicable  

## 1. Request Correlation (`X-Request-Id`)
- Every HTTP response carries `X-Request-Id` (`BE-006`).
- Valid incoming `X-Request-Id` headers (`[a-zA-Z0-9_-]{8,48}`) are echoed back; invalid values are replaced with a server-generated 16-hex ID.
- Unhandled server errors return `500 {"error": "Internal server error.", "requestId": "..."}` while logging `[req=<id>]` + stack details cleanly server-side without leaking DB internals to clients.

## 2. Common Troubleshooting Scenarios
| Symptom | Root Cause | Resolution |
|---|---|---|
| `503` on `/api/security/totp/setup` | `TOTP_ENCRYPTION_KEY` missing in production | Set 32+ char secret in Render Environment variables |
| Live Render site takes 30–50s on first load | Render Free plan auto-sleeps after inactivity | Wait for cold wake-up; upgrade plan or monitor `/api/health` |
| Registered users reset after Render redeploy | `AUTH_ALLOW_EPHEMERAL_DB=true` uses `/tmp/` SQLite | Attach free Neon/Supabase PostgreSQL `DATABASE_URL` |
| `Send 6-Digit Code to Email` shows `400` | `SMTP_HOST`/`SMTP_USER`/`SMTP_PASS` not set | Configure SMTP env vars or scan Phone Camera QR directly |
| Local test browser hits TLS/Proxy errors | System HTTP proxy env intercepts `127.0.0.1` | Tests use `urllib.request.ProxyHandler({})` cleanly |
