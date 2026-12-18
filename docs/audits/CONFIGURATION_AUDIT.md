# Configuration Audit — Workspace OS

**Layer:** Audits (`docs/audits/CONFIGURATION_AUDIT.md`)  
**Scope:** `server/config.py`, `render.yaml`, `.env.example`, `Dockerfile`  

| Variable / Setting | Default Behavior | Production Rule | Status |
|---|---|---|---|
| `IS_PRODUCTION` | `bool(IS_HTTPS or DATABASE_URL)` | Enforces `Secure` cookies & fails closed without TOTP key or Postgres unless opted out | **Verified** |
| `TOTP_ENCRYPTION_KEY*` | Dev fallback `.totp_dev.key` locally | Strictly required in prod (`503` if absent) | **Verified** |
| `AUTH_ALLOW_EPHEMERAL_DB` | `"false"` | Must only be `"true"` when temporary SQLite on `/tmp` is accepted | **Verified** |
| `AUTH_ADMIN_EMAILS` | `"demo@example.com"` | Only listed emails get `role = 'admin'` on signup | **Verified** |
| `AUTH_ENABLE_DEMO_SEED` | `not IS_PRODUCTION` | Explicitly disabled by `render.yaml` (`"false"`) unless overridden | **Verified** |
