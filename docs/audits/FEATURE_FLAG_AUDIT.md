# Feature Flag Safety Audit — Workspace OS

**Layer:** Audits (`docs/audits/FEATURE_FLAG_AUDIT.md`)  

| Flag / Toggle | Location | Safety Behavior |
|---|---|---|
| `AUTH_ENABLE_DEMO_SEED` | `server/config.py`, `server/db.py` | Prevents `demo@example.com` / `Demo@1234` creation in production unless explicitly `"true"` |
| `AUTH_ALLOW_EPHEMERAL_DB` | `server/db.py` | Fails startup cleanly with `RuntimeError` if production lacks `DATABASE_URL` and flag is `"false"` |
| `AUTH_HTTPS` / `RENDER` | `server/config.py` | Upgrades session cookie to `Secure` + enables `Strict-Transport-Security` header |
| `demoEnabled` (`/api/auth/config`) | `js/main.js` | Controls visibility of `Fill Demo` button in login card without hardcoding flags in HTML |
