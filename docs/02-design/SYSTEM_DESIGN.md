# System Design — Workspace OS

**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

## 1. Module Responsibilities
| File | Responsibility |
|---|---|
| `app.py` | Process bootstrap, SIGTERM handler, startup banner |
| `server/config.py` | Environment parsing (`.env`, HTTPS, `ADMIN_EMAILS`, TTLs, `TOTP_ENCRYPTION_KEY*`, `DATABASE_URL`, `SMTP_*`) |
| `server/app.py` | HTTP dispatch, security headers, correlation IDs (`X-Request-Id`), Auth/FinTrack/TaskBoard/Security handlers |
| `server/db.py` | User-scoped queries, `BEGIN IMMEDIATE` idempotency, FinTrack -> TaskBoard automation, shared rate limiter |
| `server/migrations.py` | Checksum-verified sequential migrations (`v1`..`v4`) & rollbacks |
| `server/security.py` | `scrypt` password KDF, `verify_totp_code` anti-replay, HKDF-SHA256 `TotpSecretCipher` |
| `server/qrcode_svg.py` | Offline Reed-Solomon / BCH(15,5) QR matrix encoder (Versions 1–10 ECC M) |

## 2. Cross-Module Event Flow (FinTrack Automation)
When FinTrack state mutates in `server/app.py`:
1. Primary FinTrack table mutates (`transactions`, `budgets`, `savings_goals`, `recurring_bills`).
2. `_auto_track_fintrack()` delegates to `Database.record_fintrack_automation()` which logs `[Auto · Admin/User]` to `task_activity` and creates/updates smart `[Auto]` Kanban tasks when budget `>= 80%`, savings goal reaches `100%`, or a bill is paid.
3. Frontend `js/dashboard.js` dispatches `window.dispatchEvent(new CustomEvent("fintrack:changed"))` so `js/taskboard.js` refreshes KPIs, Donut/Bar charts, Kanban cards, and activity stream seamlessly.
