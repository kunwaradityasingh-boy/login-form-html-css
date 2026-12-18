# Application Flow — Workspace OS

**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

## 1. Authentication & Mobile QR Scan Flow
1. User opens `/` -> `restoreSessionOrResetView()` checks `?mode=mobile-otp#s=...`, `?reset_token=...`, or `/api/auth/me`.
2. **Mobile Camera QR Flow:** Scanning Phone Camera QR navigates to `/?mode=mobile-otp#s=<base32>&a=<email>`. `js/main.js` parses `#s=` in memory, strips hash from history, switches to `#mobile-otp-view`, and updates RFC 6238 6-digit TOTP every 1s via Web Crypto HMAC-SHA1.
3. **Standard Login Flow:** User validates identifier, password, and accepts `#login-terms` -> `POST /api/auth/login` -> if 2FA enabled, challenges on `#mfa-view` (`POST /api/auth/verify-2fa`) -> enters `#dashboard-view`.

## 2. Automated FinTrack -> TaskBoard Sync
- Every FinTrack mutation (`POST`/`PUT`/`DELETE`) persists FinTrack state, triggers `record_fintrack_automation()` on the server, and emits `"fintrack:changed"` in the browser so TaskBoard KPIs, Donut/Bar charts, Kanban cards, and Activity Audit Log stay synchronized automatically.
