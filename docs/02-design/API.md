# API.md — HTTP Endpoints & Contracts

**Document ID:** Core Doc #5 (`API.md`)  
**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

Every API response includes `X-Request-Id` (`BE-006`) and strict security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`). State-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`) enforce `Origin`/`Host` validation and `X-CSRF-Token` (except pre-session auth endpoints).

## 1. Health & Auth Endpoints
| Method | Path | Rate Limit | Auth/CSRF | Purpose |
|---|---|---|---|---|
| `GET` | `/api/health` | Global (`120`/60s) | Public | Returns `200 {"status":"ok"}` or `503 {"status":"degraded"}` |
| `GET` | `/api/auth/config` | Global | Public | Returns `demoEnabled` and `totpConfigured` flags |
| `GET` | `/api/auth/me` | Global | Cookie | Returns `csrfToken`, `session`, and `user` (with `role`, `isAdmin`) |
| `POST` | `/api/auth/register` | Strict (`12`/60s) | Public | Validates username/email/password/terms; assigns `role` |
| `POST` | `/api/auth/login` | Global + Lockout | Public | Validates credentials + explicit `terms`; issues session or `mfaRequired` |
| `POST` | `/api/auth/verify-2fa` | Strict + MFA Lockout | Challenge | Verifies TOTP (anti-replay) or single-use recovery code |
| `POST` | `/api/auth/verify-email` | Strict | Token | Verifies 24h email token (`email_verified = 1`) |
| `POST` | `/api/auth/resend-verification` | Strict | Cookie + CSRF | Re-sends email verification link via SMTP |
| `POST` | `/api/auth/delete-account` | Strict | Cookie + CSRF | Password-confirmed permanent account + cascade deletion |
| `POST` | `/api/auth/logout` | Global | Cookie + CSRF | Deletes current session & expires cookie |
| `POST` | `/api/auth/forgot-password` | Strict | Public | Enumeration-safe reset trigger (always generic 200) |
| `POST` | `/api/auth/reset-password` | Strict | Reset Token | Updates password & revokes all user sessions |

## 2. FinTrack Endpoints
| Method | Path | Params / Notes |
|---|---|---|
| `GET` | `/api/finance/summary` | `?month=YYYY-MM&type=&category=&q=&page=&limit=` (`limit <= 100`) |
| `GET` | `/api/finance/export.csv` | `?month=YYYY-MM` — Formula-injection-safe CSV; auto-logs to TaskBoard |
| `POST` | `/api/finance/transactions` | Creates tx (`amount_paise`); auto-logs & checks budget `>= 80%` alert |
| `PUT` / `DELETE` | `/api/finance/transactions/{id}` | User-scoped update/delete; auto-logs to TaskBoard |
| `POST` | `/api/finance/import.csv` | Bulk CSV import (`<= 72 KB`); auto-logs count |
| `PUT` | `/api/finance/budget` | Sets monthly budget; checks `>= 80%` TaskBoard budget alert |
| `POST` / `DELETE` | `/api/finance/goals` & `/{id}/contribute` | Savings goals; reaching 100% auto-creates `[Auto] Goal Completed` task |
| `POST` / `DELETE` | `/api/finance/bills` & `/{id}/log` | Idempotent `(bill_id, month)` log (`201` first, `200 alreadyLogged` repeat) |

## 3. TaskBoard & Security Center Endpoints
| Method | Path | Notes |
|---|---|---|
| `GET` / `POST` | `/api/tasks` | List (`?priority=&type=&q=&page=&limit=`) + `activity` + `counts`; create task |
| `PUT` / `PATCH` / `DELETE` | `/api/tasks/{id}` & `/{id}/status` | Full edit, status transition, and user-scoped delete |
| `GET` | `/api/security/overview` | Returns `totp_enabled`, `role`, `is_admin`, score, sessions, 25 audit logs, vault notes |
| `POST` | `/api/security/totp/setup` | Generates encrypted pending TOTP secret + `qrMatrix` + `mobileOtpUrl` + `mobileQrMatrix` |
| `POST` | `/api/security/totp/email-otp` | Strict limit; emails current 6-digit setup OTP if SMTP configured |
| `POST` | `/api/security/totp/enable` | Verifies 6-digit code, saves encrypted seed, revokes other sessions, outputs 6 recovery codes |
| `POST` | `/api/security/totp/disable` | Requires current password + valid 2FA/recovery code |
| `DELETE` / `POST` | `/api/security/sessions/{sid}`, `/revoke-others`, `/revoke-all` | Device session revocation |
| `POST` / `DELETE` | `/api/security/vault`, `/api/security/vault/{id}` | Stores AES-256-GCM ciphertext (`ciphertextB64`, `ivB64`, `saltB64`) only |
| `GET` | `/api/admin/users` | Admin-only (`403` for `user`): returns user directory & role counts |
| `PATCH` | `/api/admin/users/{id}/role` | Admin-only + CSRF + strict rate limit: toggles `admin`/`user` role |
