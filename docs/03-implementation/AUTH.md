# AUTH.md & RBAC.md — Authentication, Sessions & Role Rules

**Document ID:** Core Doc #10 (`AUTH.md` + Supporting `RBAC.md`)  
**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable  

## 1. Authentication & Session Lifecycle
- **Password Storage:** `scrypt` (`hash_password`) with unique per-user random salt.
- **Login Terms Enforcement:** Browser UI requires `#login-terms` check; server rejects explicit `"terms": false` on `POST /api/auth/login` with HTTP `400`.
- **Sessions:** Stored hashed (`SHA-256`) in `sessions`; delivered exclusively via `HttpOnly; SameSite=Lax; Path=/` cookie (`auth_session`, plus `Secure` when `is_https=True`). Tab sessions and inactivity auto-logout expire in **5 minutes (`300s`)**; Remember Me sessions expire in 24h (`86400s`) or on 5m inactivity.
- **Brute-Force Lockout:** 5 failed password or MFA attempts trigger a `429 Retry-After` lockout window (`30s`).

## 2. Two-Factor Authentication (TOTP)
- Pending setup secret stored encrypted (`totp_pending_secret`) with 600s TTL (`totp_pending_expires_at`).
- Verification checks `[-1, 0, +1]` 30s time steps against `totp_last_step` to block code replay (`SEC-102`).
- Enabling 2FA generates 6 single-use `XXXX-XXXX` recovery codes (`SHA-256` hashed) and revokes all other active device sessions.

## 3. Role-Based Access Control (`RBAC.md` Coverage)
- Roles (`users.role`, Migration `v4`): `'admin'` vs `'user'`.
- Registration defaults every user to `'user'` unless normalized email matches `config.ADMIN_EMAILS`.
- **Frontend UI Separation:** `#user-role-badge`, `#admin-console-card`, and `#totp-admin-diagnostics` (raw Base32 Secret Key & `otpauth://` URI) render strictly when `isAdmin === true`. Standard users receive the clean Mobile Camera QR live OTP workflow (`#mobile-otp-view`) without exposing raw setup strings.
- **Admin Endpoints (`/api/admin/users`, `/api/admin/users/{id}/role`):** Strictly return `403` for standard `user` accounts and log `unauthorized_admin_probe` audit events.
- **Resource Ownership (IDOR/BOLA):** All FinTrack, TaskBoard, Session, and Vault endpoints filter queries by authenticated `session["user_id"]`.
