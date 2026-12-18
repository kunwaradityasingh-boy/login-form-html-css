# SECURITY.md — Threat Model Summary, Controls & Policies

**Document ID:** Core Doc #15 (`SECURITY.md`)  
**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

## 1. Security Controls Inventory
| Control | Implementation | Evidence |
|---|---|---|
| Password Hashing | Salted `scrypt` + `hmac.compare_digest` | `server/security.py` |
| Session Cookies | `HttpOnly; SameSite=Lax; Path=/` + `Secure` on HTTPS, `SHA-256` DB tokens | `server/app.py`, `server/db.py` |
| CSRF & Origin Guard | Double verification (`Origin` matches `Host` + `X-CSRF-Token`) | `server/app.py:_verify_origin_and_content_type` |
| Security Headers | `CSP: default-src 'self'; script-src 'self'`, `X-Frame-Options: DENY`, HSTS on HTTPS, `Permissions-Policy` | `server/app.py:_send_security_headers` |
| XSS Prevention | `0` `.innerHTML`, `0` inline handlers enforced on every build | `scripts/verify.py`, `js/*.js` |
| 2FA TOTP & Crypto | Encrypted at rest (`TotpSecretCipher`), key rotation, anti-replay `totp_last_step`, 600s pending TTL | `server/security.py`, `server/db.py` |
| Mobile Camera QR Privacy | `#s=` kept in URL hash fragment, stripped cleanly after read into memory | `js/main.js:restoreSessionOrResetView` |
| Client-Side Vault | Web Crypto `PBKDF2-SHA256` (`100k`) + `AES-256-GCM` | `js/security.js` |
| Rate Limiting | In-memory global limiter + DB-backed `rate_limits` across workers | `server/app.py`, `server/db.py` |
| Role Enforcement | Server-side `users.role` (`admin` vs `user`); `#totp-admin-diagnostics` hidden from normal users | `server/migrations.py` v4, `js/security.js` |
