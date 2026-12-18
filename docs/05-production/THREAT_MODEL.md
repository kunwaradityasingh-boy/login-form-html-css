# THREAT_MODEL.md — STRIDE Threat Analysis

**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

| STRIDE Threat | Target Asset | Mitigation Implemented | Residual Risk |
|---|---|---|---|
| **Spoofing** | User/Admin account | `scrypt`, brute-force lockout, TOTP 2FA, session revocation on password reset | Weak user password mitigated by 8+ upper+digit policy |
| **Tampering** | Ledger, bills, TOTP seeds, vault notes | Param SQL, `recurring_bill_logs` PK, Encrypt-then-MAC (`TotpSecretCipher`), AES-GCM tag | None for verified paths |
| **Repudiation** | Auth, admin/user actions | `security_audit_logs` + `[Auto · Admin/User]` `task_activity` + `X-Request-Id` | External centralized SIEM export not yet configured |
| **Information Disclosure** | TOTP secrets, raw URI, DB paths, PII | Encrypted TOTP at rest, `#totp-admin-diagnostics` admin-only, `500` masked, sensitive static paths blocked (`404`) | Ephemeral `/tmp/` if Postgres unattached on Render |
| **Denial of Service** | Login / 2FA / JSON endpoints | `16 KB` / `72 KB` max body, `limit <= 100`, shared DB strict rate limiter (`429 Retry-After`) | Render Free Tier single-instance CPU limit |
| **Elevation of Privilege** | Admin diagnostics / cross-user records (IDOR) | Server-assigned `role`, strict `WHERE user_id = ?` ownership filter on all queries | Covered by automated IDOR & RBAC regression suite |
