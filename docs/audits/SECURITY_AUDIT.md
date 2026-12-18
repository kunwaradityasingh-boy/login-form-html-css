# Security Audit Summary — Workspace OS

**Layer:** Audits (`docs/audits/SECURITY_AUDIT.md`)  

## Resolved Critical & High Findings
1. **Demo User Production Isolation (`SEC-001` / `AUD-001`):** Fixed; gated by `AUTH_ENABLE_DEMO_SEED`.
2. **TOTP Secrets at Rest (`SEC-002` / `AUD-002`):** Fixed; encrypted via `TotpSecretCipher` (`HKDF-SHA256` + Encrypt-then-MAC) + 600s pending TTL.
3. **Versioned Migrations (`DB-002` / `AUD-003`):** Fixed; `v1`–`v4` checksum-verified runner (`server/migrations.py`).
4. **Multi-Instance Rate Limiting (`SEC-012`):** Fixed; shared DB-backed `rate_limits` bucket.
5. **Recurring Bill Monthly Idempotency (`FIN-003`):** Fixed; `recurring_bill_logs` PK `(bill_id, month)`.
6. **Role & Raw URI Isolation:** Fixed; `v4` `role` column + `#totp-admin-diagnostics` hidden from standard users; Phone Camera QR (`#s=`) keeps secrets in URL fragment only.

## Open Operational Risk (Cloud Infrastructure)
- **Render Ephemeral SQLite (`AUD-008`):** Live free-tier deployment uses `/tmp/workspace_os_auth.db` with `AUTH_ALLOW_EPHEMERAL_DB=true` until external PostgreSQL (`DATABASE_URL`) is attached.
