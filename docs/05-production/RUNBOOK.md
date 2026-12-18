# RUNBOOK.md — Production Operations & Incident Response

**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

## 1. Routine Operations
- **Verify Build Before Deploy:** Run `python scripts/verify.py`.
- **Rotate TOTP Key Without Downtime:** Set `TOTP_ENCRYPTION_KEYS=k2:<new_secret>,k1:<old_secret>` (primary first; legacy `k1` records stay decryptable and migrate cleanly).
- **Inspect DB Migrations:** Check `schema_migrations` (`v1`–`v4`); roll back safely via `Database.rollback_last_migration()` only after snapshot backup.

## 2. Security Incident Response Checklist
1. Identify scope using `X-Request-Id` logs and `security_audit_logs`.
2. Immediately revoke compromised sessions (`POST /api/security/sessions/revoke-all` or truncate `sessions`).
3. Rotate `TOTP_ENCRYPTION_KEY` (adding new primary key prefix `k2:`) and SMTP credentials if exposed.
4. Preserve SQLite/PostgreSQL snapshot before applying fixes and verify regression tests pass.
