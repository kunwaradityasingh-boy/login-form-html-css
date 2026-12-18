# Resilience & Failure Simulation Audit — Workspace OS

**Layer:** Layer 4 — Testing & Validation  
**Applicability:** Applicable  

## Verified Failure Modes (`tests/`)
1. **Database Failure Boundary:** `test_db_error_boundary_masks_internal_errors` patches DB error -> confirms HTTP `500` hides `sqlite:///` path, returns `requestId`, and `/api/health` returns `503 {"status": "degraded"}`.
2. **Missing Production Postgres Startup Guard:** `test_aud008_production_requires_postgres_unless_ephemeral_allowed` confirms startup raises `RuntimeError` unless `DATABASE_URL` or `AUTH_ALLOW_EPHEMERAL_DB=true` is set.
3. **Missing TOTP Key Fail-Closed:** `test_totp_pending_secret_expires_and_missing_prod_key_fails_closed` confirms setup/enable cleanly fail with `503` instead of falling back to plaintext in production.
4. **Malformed / Oversized Payloads:** `test_test016_and_test017_malformed_and_oversized_payloads` confirms bad JSON returns `400` and payloads exceeding `16 KB` return `413`.
5. **SMTP Unconfigured Fallback:** Email password reset prints local dev link safely without crashing; email OTP returns `400` instructing user to scan Phone Camera QR.
