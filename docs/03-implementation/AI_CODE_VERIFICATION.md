# AI Code Verification Protocol — Workspace OS

**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable  

## Mandatory AI Change Gates (`scripts/verify.py` + Manual Review)
1. **Static Compilation:** All `.py` files compiled via `py_compile.compile(..., doraise=True)`.
2. **Frontend XSS & DOM Integrity Check:** `check_configs_and_frontend_security()` fails build on any `.innerHTML`, inline `on*=` HTML event handler, or missing DOM `id` referenced by `js/*.js` (`155 DOM IDs` verified).
3. **Secret Hygiene Scan:** `check_secret_hygiene()` ensures `.env`, `.db`, `.key`, `.pem`, private keys, and credentialed Postgres URIs are never tracked in source.
4. **Test Env Isolation:** `run_test_suite()` strips `RENDER`, `DATABASE_URL`, `AUTH_HTTPS`, and `TOTP_ENCRYPTION_KEY` before running unittest discovery so CI/cloud variables never mask local/prod test conditions.
5. **No Silent Relaxations:** Existing tests are preserved; new features require dedicated unit/integration/browser verification.
