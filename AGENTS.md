# AGENTS.md — AI Coding & Governance Instructions

**Document ID:** Core Doc #6 (`AGENTS.md`)  
**Applicability:** Applicable  

## 1. Mandatory Verification Rule
No implementation change is complete until:
1. All Python files compile cleanly and `python scripts/verify.py` exits `0` with `0` failures and `0` skipped security checks.
2. Frontend audit confirms `0` `.innerHTML`, `0` inline `on*=` handlers, and all `getElementById()` references exist in `index.html`.
3. Documentation in `docs/` matches the actual code, migrations, and routes.
4. No `.db`, `.key`, `.env`, or generated `.pdf` files are committed to Git.

## 2. Security Invariants (Never Violate)
- Never log passwords, session cookies, reset tokens, or decrypted TOTP secrets.
- Always use parameterized SQL (`?` placeholders) via `server/db.py`.
- Enforce CSRF + Origin verification on all state-changing routes.
- Keep `totp_admin_diagnostics` hidden from `role === 'user'` accounts in the UI.
- Never extrapolate unverified test runs or cloud deployments.
