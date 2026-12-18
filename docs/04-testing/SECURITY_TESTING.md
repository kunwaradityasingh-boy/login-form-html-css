# Security Testing & Strix Assessment — Workspace OS

**Layer:** Layer 4 — Testing & Validation  
**Applicability:** Applicable  

## 1. Automated Security Regression & Pentest Coverage (`tests/`)
- **IDOR / BOLA:** Tested across transactions, goals, bills, tasks, device sessions, and encrypted vault notes.
- **CSRF & Origin Guard:** Missing/invalid `X-CSRF-Token`, mismatched `Origin`, and non-JSON Content-Type rejected (`403` / `415`).
- **Path Traversal & SQLi:** `/.git/HEAD`, `/.totp_dev.key`, `/server/migrations.py`, `/docs/...`, `../` traversal return `404`; parameterized queries verified safe.
- **TOTP Crypto & Anti-Replay:** Plaintext seeds fail closed in production if key missing; ciphertext tamper rejected by MAC; key rotation (`k2:new,k1:old`) decrypts `k1` and encrypts with `k2`; replay of same 30s step blocked.
- **Shared Rate Limiter:** Verified persisted rate limits across separate server instances sharing DB (`SEC-012`).

## 2. Strix DAST Status
- **Status:** **Planned / Recommended Pre-Enterprise Gate.** Internal automated pentest & regression suites pass (`50/50`), while external live Strix scanning against the public Render URL remains a planned Phase 9 enhancement.
