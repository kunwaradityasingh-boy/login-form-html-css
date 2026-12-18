# User Personas — Workspace OS

**Layer:** Layer 1 — Research & Problem Definition  
**Applicability:** Applicable  

## Persona 1: Standard Workspace User (`role: user`)
- **Profile:** Individual tracking monthly income/expenses, budgets, savings goals, and daily Kanban tasks.
- **Needs:** Clean editorial UI, instant phone-camera 2FA setup without confusing `otpauth://` strings, CSV export, and transparent privacy terms.
- **Access:** Strictly scoped to own `user_id` resources; hidden from `#totp-admin-diagnostics`.

## Persona 2: Workspace Admin / Owner (`role: admin`)
- **Profile:** Project maintainer (`demo@example.com` or emails listed in `AUTH_ADMIN_EMAILS`).
- **Needs:** Full technical visibility (`Admin` role badge, `#totp-admin-diagnostics` Base32 secret & raw `otpauth://` URI), automated `[Auto · Admin]` TaskBoard tracking, and security audit trail inspection.

## Persona 3: Security Auditor / Reviewer
- **Profile:** Engineer evaluating OWASP controls, CSRF, IDOR isolation, encryption at rest, and deterministic test evidence.
- **Needs:** Clear `SECURITY.md`, `THREAT_MODEL.md`, and single-command test runner `python scripts/verify.py`.
