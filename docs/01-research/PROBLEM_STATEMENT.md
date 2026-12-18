# Problem Statement — Workspace OS

**Layer:** Layer 1 — Research & Problem Definition  
**Applicability:** Applicable  

## 1. Core Problem
Beginners and solo builders frequently treat login forms as static UI demos with plaintext storage, floating-point money bugs, unauthenticated APIs, and disconnected personal tools across spreadsheets, task lists, and password notes.

## 2. Target Solution
Workspace OS unifies three daily workflows behind one hardened authentication and session engine:
1. **FinTrack:** Exact integer currency (`paise`) cashflow, budgets, recurring bills, and goals.
2. **TaskBoard:** Kanban workflow with live charts and **automatic audit/task tracking** whenever financial actions occur.
3. **Security Center:** Role-gated 2FA setup (including a phone-camera-compatible live 6-digit OTP view), device session management, and a browser-side AES-256-GCM encrypted notes vault.

## 3. Success Criteria
- Zero unauthenticated access to user-owned financial, task, or security data (`401`/`403`).
- Automated regression and browser Web Crypto tests executed cleanly via `python scripts/verify.py`.
- Production PostgreSQL configuration documented and fail-closed startup guards active (`AUTH_ALLOW_EPHEMERAL_DB` override explicit).
