# COMPLIANCE.md & DATA_PRIVACY.md — Legal, Privacy & Desktop Distribution

**Layer:** Layer 5 — Security & Production Readiness (Covers `COMPLIANCE.md` & `DATA_PRIVACY.md`)  
**Applicability:** Applicable  

## 1. In-App Legal Implementation
Workspace OS enforces user Terms & Conditions acceptance on **both** Registration (`#register-terms`) and Login (`#login-terms` + backend `terms` check) and embeds the `<dialog id="legal-dialog">` Compliance Center covering:
1. Terms & Conditions and Acceptable Use Policy
2. Privacy & Data Protection Notice (DPDP Act 2023 / GDPR aligned: minimal collection, `HttpOnly` auth cookie only, zero ad-tracking, CSV portability)
3. Information Security & Zero-Knowledge Vault Limitations (`PBKDF2` + `AES-256-GCM`)
4. Desktop Application Packaging & Distribution Standards (Authenticode/Apple Code Signing, SHA-256 Checksums, SBOM, EULA, OS Keychain storage)

## 2. Standalone Desktop Legal PDF
Generated outside Git tracking per repository policy on Desktop: `Workspace_OS_Legal_and_Security_Documentation.pdf`.

## 3. Regulatory Boundaries
- **Payment Card Compliance (PCI-DSS):** **`N/A`** (no payment card collection or gateway integration).
- **Banking / Account Aggregator Compliance:** **`N/A`** (manual & CSV user-managed ledger only).
