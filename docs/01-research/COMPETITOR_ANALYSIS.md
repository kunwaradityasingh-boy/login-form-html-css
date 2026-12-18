# Competitor Analysis — Workspace OS

**Layer:** Layer 1 — Research & Problem Definition  
**Applicability:** Applicable  

| Dimension | Generic Auth Starters | Standalone Expense Apps | Notion / Trello Free | **Workspace OS** |
|---|---|---|---|---|
| **Password & MFA** | Basic hash or OAuth-only | Email/password only | Password + optional 2FA | `scrypt` + TOTP (Anti-replay + Mobile Camera QR) + Recovery Codes |
| **Vault Encryption** | Server-plaintext | None | Server-side encryption | Client-side Zero-Knowledge `AES-256-GCM` |
| **FinTrack + TaskBoard Sync** | None | None | Manual linking | Automatic `[Auto · Admin/User]` audit + budget/goal alerts |
| **Money Math** | Float (`0.1 + 0.2`) | Integer / Decimal | N/A | Exact `amount_paise` integer math |
| **Deployment Cost** | Often DB-locked | SaaS subscription | Hosted proprietary | Zero-dependency SQLite or Free Render/Neon PostgreSQL |
