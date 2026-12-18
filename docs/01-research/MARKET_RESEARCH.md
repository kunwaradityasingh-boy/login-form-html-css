# Market Research — Workspace OS

**Layer:** Layer 1 — Research & Problem Definition  
**Applicability:** Applicable (Educational / Portfolio & Personal SaaS Scope)  

## 1. Market Context
- Individual professionals, students, and freelancers typically juggle 3–4 separate apps: an expense tracker, a Kanban board, an authenticator app, and a secure notes manager.
- Entry-level SaaS templates often skip CSRF protection, TOTP anti-replay checks, rate limiting, and encryption at rest.

## 2. Product Positioning
- **Zero-cost deployability:** Runs locally with Python stdlib + SQLite, and deploys freely on Render/Docker with optional Neon PostgreSQL.
- **Mobile Camera QR Innovation:** Users without third-party authenticator apps installed can scan the Phone Camera QR to compute live RFC 6238 6-digit TOTP codes locally via `#s=...` fragment + Web Crypto HMAC-SHA1 without sending the secret to server logs.
- **Automated FinOps Visibility:** Financial actions automatically write audit and actionable task records onto TaskBoard.
