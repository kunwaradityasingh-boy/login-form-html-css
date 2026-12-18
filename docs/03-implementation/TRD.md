# TRD — Technical Requirements Document

**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** Applicable  

## 1. Technical Standards
- **Language & Runtime:** Python 3.11+ (`py_compile` clean across 23 Python source files); ES2020 Browser JS (`"use strict"`).
- **HTTP Limits:** `MAX_JSON_BODY_BYTES = 16 KB`, `MAX_CSV_BODY_BYTES = 72 KB`, `limit <= 100` on paginated queries.
- **Cryptography:**
  - Passwords: `hashlib.scrypt` (`n=16384`, `r=8`, `p=1`) + per-user random salt + `hmac.compare_digest`.
  - TOTP Seeds at Rest: `TotpSecretCipher` (`HKDF-SHA256` -> SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC, format `v1:<kid>:<nonce>:<ct>:<tag>`).
  - Client Vault: `Web Crypto PBKDF2-SHA256` (`100,000` iterations) + `AES-GCM` (`256-bit`).
- **Folder Structure:** Root `app.py`, `server/`, `js/`, `css/`, `scripts/`, `tests/`, `docs/`.
