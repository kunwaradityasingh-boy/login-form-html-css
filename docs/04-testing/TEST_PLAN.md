# TEST_PLAN.md — Matrix of Unit, Integration, E2E & Security Coverage

**Layer:** Layer 4 — Testing & Validation  
**Applicability:** Applicable  

| Coverage Area | Test Files | Key Verified Scenarios |
|---|---|---|
| Auth & Sessions | `test_auth_api.py`, `test_security_regression_p1.py` | Brute-force lockout, scrypt duplicate rejection, CSRF logout, reset invalidates sessions, expired cookie clearing |
| FinTrack Integrity | `test_finance_api.py`, `test_phase5_product_reliability.py` | Decimal integer paise precision, CSV formula injection neutralization, budget totals, concurrent recurring bill idempotency (`Barrier(5)` -> `1x 201`, `4x 200`), pagination |
| TaskBoard & Automation | `test_tasks_api.py`, `test_phase5_product_reliability.py` | Kanban CRUD, filters, audit log, `[Auto · Admin/User]` sync, budget alerts, goal completion auto-tasks |
| Migrations & Backup | `test_phase2_migrations_and_backup.py`, `test_phase5_product_reliability.py` | Fresh DB `v1`–`v4`, legacy upgrade, rollbacks (`4->3->2->1`), restart persistence (`TEST-013`), backup/restore (`TEST-014`) |
| 2FA, QR & Browser E2E | `test_v2_features.py`, `test_security_center_and_vault.py`, `test_phase5_product_reliability.py` | ISO 18004 QR roundtrip decode, encrypted pending TOTP, role separation, Chromium Web Crypto AES-256-GCM wrong-passphrase/tamper rejection, Edge headless live Mobile OTP (`?mode=mobile-otp#s=...`) |
