# TESTING.md — Verification Strategy & Test Suite

**Document ID:** Core Doc #13 (`TESTING.md`)  
**Layer:** Layer 4 — Testing & Validation  
**Applicability:** Applicable  

## 1. Automated Verification Command
```powershell
python scripts/verify.py
```
Executes 4 sequential gates:
1. Compiles **23 Python files** (`app.py`, `server/*.py`, `tests/*.py`, `scripts/*.py`).
2. Validates `vercel.json`, verifies **155 DOM IDs** across `js/*.js` vs `index.html`, enforces **0 `.innerHTML`** and **0 inline `on*=` handlers**.
3. Audits tracked repository files for leaks (**22 source files scanned, 0 leaks**).
4. Runs `unittest` discovery across all **10 test suites (`50` automated tests)** under `tests/`:
   - `test_auth_api.py` (5 tests)
   - `test_finance_api.py` (7 tests)
   - `test_p0_security_controls.py` (4 tests)
   - `test_phase2_migrations_and_backup.py` (5 tests)
   - `test_phase5_product_reliability.py` (6 tests)
   - `test_security_center_and_vault.py` (4 tests — includes headless Chromium AES-256-GCM E2E)
   - `test_security_pentest.py` (5 tests)
   - `test_security_regression_p1.py` (6 tests)
   - `test_tasks_api.py` (3 tests)
   - `test_v2_features.py` (5 tests — includes ISO 18004 QR roundtrip decode)
