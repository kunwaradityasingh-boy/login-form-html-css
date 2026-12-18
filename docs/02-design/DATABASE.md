# DATABASE.md & MIGRATIONS.md — Schema, Relations & Migrations

**Document ID:** Core Doc #4 (`DATABASE.md` + Supporting `MIGRATIONS.md`)  
**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

## 1. Schema Tables (`server/migrations.py` v1–v4)
All user-owned entities enforce `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`:

| Table | Purpose & Key Columns |
|---|---|
| `schema_migrations` | Versioned migration ledger (`version` PK, `name`, `checksum`, `applied_at`) |
| `users` | `id` PK, `username` UNIQUE, `email` UNIQUE, `role` (`user`/`admin`, v4), `email_verified`, `is_active`, `email_verify_token_hash`, `email_verify_expires_at` (v5), `password_salt`, `password_hash`, `totp_secret`, `totp_pending_secret`, `totp_pending_expires_at`, `totp_enabled`, `totp_last_step`, `created_at` |
| `sessions` | `token_hash` PK, `user_id` FK, `csrf_token`, `remember_me`, `expires_at`, `session_id`, `ip_address`, `user_agent`, `last_seen_at` |
| `login_attempts` | `attempt_key` PK (`ip:identifier` / `mfa:ip:uid`), `failed_count`, `locked_until`, `updated_at` |
| `password_resets` | `token_hash` PK, `user_id` FK, `expires_at`, `used`, `created_at` |
| `transactions` | `id` PK, `user_id` FK, `tx_type` (`income`/`expense`), `amount_paise` (`> 0`), `category`, `description`, `tx_date`, `created_at` |
| `budgets` | Composite PK `(user_id, month)`, `limit_paise` (`>= 0`), `updated_at` |
| `savings_goals` | `id` PK, `user_id` FK, `title`, `target_paise` (`> 0`), `saved_paise` (`>= 0`), `created_at` |
| `recurring_bills` | `id` PK, `user_id` FK, `title`, `category`, `amount_paise` (`> 0`), `due_day` (`1..31`), `last_logged_month`, `created_at` |
| `recurring_bill_logs` | **v3 Idempotency:** Composite PK `(bill_id, month)`, `user_id` FK, `transaction_id` FK, `created_at` |
| `tasks` | `id` PK, `user_id` FK, `title`, `description`, `status` (`todo`/`in_progress`/`done`), `priority` (`low`/`medium`/`high`/`critical`), `issue_type` (`task`/`bug`/`feature`), `due_date`, `created_at`, `updated_at` |
| `task_activity` | `id` PK, `user_id` FK, `task_id` (nullable), `action`, `details`, `created_at` |
| `mfa_challenges` | `token_hash` PK, `user_id` FK, `remember_me`, `expires_at`, `created_at` |
| `recovery_codes` | `id` PK, `user_id` FK, `code_hash`, `used`, `created_at` |
| `security_audit_logs` | `id` PK, `user_id` FK, `event_type`, `ip_address`, `details`, `created_at` |
| `vault_notes` | `id` PK, `user_id` FK, `title`, `ciphertext_b64`, `iv_b64`, `salt_b64`, `created_at` |
| `rate_limits` | Shared multi-instance sliding bucket (`bucket_key` PK, `window_start`, `hit_count`) |

## 2. Indexes (`v2` & `v4`)
- `idx_sessions_user_id` (`sessions(user_id)`)
- `idx_security_audit_user_created` (`security_audit_logs(user_id, created_at DESC)`)
- `idx_task_activity_user_created` (`task_activity(user_id, created_at DESC)`)
- `idx_recovery_codes_user_used` (`recovery_codes(user_id, used)`)
- `idx_tasks_user_status` (`tasks(user_id, status)`)
- `idx_users_role` (`users(role)` — added in `v4`)
- `idx_users_verify_token` (`users(email_verify_token_hash)` — added in `v5`)

## 3. Versioned Migration Ledger (`server/migrations.py`)
1. **v1 (`baseline_schema`):** Core tables (SQLite + Postgres DDL parity).
2. **v2 (`totp_expiry_and_audit_indexes`):** Ensures TOTP expiry + session metadata columns and performance indexes.
3. **v3 (`recurring_bill_idempotency`):** Creates `recurring_bill_logs` with `PRIMARY KEY (bill_id, month)`.
4. **v4 (`user_roles`):** Adds `users.role` (`DEFAULT 'user'`) + `idx_users_role`.
5. **v5 (`email_verification_and_account_status`):** Adds `email_verified`, `is_active`, `email_verify_token_hash`, `email_verify_expires_at` + `idx_users_verify_token`.
Supports checksum validation on startup and deterministic `rollback_last_migration()` down-scripts.
