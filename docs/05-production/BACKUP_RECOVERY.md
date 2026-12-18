# BACKUP_RECOVERY.md — Backup & Restore Procedures

**Layer:** Layer 5 — Security & Production Readiness  
**Applicability:** Applicable  

## 1. SQLite Backup Utility (`scripts/db_backup.py`)
- Uses Python SQLite online backup API (`sqlite3.Connection.backup()`) so consistent point-in-time snapshots can be captured while WAL writes are active without corrupting the live database.
- Verify restoration locally via `TestPhase2` (`test_test013_and_test014_restart_persistence_and_backup_restore`).

## 2. PostgreSQL Production Backup Plan
- When `DATABASE_URL` points to Neon/Supabase, enable automated daily snapshots and test `pg_dump` / `pg_restore` into a staging database prior to schema rollouts.
- Never store `.db` or `.sql` backups inside the Git working tree (`scripts/verify.py` blocks tracked `.db` files).
