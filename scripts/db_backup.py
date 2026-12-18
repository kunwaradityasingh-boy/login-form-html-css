"""Online SQLite backup, integrity check, and verified restore utility."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import config  # noqa: E402


def verify_sqlite_integrity(db_path: Path) -> bool:
    """Return True if SQLite PRAGMA integrity_check passes cleanly."""
    if not db_path.is_file():
        return False
    with closing(sqlite3.connect(db_path, timeout=10)) as conn:
        row = conn.execute("PRAGMA integrity_check;").fetchone()
        return bool(row and str(row[0]).lower() == "ok")


def backup_sqlite(source_path: Path, dest_path: Path) -> Path:
    """Create a consistent snapshot of SQLite DB via the online backup API."""
    if not source_path.is_file():
        raise FileNotFoundError(f"Source database does not exist: {source_path}")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(source_path, timeout=10)) as src:
        with closing(sqlite3.connect(dest_path, timeout=10)) as dst:
            src.backup(dst)
    if not verify_sqlite_integrity(dest_path):
        raise RuntimeError("Backup integrity verification failed.")
    return dest_path


def restore_sqlite(backup_path: Path, target_path: Path) -> Path:
    """Verify backup integrity and atomically restore it into target_path."""
    if not verify_sqlite_integrity(backup_path):
        raise RuntimeError(f"Backup file failed integrity check: {backup_path}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_restore = target_path.with_suffix(target_path.suffix + ".restoring")
    with closing(sqlite3.connect(backup_path, timeout=10)) as src:
        with closing(sqlite3.connect(temp_restore, timeout=10)) as dst:
            src.backup(dst)
    if not verify_sqlite_integrity(temp_restore):
        temp_restore.unlink(missing_ok=True)
        raise RuntimeError("Restored database failed integrity check.")
    temp_restore.replace(target_path)
    return target_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Workspace OS SQLite Backup & Restore CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    b_parser = sub.add_parser("backup", help="Create verified online SQLite backup")
    b_parser.add_argument("--source", type=Path, default=config.DB_PATH)
    b_parser.add_argument("--dest", type=Path, required=True)

    r_parser = sub.add_parser("restore", help="Restore verified SQLite backup")
    r_parser.add_argument("--backup", type=Path, required=True)
    r_parser.add_argument("--target", type=Path, default=config.DB_PATH)

    args = parser.parse_args()
    if args.cmd == "backup":
        out = backup_sqlite(args.source, args.dest)
        print(f"[OK] Verified backup written to {out}")
    else:
        out = restore_sqlite(args.backup, args.target)
        print(f"[OK] Verified restore completed at {out}")


if __name__ == "__main__":
    main()
