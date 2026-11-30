#!/usr/bin/env python3
"""
Zero-locking online SQLite backup script using Python's native sqlite3.backup() API.
Can be executed safely while the Sphere server is actively reading and writing to the DB.

Usage:
    python scripts/backup_db.py [source_db_path] [target_backup_path]
"""
import os
import sys
import sqlite3
from datetime import datetime

DEFAULT_SOURCE = os.environ.get("DATABASE_PATH", "/var/data/secureflow.db")
DEFAULT_TARGET_DIR = os.environ.get("DATA_DIR", "/var/data")


def backup_database(source_path: str, target_path: str) -> None:
    if not os.path.exists(source_path):
        print(f"Error: Source database does not exist at '{source_path}'")
        sys.exit(1)

    os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)

    print(f"[{datetime.utcnow().isoformat()}] Starting online SQLite backup...")
    print(f"  Source: {source_path}")
    print(f"  Target: {target_path}")

    src_conn = sqlite3.connect(source_path)
    dst_conn = sqlite3.connect(target_path)

    try:
        # sqlite3.backup() copies pages atomically with zero read/write disruption
        with dst_conn:
            src_conn.backup(dst_conn, pages=100)
        print(f"[{datetime.utcnow().isoformat()}] Backup completed successfully.")
        size_bytes = os.path.getsize(target_path)
        print(f"  Backup file size: {size_bytes} bytes ({size_bytes / (1024*1024):.2f} MB)")
    except Exception as e:
        print(f"Error during backup: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        src_conn.close()
        dst_conn.close()


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SOURCE
    if len(sys.argv) > 2:
        dst = sys.argv[2]
    else:
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        dst = os.path.join(DEFAULT_TARGET_DIR, f"backup_{timestamp}.db")

    backup_database(src, dst)
