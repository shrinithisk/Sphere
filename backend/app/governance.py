from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sphere.db")

VALID_ROLES = ("Admin", "Security Lead", "Developer")


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_governance_tables() -> None:
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS organizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS org_memberships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'Developer',
            created_at TEXT NOT NULL,
            UNIQUE(org_id, user_id)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sso_configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER UNIQUE NOT NULL,
            provider TEXT NOT NULL,
            issuer_url TEXT NOT NULL,
            client_id TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            details_json TEXT,
            created_at TEXT NOT NULL
        )
    """)
    # Ensure default organization exists
    cur.execute(
        "INSERT OR IGNORE INTO organizations (id, name, slug, created_at) VALUES (1, 'Default Workspace', 'default', ?)",
        (datetime.now(timezone.utc).isoformat(),),
    )
    conn.commit()
    conn.close()


def record_audit_log(
    user_id: Optional[int],
    username: Optional[str],
    action: str,
    resource: str,
    details: Optional[Dict[str, Any]] = None,
    org_id: int = 1,
) -> None:
    init_governance_tables()
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO audit_logs (org_id, user_id, username, action, resource, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            user_id,
            username or "system",
            action,
            resource,
            json.dumps(details or {}),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    conn.close()


def get_user_role(user_id: int, org_id: int = 1) -> str:
    init_governance_tables()
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT role FROM org_memberships WHERE org_id = ? AND user_id = ?",
        (org_id, user_id),
    )
    row = cur.fetchone()
    conn.close()
    return row["role"] if row else "Admin"


def require_role(user_id: int, allowed_roles: tuple[str, ...], org_id: int = 1) -> str:
    role = get_user_role(user_id, org_id)
    if role not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail=f"RBAC denied: role '{role}' requires one of {list(allowed_roles)}.",
        )
    return role


def list_audit_logs(org_id: int = 1, limit: int = 100) -> List[Dict[str, Any]]:
    init_governance_tables()
    conn = _get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, org_id, user_id, username, action, resource, details_json, created_at FROM audit_logs WHERE org_id = ? ORDER BY id DESC LIMIT ?",
        (org_id, limit),
    )
    rows = [
        {
            "id": r["id"],
            "org_id": r["org_id"],
            "user_id": r["user_id"],
            "username": r["username"],
            "action": r["action"],
            "resource": r["resource"],
            "details": json.loads(r["details_json"]) if r["details_json"] else {},
            "created_at": r["created_at"],
        }
        for r in cur.fetchall()
    ]
    conn.close()
    return rows
