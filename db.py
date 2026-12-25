"""SQLite persistence layer for SecureCode AI NavyShield."""

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = Path(os.environ.get("NAVYSHIELD_DB_PATH", str(DATA_DIR / "navyshield.db")))


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def init_db():
    """Initialize SQLite tables if they do not exist."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                password_hash TEXT,
                name TEXT NOT NULL,
                provider TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_verifications (
                email TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )


def save_pending(email, password_hash, code_hash):
    """Store or replace a pending email verification record."""
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO pending_verifications (email, password_hash, code_hash, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
                password_hash = excluded.password_hash,
                code_hash = excluded.code_hash,
                created_at = excluded.created_at
            """,
            (email, password_hash, code_hash, _utc_now()),
        )


def verify_pending(email, code_hash):
    """Verify pending registration and promote user to verified users table."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT password_hash, code_hash FROM pending_verifications WHERE email = ?",
            (email,),
        ).fetchone()
        if not row or row["code_hash"] != code_hash:
            return False
        conn.execute(
            """
            INSERT INTO users (email, password_hash, name, provider, verified, created_at)
            VALUES (?, ?, ?, 'Email', 1, ?)
            ON CONFLICT(email) DO UPDATE SET
                password_hash = excluded.password_hash,
                verified = 1
            """,
            (email, row["password_hash"], email, _utc_now()),
        )
        conn.execute("DELETE FROM pending_verifications WHERE email = ?", (email,))
        return True


def get_user(email):
    """Fetch a user record by email."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT email, password_hash, name, provider, verified FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        return dict(row) if row else None


def upsert_oauth_user(email, name, provider):
    """Create or update an OAuth-authenticated user."""
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO users (email, password_hash, name, provider, verified, created_at)
            VALUES (?, NULL, ?, ?, 1, ?)
            ON CONFLICT(email) DO UPDATE SET
                name = excluded.name,
                provider = excluded.provider,
                verified = 1
            """,
            (email, name, provider, _utc_now()),
        )


def save_scan(scan_id, user_email, scan_type, target, status, findings):
    """Persist a completed SAST or DAST scan and its findings."""
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO scans (id, user_email, scan_type, target, status, findings_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (scan_id, user_email, scan_type, target, status, json.dumps(findings), _utc_now()),
        )


def get_user_scans(user_email, limit=20):
    """Return recent scans for a user ordered newest first."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, scan_type, target, status, findings_json, created_at
            FROM scans
            WHERE user_email = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (user_email, limit),
        ).fetchall()
    scans = []
    for row in rows:
        item = dict(row)
        item["findings"] = json.loads(item.pop("findings_json") or "[]")
        scans.append(item)
    return scans


def get_merged_findings(user_email):
    """Merge findings from the latest SAST scan and latest DAST scan for the user."""
    scans = get_user_scans(user_email, limit=50)
    latest_by_type = {}
    for scan in scans:
        stype = scan.get("scan_type")
        if stype not in latest_by_type:
            latest_by_type[stype] = scan

    active_scans = [latest_by_type[k] for k in ("SAST", "DAST") if k in latest_by_type]
    merged = []
    seen = set()
    for scan in active_scans:
        for f in scan["findings"]:
            key = (f.get("id"), f.get("file"), f.get("line"), f.get("source"))
            if key not in seen:
                seen.add(key)
                merged.append(f)
    return merged, active_scans


def clear_user_scans(user_email):
    """Delete all saved scans for a user."""
    with _connect() as conn:
        conn.execute("DELETE FROM scans WHERE user_email = ?", (user_email,))
