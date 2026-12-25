"""Parameterized SQLite database layer for SecureCode AI."""

from datetime import datetime, timezone
import json
import sqlite3
from backend.config import Config


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_connection():
    db_path = Config.DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Initialize all SQLite tables cleanly."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                password_hash TEXT,
                provider TEXT NOT NULL DEFAULT 'Email',
                verified INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS verification_codes (
                email TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_sent_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_otp (
                email TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_sent_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                name TEXT NOT NULL,
                input_type TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                project_id TEXT,
                project_name TEXT NOT NULL,
                target_url TEXT DEFAULT '',
                scan_type TEXT NOT NULL,
                scanner TEXT NOT NULL,
                status TEXT NOT NULL,
                verification_status TEXT NOT NULL DEFAULT 'Unverified',
                security_score INTEGER NOT NULL DEFAULT 100,
                finding_count INTEGER NOT NULL DEFAULT 0,
                severity_counts_json TEXT NOT NULL DEFAULT '{}',
                duration_ms INTEGER NOT NULL DEFAULT 0,
                requests_performed INTEGER NOT NULL DEFAULT 0,
                demo_mode INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                scanner TEXT NOT NULL,
                language TEXT DEFAULT '',
                file TEXT NOT NULL,
                line INTEGER NOT NULL DEFAULT 0,
                cwe TEXT DEFAULT '',
                owasp TEXT DEFAULT '',
                evidence TEXT DEFAULT '',
                description TEXT DEFAULT '',
                remediation TEXT DEFAULT '',
                confidence TEXT DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'Open',
                ai_analysis TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scan_comparisons (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                previous_scan_id TEXT NOT NULL,
                current_scan_id TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )


def log_audit(user_email, action, detail=""):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO audit_logs (user_email, action, detail, created_at) VALUES (?, ?, ?, ?)",
            (user_email, action, detail[:500], utc_now()),
        )


def get_user(email):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, email, name, password_hash, provider, verified, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        return dict(row) if row else None


def upsert_oauth_user(email, name, provider):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO users (email, name, password_hash, provider, verified, created_at)
            VALUES (?, ?, NULL, ?, 1, ?)
            ON CONFLICT(email) DO UPDATE SET
                name = excluded.name,
                provider = excluded.provider,
                verified = 1
            """,
            (email, name, provider, utc_now()),
        )


def save_verification_code(email, name, password_hash, code_hash, expires_at, last_sent_at):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO verification_codes (email, name, password_hash, code_hash, expires_at, attempts, last_sent_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(email) DO UPDATE SET
                name = excluded.name,
                password_hash = excluded.password_hash,
                code_hash = excluded.code_hash,
                expires_at = excluded.expires_at,
                attempts = 0,
                last_sent_at = excluded.last_sent_at
            """,
            (email, name, password_hash, code_hash, expires_at, last_sent_at),
        )


def get_verification_code(email):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM verification_codes WHERE email = ?", (email,)).fetchone()
        return dict(row) if row else None


def increment_verification_attempts(email):
    with get_connection() as conn:
        conn.execute("UPDATE verification_codes SET attempts = attempts + 1 WHERE email = ?", (email,))


def promote_verified_user(email, name, password_hash):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO users (email, name, password_hash, provider, verified, created_at)
            VALUES (?, ?, ?, 'Email', 1, ?)
            ON CONFLICT(email) DO UPDATE SET
                name = excluded.name,
                password_hash = excluded.password_hash,
                verified = 1
            """,
            (email, name, password_hash, utc_now()),
        )
        conn.execute("DELETE FROM verification_codes WHERE email = ?", (email,))


def save_login_otp(email, code_hash, expires_at, last_sent_at):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO login_otp (email, code_hash, expires_at, attempts, last_sent_at)
            VALUES (?, ?, ?, 0, ?)
            ON CONFLICT(email) DO UPDATE SET
                code_hash = excluded.code_hash,
                expires_at = excluded.expires_at,
                attempts = 0,
                last_sent_at = excluded.last_sent_at
            """,
            (email, code_hash, expires_at, last_sent_at),
        )


def get_login_otp(email):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM login_otp WHERE email = ?", (email,)).fetchone()
        return dict(row) if row else None


def increment_login_otp_attempts(email):
    with get_connection() as conn:
        conn.execute("UPDATE login_otp SET attempts = attempts + 1 WHERE email = ?", (email,))


def delete_login_otp(email):
    with get_connection() as conn:
        conn.execute("DELETE FROM login_otp WHERE email = ?", (email,))


def save_project_and_scan(
    scan_id,
    user_email,
    project_id,
    project_name,
    input_type,
    target_url,
    scan_type,
    scanner,
    status,
    security_score,
    severity_counts,
    findings_list,
    duration_ms=0,
    requests_performed=0,
    demo_mode=False,
    verification_status="Unverified",
):
    now = utc_now()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO projects (id, user_email, name, input_type, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (project_id, user_email, project_name, input_type, now),
        )
        conn.execute(
            """
            INSERT INTO scans (
                id, user_email, project_id, project_name, target_url, scan_type,
                scanner, status, verification_status, security_score, finding_count,
                severity_counts_json, duration_ms, requests_performed, demo_mode, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                user_email,
                project_id,
                project_name,
                target_url,
                scan_type,
                scanner,
                status,
                verification_status,
                security_score,
                len(findings_list),
                json.dumps(severity_counts),
                duration_ms,
                requests_performed,
                1 if demo_mode else 0,
                now,
            ),
        )
        for f in findings_list:
            conn.execute(
                """
                INSERT INTO findings (
                    id, scan_id, user_email, rule_id, title, severity, scanner,
                    language, file, line, cwe, owasp, evidence, description,
                    remediation, confidence, status, ai_analysis, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f["id"],
                    scan_id,
                    user_email,
                    f.get("rule_id", ""),
                    f.get("title", "Security finding"),
                    f.get("severity", "MEDIUM"),
                    f.get("scanner", scanner),
                    f.get("language", ""),
                    f.get("file", ""),
                    int(f.get("line", 0) or 0),
                    f.get("cwe", ""),
                    f.get("owasp", ""),
                    f.get("evidence", ""),
                    f.get("description", ""),
                    f.get("remediation", ""),
                    f.get("confidence", "Medium"),
                    f.get("status", "Open"),
                    f.get("ai_analysis", ""),
                    now,
                ),
            )


def get_scans(user_email, limit=30):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE user_email = ? ORDER BY created_at DESC LIMIT ?",
            (user_email, limit),
        ).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        item["severity_counts"] = json.loads(item.pop("severity_counts_json") or "{}")
        result.append(item)
    return result


def get_scan_by_id(scan_id, user_email):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ? AND user_email = ?",
            (scan_id, user_email),
        ).fetchone()
        if not row:
            return None
        scan = dict(row)
        scan["severity_counts"] = json.loads(scan.pop("severity_counts_json") or "{}")
        frows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? AND user_email = ? ORDER BY rowid ASC",
            (scan_id, user_email),
        ).fetchall()
        scan["findings"] = [dict(fr) for fr in frows]
        return scan


def get_latest_findings(user_email):
    """Return findings from the latest SAST scan + latest DAST scan."""
    scans = get_scans(user_email, limit=50)
    latest = {}
    for s in scans:
        if s["scan_type"] not in latest:
            latest[s["scan_type"]] = s
    active_scans = [latest[k] for k in ("SAST", "DAST") if k in latest]
    merged = []
    with get_connection() as conn:
        for s in active_scans:
            frows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? AND user_email = ? ORDER BY rowid ASC",
                (s["id"], user_email),
            ).fetchall()
            merged.extend([dict(fr) for fr in frows])
    return merged, active_scans


def get_finding_by_id(finding_id, user_email):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM findings WHERE id = ? AND user_email = ?",
            (finding_id, user_email),
        ).fetchone()
        return dict(row) if row else None


def update_finding_status(finding_id, user_email, status):
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE findings SET status = ? WHERE id = ? AND user_email = ?",
            (status, finding_id, user_email),
        )
        return cur.rowcount > 0


def save_finding_ai_analysis(finding_id, user_email, analysis_text):
    with get_connection() as conn:
        conn.execute(
            "UPDATE findings SET ai_analysis = ? WHERE id = ? AND user_email = ?",
            (analysis_text, finding_id, user_email),
        )


def save_scan_comparison(comp_id, user_email, prev_id, curr_id, summary, details):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_comparisons (id, user_email, previous_scan_id, current_scan_id, summary_json, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (comp_id, user_email, prev_id, curr_id, json.dumps(summary), json.dumps(details), utc_now()),
        )
        conn.execute(
            "UPDATE scans SET verification_status = ? WHERE id = ? AND user_email = ?",
            (summary.get("verification_status", "Verified"), curr_id, user_email),
        )


def delete_scan(scan_id, user_email):
    with get_connection() as conn:
        cur = conn.execute(
            "DELETE FROM scans WHERE id = ? AND user_email = ?",
            (scan_id, user_email),
        )
        return cur.rowcount > 0
