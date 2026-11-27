"""Database layer: THREE separate SQLite databases.

* users.db  - identity data (accounts, roles, password hashes)
* cases.db  - support cases and comments (sensitive free text is encrypted)
* audit.db  - append-only, tamper-evident audit trail

Separating them limits the blast radius of a leak or SQL bug and lets each
store have different file permissions / backup rules. All SQL in the project
uses parameterised queries (``?`` placeholders) - never string formatting with
user input - which prevents SQL injection.
"""
import os
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

SCHEMAS = {
    "users": """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        full_name TEXT NOT NULL,
        student_id TEXT UNIQUE,
        course TEXT,
        role TEXT NOT NULL CHECK (role IN ('student','staff','admin')),
        password_hash TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        failed_logins INTEGER NOT NULL DEFAULT 0,
        locked_until TEXT,
        created_at TEXT NOT NULL,
        last_login_at TEXT
    );
    """,
    "cases": """
    CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_user_id INTEGER NOT NULL,
        category TEXT NOT NULL CHECK (category IN
            ('Academic','Financial','Wellbeing','Disability','Accommodation','Other')),
        subject_enc TEXT NOT NULL,
        description_enc TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'New' CHECK (status IN
            ('New','In Progress','Awaiting Student','Closed')),
        priority TEXT NOT NULL DEFAULT 'Normal' CHECK (priority IN ('Low','Normal','Urgent')),
        assigned_staff_id INTEGER,
        submitted_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        archived INTEGER NOT NULL DEFAULT 0,
        archived_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_cases_student ON cases(student_user_id);
    CREATE INDEX IF NOT EXISTS idx_cases_assigned ON cases(assigned_staff_id);
    CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        author_user_id INTEGER NOT NULL,
        author_role TEXT NOT NULL,
        visibility TEXT NOT NULL CHECK (visibility IN ('student','internal')),
        body_enc TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_comments_case ON comments(case_id);
    """,
    "audit": """
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        actor_id INTEGER,
        actor_email TEXT,
        actor_role TEXT,
        action TEXT NOT NULL,
        target TEXT,
        detail TEXT,
        ip TEXT,
        prev_mac TEXT NOT NULL,
        mac TEXT NOT NULL
    );
    -- Append-only: the database itself refuses UPDATE and DELETE.
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    """,
}


def now_iso():
    """Current UTC time as an ISO-8601 string (stored in all tables)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db(name):
    """Return the per-request connection for 'users', 'cases' or 'audit'."""
    dbs = g.setdefault("_dbs", {})
    if name not in dbs:
        dbs[name] = _connect(current_app.config[name.upper() + "_DB"])
    return dbs[name]


def close_dbs(exc=None):
    """Close every connection opened during the request."""
    for conn in g.pop("_dbs", {}).values():
        conn.close()


def init_dbs(app):
    """Create the tables if they do not exist (idempotent)."""
    for name, ddl in SCHEMAS.items():
        path = app.config[name.upper() + "_DB"]
        conn = _connect(path)
        conn.executescript(ddl)
        conn.commit()
        conn.close()
        try:
            os.chmod(path, 0o600)  # owner-only; ignored on Windows
        except OSError:
            pass
