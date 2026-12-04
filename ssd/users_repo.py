"""Data access for the users database (parameterised SQL only)."""
from datetime import datetime, timedelta, timezone

from .db import get_db, now_iso


def create_user(email, full_name, role, password_hash, student_id=None, course=None,
                must_change_password=False):
    db = get_db("users")
    with db:
        cur = db.execute(
            "INSERT INTO users (email, full_name, student_id, course, role, password_hash,"
            " must_change_password, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (email, full_name, student_id, course, role, password_hash,
             int(must_change_password), now_iso()))
    return cur.lastrowid


def get_by_id(user_id):
    return get_db("users").execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_by_email(email):
    return get_db("users").execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def get_by_student_id(student_id):
    return get_db("users").execute(
        "SELECT * FROM users WHERE student_id = ?", (student_id,)).fetchone()


def get_many(ids):
    """Return {id: row} for the given user ids (used to attach names to cases)."""
    ids = list({int(i) for i in ids if i is not None})
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))  # only '?' characters are interpolated
    rows = get_db("users").execute(f"SELECT * FROM users WHERE id IN ({marks})", ids).fetchall()
    return {r["id"]: r for r in rows}


def list_users():
    return get_db("users").execute(
        "SELECT * FROM users ORDER BY role, full_name COLLATE NOCASE").fetchall()


def list_staff():
    """Active staff and admins who can be assigned cases."""
    return get_db("users").execute(
        "SELECT id, full_name, role FROM users WHERE role IN ('staff','admin') AND is_active = 1"
        " ORDER BY full_name COLLATE NOCASE").fetchall()


def search_student_ids(text, limit=200):
    """Ids of users whose student ID starts with, or name contains, ``text``."""
    esc = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = get_db("users").execute(
        "SELECT id FROM users WHERE role = 'student' AND (student_id LIKE ? ESCAPE '\\'"
        " OR full_name LIKE ? ESCAPE '\\') LIMIT ?", (esc + "%", "%" + esc + "%", limit)).fetchall()
    return [r["id"] for r in rows]


def count_active_admins():
    return get_db("users").execute(
        "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND is_active = 1").fetchone()["n"]


def count_all():
    return get_db("users").execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]


def set_active(user_id, active):
    db = get_db("users")
    with db:
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (int(active), user_id))


def set_role(user_id, role):
    db = get_db("users")
    with db:
        db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def set_password(user_id, password_hash, must_change=False):
    db = get_db("users")
    with db:
        db.execute("UPDATE users SET password_hash = ?, must_change_password = ?,"
                   " failed_logins = 0, locked_until = NULL WHERE id = ?",
                   (password_hash, int(must_change), user_id))


def register_failed_login(user_id, max_failures, lockout_minutes):
    """Increment the counter; lock the account once the limit is reached."""
    db = get_db("users")
    with db:
        row = db.execute("SELECT failed_logins FROM users WHERE id = ?", (user_id,)).fetchone()
        failures = (row["failed_logins"] if row else 0) + 1
        locked_until = None
        if failures >= max_failures:
            locked_until = (datetime.now(timezone.utc)
                            + timedelta(minutes=lockout_minutes)).isoformat(timespec="seconds")
            failures = 0
        db.execute("UPDATE users SET failed_logins = ?, locked_until = COALESCE(?, locked_until)"
                   " WHERE id = ?", (failures, locked_until, user_id))
    return locked_until is not None


def register_successful_login(user_id):
    db = get_db("users")
    with db:
        db.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ?"
                   " WHERE id = ?", (now_iso(), user_id))


def is_locked(user):
    if not user["locked_until"]:
        return False
    return datetime.fromisoformat(user["locked_until"]) > datetime.now(timezone.utc)
