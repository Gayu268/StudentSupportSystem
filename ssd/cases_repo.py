"""Data access for support cases and comments.

Free-text fields (subject, description, comment body) are encrypted before they
reach the database and decrypted on the way out.
"""
from .db import get_db, now_iso
from .security import decrypt, encrypt


def ref(case_id):
    """Human readable case reference, e.g. SR-0042."""
    return f"SR-{int(case_id):04d}"


def _case_dict(row):
    data = dict(row)
    data["subject"] = decrypt(row["subject_enc"])
    data["description"] = decrypt(row["description_enc"])
    data["ref"] = ref(row["id"])
    return data


def create_case(student_user_id, category, subject, description):
    db = get_db("cases")
    now = now_iso()
    with db:
        cur = db.execute(
            "INSERT INTO cases (student_user_id, category, subject_enc, description_enc,"
            " submitted_at, updated_at) VALUES (?,?,?,?,?,?)",
            (student_user_id, category, encrypt(subject), encrypt(description), now, now))
    return cur.lastrowid


def get_case(case_id):
    row = get_db("cases").execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return _case_dict(row) if row else None


def list_cases(*, student_user_id=None, staff_scope_id=None, status=None, category=None,
               assigned=None, current_user_id=None, case_id=None, student_ids=None,
               include_archived=False, page=1, per_page=15):
    """Filtered, paginated list. Every filter value is bound as a parameter.

    * ``student_user_id``  - restrict to one student's own cases
    * ``staff_scope_id``   - staff see only unassigned cases + cases assigned to them
    """
    where, params = [], []
    if not include_archived:
        where.append("archived = 0")
    if student_user_id is not None:
        where.append("student_user_id = ?")
        params.append(student_user_id)
    if staff_scope_id is not None:
        where.append("(assigned_staff_id IS NULL OR assigned_staff_id = ?)")
        params.append(staff_scope_id)
    if status:
        where.append("status = ?")
        params.append(status)
    if category:
        where.append("category = ?")
        params.append(category)
    if assigned == "me" and current_user_id is not None:
        where.append("assigned_staff_id = ?")
        params.append(current_user_id)
    elif assigned == "unassigned":
        where.append("assigned_staff_id IS NULL")
    if case_id is not None or student_ids:
        parts = []
        if case_id is not None:
            parts.append("id = ?")
            params.append(case_id)
        if student_ids:
            parts.append("student_user_id IN (%s)" % ",".join("?" * len(student_ids)))
            params.extend(student_ids)
        where.append("(" + " OR ".join(parts) + ")")
    elif case_id is None and student_ids == []:
        where.append("1 = 0")  # a search that matched nobody returns nothing
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    db = get_db("cases")
    total = db.execute(f"SELECT COUNT(*) AS n FROM cases {clause}", params).fetchone()["n"]
    rows = db.execute(
        f"SELECT * FROM cases {clause} ORDER BY CASE status WHEN 'Closed' THEN 1 ELSE 0 END,"
        " CASE priority WHEN 'Urgent' THEN 0 WHEN 'Normal' THEN 1 ELSE 2 END, updated_at DESC"
        " LIMIT ? OFFSET ?", params + [per_page, (page - 1) * per_page]).fetchall()
    return [_case_dict(r) for r in rows], total


def status_counts(*, student_user_id=None, staff_scope_id=None):
    where, params = ["archived = 0"], []
    if student_user_id is not None:
        where.append("student_user_id = ?")
        params.append(student_user_id)
    if staff_scope_id is not None:
        where.append("(assigned_staff_id IS NULL OR assigned_staff_id = ?)")
        params.append(staff_scope_id)
    rows = get_db("cases").execute(
        "SELECT status, COUNT(*) AS n FROM cases WHERE " + " AND ".join(where) + " GROUP BY status",
        params).fetchall()
    return {r["status"]: r["n"] for r in rows}


def update_by_student(case_id, subject, description, category):
    db = get_db("cases")
    with db:
        db.execute("UPDATE cases SET subject_enc = ?, description_enc = ?, category = ?,"
                   " updated_at = ? WHERE id = ?",
                   (encrypt(subject), encrypt(description), category, now_iso(), case_id))


def update_by_staff(case_id, status, priority, assigned_staff_id):
    db = get_db("cases")
    with db:
        db.execute("UPDATE cases SET status = ?, priority = ?, assigned_staff_id = ?,"
                   " updated_at = ? WHERE id = ?",
                   (status, priority, assigned_staff_id, now_iso(), case_id))


def set_status(case_id, status):
    db = get_db("cases")
    with db:
        db.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
                   (status, now_iso(), case_id))


def set_archived(case_id, archived):
    db = get_db("cases")
    with db:
        db.execute("UPDATE cases SET archived = ?, archived_at = ?, updated_at = ? WHERE id = ?",
                   (int(archived), now_iso() if archived else None, now_iso(), case_id))


def delete_case(case_id):
    """Permanent removal (admin only, archived cases only). Comments cascade."""
    db = get_db("cases")
    with db:
        db.execute("DELETE FROM cases WHERE id = ?", (case_id,))


def add_comment(case_id, author_user_id, author_role, visibility, body):
    db = get_db("cases")
    now = now_iso()
    with db:
        db.execute("INSERT INTO comments (case_id, author_user_id, author_role, visibility,"
                   " body_enc, created_at) VALUES (?,?,?,?,?,?)",
                   (case_id, author_user_id, author_role, visibility, encrypt(body), now))
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))


def list_comments(case_id, include_internal):
    sql = "SELECT * FROM comments WHERE case_id = ?"
    if not include_internal:
        sql += " AND visibility = 'student'"  # students never receive internal notes
    rows = get_db("cases").execute(sql + " ORDER BY id", (case_id,)).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        item["body"] = decrypt(r["body_enc"])
        result.append(item)
    return result
