"""Tamper-evident audit trail (Repudiation).

Every security-relevant action is appended to audit.db. Each row stores an
HMAC that covers its own content AND the previous row's HMAC, forming a chain.
If anyone edits or removes a row (e.g. by bypassing the app), ``verify_chain``
detects it. The database also has triggers that reject UPDATE / DELETE.
Sensitive case content is never written to the log - only IDs and actions.
"""
import hashlib
import hmac

from flask import current_app, g, has_request_context, request

from .db import get_db, now_iso


def _mac(fields):
    key = ("audit:" + current_app.config["SECRET_KEY"]).encode()
    message = "|".join("" if f is None else str(f) for f in fields).encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def record(action, target=None, detail=None, actor=None):
    """Append one entry. ``actor`` defaults to the logged-in user (if any)."""
    actor = actor if actor is not None else g.get("user")
    ip = request.remote_addr if has_request_context() else None
    db = get_db("audit")
    db.execute("BEGIN IMMEDIATE")  # lock so the chain cannot fork under concurrency
    try:
        row = db.execute("SELECT mac FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["mac"] if row else "GENESIS"
        ts = now_iso()
        actor_id = actor["id"] if actor else None
        actor_email = actor["email"] if actor else None
        actor_role = actor["role"] if actor else None
        detail = (detail or "")[:300]
        target = (target or "")[:120] or None
        mac = _mac([prev, ts, actor_id, actor_email, actor_role, action, target, detail, ip])
        db.execute(
            "INSERT INTO audit_log (ts, actor_id, actor_email, actor_role, action, target,"
            " detail, ip, prev_mac, mac) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (ts, actor_id, actor_email, actor_role, action, target, detail, ip, prev, mac))
        db.commit()
    except Exception:
        db.rollback()
        raise


def verify_chain():
    """Recompute the chain. Returns (is_valid, first_bad_row_id_or_None)."""
    rows = get_db("audit").execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    prev = "GENESIS"
    for r in rows:
        expected = _mac([prev, r["ts"], r["actor_id"], r["actor_email"], r["actor_role"],
                         r["action"], r["target"], r["detail"], r["ip"]])
        if r["prev_mac"] != prev or not hmac.compare_digest(r["mac"], expected):
            return False, r["id"]
        prev = r["mac"]
    return True, None


def list_entries(limit=50, offset=0):
    db = get_db("audit")
    total = db.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
    rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                      (limit, offset)).fetchall()
    return rows, total
