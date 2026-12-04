"""Authentication: register (students only), login, logout, change password."""
from datetime import datetime, timezone

from flask import (Blueprint, current_app, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash

from . import audit, users_repo
from .security import (Validator, clean_email, clean_student_id, clean_text, dummy_check,
                       hash_password, login_required, password_problems, rate_limited)

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is temporarily locked."


@bp.route("/")
def home():
    if g.user:
        return redirect(url_for("cases.list_cases"))
    return render_template("home.html")


@bp.route("/register", methods=("GET", "POST"))
@rate_limited("register", "REGISTER_RATE_LIMIT")
def register():
    """Self-registration creates STUDENT accounts only. Staff/admin accounts can
    only be created by an administrator (prevents privilege escalation)."""
    if g.user:
        return redirect(url_for("cases.list_cases"))
    form, errors = {}, {}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "student_id", "course", "email")}
        v = Validator()
        name = v.check("full_name", clean_text, form["full_name"], "Full name", 2, 100)
        sid = v.check("student_id", clean_student_id, form["student_id"])
        course = v.check("course", clean_text, form["course"], "Course", 2, 120)
        email = v.check("email", clean_email, form["email"], current_app.config["ALLOWED_EMAIL_DOMAIN"])
        password = request.form.get("password", "")
        if password != request.form.get("confirm", ""):
            v.errors["confirm"] = "Passwords do not match."
        elif v.ok:
            problems = password_problems(password, email, name)
            if problems:
                v.errors["password"] = " ".join(problems)
        errors = v.errors
        if v.ok:
            if users_repo.get_by_email(email) or users_repo.get_by_student_id(sid):
                # Deliberately vague so the form cannot be used to discover accounts.
                errors["form"] = "We could not create that account. If you already registered, please log in."
            else:
                uid = users_repo.create_user(email, name, "student", hash_password(password),
                                             student_id=sid, course=course)
                audit.record("register", target=f"user:{uid}", actor={"id": uid, "email": email, "role": "student"})
                flash("Account created. Please log in.", "success")
                return redirect(url_for("auth.login"))
    return render_template("register.html", form=form, errors=errors)


@bp.route("/login", methods=("GET", "POST"))
@rate_limited("login", "LOGIN_RATE_LIMIT")
def login():
    if g.user:
        return redirect(url_for("cases.list_cases"))
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()[:254]
        password = (request.form.get("password") or "")[:200]
        user = users_repo.get_by_email(email)
        cfg = current_app.config
        if user is None:
            dummy_check(password)  # equalise timing for unknown accounts
            audit.record("login_failed", target=email[:80], detail="unknown account")
        elif users_repo.is_locked(user):
            dummy_check(password)
            audit.record("login_blocked", target=f"user:{user['id']}", detail="account locked")
        elif not user["is_active"] or not check_password_hash(user["password_hash"], password):
            locked = users_repo.register_failed_login(user["id"], cfg["MAX_FAILED_LOGINS"], cfg["LOCKOUT_MINUTES"])
            audit.record("login_failed", target=f"user:{user['id']}", detail="locked now" if locked else "bad credentials")
        else:
            users_repo.register_successful_login(user["id"])
            session.clear()  # new session on login prevents session fixation
            session.permanent = True
            session["user_id"] = user["id"]
            session["login_at"] = datetime.now(timezone.utc).timestamp()
            g.user = user
            audit.record("login_success", target=f"user:{user['id']}")
            return redirect(url_for("auth.change_password") if user["must_change_password"]
                            else url_for("cases.list_cases"))
        flash(GENERIC_LOGIN_ERROR, "error")
    return render_template("login.html")


@bp.route("/logout", methods=("POST",))
@login_required
def logout():
    audit.record("logout", target=f"user:{g.user['id']}")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/change-password", methods=("GET", "POST"))
@login_required
def change_password():
    errors = {}
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        if not check_password_hash(g.user["password_hash"], current):
            errors["current"] = "Current password is incorrect."
        elif new != request.form.get("confirm", ""):
            errors["confirm"] = "Passwords do not match."
        else:
            problems = password_problems(new, g.user["email"], g.user["full_name"])
            if problems:
                errors["new"] = " ".join(problems)
        if not errors:
            users_repo.set_password(g.user["id"], hash_password(new))
            audit.record("password_changed", target=f"user:{g.user['id']}")
            session.pop("_csrf", None)  # rotate the CSRF token
            flash("Password updated.", "success")
            return redirect(url_for("cases.list_cases"))
    return render_template("change_password.html", errors=errors)
