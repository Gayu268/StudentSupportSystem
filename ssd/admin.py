"""Administrator functions: user management and audit-log review."""
import secrets

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from . import audit, users_repo
from .constants import ROLES
from .security import (Validator, clean_choice, clean_email, clean_student_id, clean_text,
                       hash_password, password_problems, roles_required)

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _target_user(user_id):
    user = users_repo.get_by_id(user_id)
    if user is None:
        abort(404)
    return user


def _generate_temp_password():
    # 16 url-safe chars + a digit guarantee satisfies the password policy.
    return secrets.token_urlsafe(12) + str(secrets.randbelow(10))


@bp.route("/users")
@roles_required("admin")
def users():
    return render_template("admin_users.html", users=users_repo.list_users())


@bp.route("/users/new", methods=("GET", "POST"))
@roles_required("admin")
def new_user():
    form, errors, temp_password = {}, {}, None
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "email", "role", "student_id", "course")}
        v = Validator()
        name = v.check("full_name", clean_text, form["full_name"], "Full name", 2, 100)
        email = v.check("email", clean_email, form["email"])
        role = v.check("role", clean_choice, form["role"], ROLES, "role")
        sid = course = None
        if role == "student":
            sid = v.check("student_id", clean_student_id, form["student_id"])
            course = v.check("course", clean_text, form["course"], "Course", 2, 120)
        errors = v.errors
        if v.ok and (users_repo.get_by_email(email) or (sid and users_repo.get_by_student_id(sid))):
            errors["form"] = "A user with that email or student ID already exists."
        if v.ok and not errors:
            temp_password = _generate_temp_password()
            uid = users_repo.create_user(email, name, role, hash_password(temp_password),
                                         student_id=sid, course=course, must_change_password=True)
            audit.record("user_created", target=f"user:{uid}", detail=f"role={role}")
            flash("User created. Give them the one-time password below; they must change it at first login.", "success")
            form = {}
    return render_template("admin_user_new.html", form=form, errors=errors,
                           roles=ROLES, temp_password=temp_password)


@bp.route("/users/<int:user_id>/active", methods=("POST",))
@roles_required("admin")
def toggle_active(user_id):
    user = _target_user(user_id)
    deactivate = bool(user["is_active"])
    if deactivate and user["id"] == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
    elif deactivate and user["role"] == "admin" and users_repo.count_active_admins() <= 1:
        flash("At least one active administrator is required.", "error")
    else:
        users_repo.set_active(user_id, not deactivate)
        audit.record("user_deactivated" if deactivate else "user_activated", target=f"user:{user_id}")
        flash("User updated.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=("POST",))
@roles_required("admin")
def change_role(user_id):
    user = _target_user(user_id)
    v = Validator()
    role = v.check("role", clean_choice, request.form.get("role", ""), ROLES, "role")
    if not v.ok:
        flash(" ".join(v.errors.values()), "error")
    elif user["id"] == g.user["id"]:
        flash("You cannot change your own role.", "error")
    elif user["role"] == "admin" and role != "admin" and users_repo.count_active_admins() <= 1:
        flash("At least one active administrator is required.", "error")
    else:
        users_repo.set_role(user_id, role)
        audit.record("role_changed", target=f"user:{user_id}", detail=f"{user['role']}->{role}")
        flash("Role updated.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-password", methods=("POST",))
@roles_required("admin")
def reset_password(user_id):
    user = _target_user(user_id)
    temp_password = _generate_temp_password()
    users_repo.set_password(user_id, hash_password(temp_password), must_change=True)
    audit.record("password_reset", target=f"user:{user_id}")
    return render_template("admin_user_new.html", form={}, errors={}, roles=ROLES,
                           temp_password=temp_password, reset_for=user)


@bp.route("/audit")
@roles_required("admin")
def audit_log():
    page = max(1, request.args.get("page", 1, type=int) or 1)
    per_page = 50
    rows, total = audit.list_entries(per_page, (page - 1) * per_page)
    valid, bad_id = audit.verify_chain()
    return render_template("admin_audit.html", rows=rows, total=total, page=page,
                           pages=max(1, -(-total // per_page)), chain_ok=valid, bad_id=bad_id)
