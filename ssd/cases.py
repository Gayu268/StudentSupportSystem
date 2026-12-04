"""Support case workflow: create, view, update, comment, withdraw, archive, delete.

Access rules (least privilege):
* student - only their own cases; sees student-visible comments only; may edit or
            withdraw a case while it is still 'New'.
* staff   - cases that are unassigned or assigned to them; may update status,
            priority, assignee, add internal notes, archive.
* admin   - all cases; may also restore and permanently delete archived cases.
Unauthorised object access returns 404 (does not confirm the case exists).
"""
import re

from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template, request,
                   url_for)

from . import audit, cases_repo, users_repo
from .constants import CATEGORIES, PRIORITIES, STATUSES, VISIBILITIES
from .security import (Validator, clean_choice, clean_int, clean_text, login_required,
                       roles_required)

bp = Blueprint("cases", __name__)
STAFF_ROLES = ("staff", "admin")


def _load_case(case_id):
    """Fetch a case and enforce object-level authorisation (prevents IDOR)."""
    case = cases_repo.get_case(case_id)
    user = g.user
    if case is None:
        abort(404)
    if user["role"] == "student":
        if case["student_user_id"] != user["id"] or case["archived"]:
            audit.record("access_denied", target=case["ref"], detail="student object access")
            abort(404)
    elif user["role"] == "staff":
        if case["assigned_staff_id"] not in (None, user["id"]):
            audit.record("access_denied", target=case["ref"], detail="staff not assigned")
            abort(404)
    return case


def _is_staff():
    return g.user["role"] in STAFF_ROLES


@bp.route("/cases")
@login_required
def list_cases():
    user = g.user
    args = request.args
    page = max(1, args.get("page", 1, type=int) or 1)
    per_page = current_app.config["PER_PAGE"]
    kwargs = dict(page=page, per_page=per_page)
    filters = {"status": args.get("status", ""), "category": args.get("category", ""),
               "assigned": args.get("assigned", ""), "q": (args.get("q") or "").strip()[:60],
               "archived": args.get("archived", "")}
    # Allow-list the filters so arbitrary strings never reach the query layer.
    if filters["status"] not in STATUSES:
        filters["status"] = ""
    if filters["category"] not in CATEGORIES:
        filters["category"] = ""
    if filters["assigned"] not in ("me", "unassigned"):
        filters["assigned"] = ""
    if user["role"] == "student":
        kwargs["student_user_id"] = user["id"]
        counts = cases_repo.status_counts(student_user_id=user["id"])
    else:
        scope = user["id"] if user["role"] == "staff" else None
        kwargs["staff_scope_id"] = scope
        kwargs.update(status=filters["status"] or None, category=filters["category"] or None,
                      assigned=filters["assigned"] or None, current_user_id=user["id"],
                      include_archived=(user["role"] == "admin" and filters["archived"] == "1"))
        if filters["q"]:
            m = re.fullmatch(r"(?:SR-?)?(\d{1,9})", filters["q"], re.IGNORECASE)
            kwargs["case_id"] = int(m.group(1)) if m else None
            kwargs["student_ids"] = users_repo.search_student_ids(filters["q"])
        counts = cases_repo.status_counts(staff_scope_id=scope)
    cases, total = cases_repo.list_cases(**kwargs)
    people = users_repo.get_many([c["student_user_id"] for c in cases] +
                                 [c["assigned_staff_id"] for c in cases])
    pages = max(1, -(-total // per_page))
    return render_template("cases_list.html", cases=cases, people=people, counts=counts,
                           total=total, page=page, pages=pages, filters=filters,
                           categories=CATEGORIES, statuses=STATUSES)


@bp.route("/cases/new", methods=("GET", "POST"))
@roles_required("student")
def new_case():
    form, errors = {}, {}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("category", "subject", "description")}
        v = Validator()
        category = v.check("category", clean_choice, form["category"], CATEGORIES, "category")
        subject = v.check("subject", clean_text, form["subject"], "Subject", 5, 120)
        description = v.check("description", clean_text, form["description"], "Description",
                              10, 4000, multiline=True)
        errors = v.errors
        if v.ok:
            case_id = cases_repo.create_case(g.user["id"], category, subject, description)
            audit.record("case_created", target=cases_repo.ref(case_id))
            flash("Your request has been submitted.", "success")
            return redirect(url_for("cases.view_case", case_id=case_id))
    return render_template("case_form.html", form=form, errors=errors, categories=CATEGORIES,
                           editing=False)


@bp.route("/cases/<int:case_id>")
@login_required
def view_case(case_id):
    case = _load_case(case_id)
    if _is_staff():
        audit.record("case_viewed", target=case["ref"])  # accountability for sensitive reads
    comments = cases_repo.list_comments(case_id, include_internal=_is_staff())
    people = users_repo.get_many([case["student_user_id"], case["assigned_staff_id"]] +
                                 [c["author_user_id"] for c in comments])
    return render_template("case_detail.html", case=case, comments=comments, people=people,
                           staff=users_repo.list_staff() if _is_staff() else [],
                           statuses=STATUSES, priorities=PRIORITIES)


@bp.route("/cases/<int:case_id>/edit", methods=("GET", "POST"))
@roles_required("student")
def edit_case(case_id):
    case = _load_case(case_id)
    if case["status"] != "New":  # integrity: once staff start work, content is frozen
        flash("This request is already being handled. Add a comment instead.", "error")
        return redirect(url_for("cases.view_case", case_id=case_id))
    form = {"category": case["category"], "subject": case["subject"], "description": case["description"]}
    errors = {}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("category", "subject", "description")}
        v = Validator()
        category = v.check("category", clean_choice, form["category"], CATEGORIES, "category")
        subject = v.check("subject", clean_text, form["subject"], "Subject", 5, 120)
        description = v.check("description", clean_text, form["description"], "Description",
                              10, 4000, multiline=True)
        errors = v.errors
        if v.ok:
            cases_repo.update_by_student(case_id, subject, description, category)
            audit.record("case_edited", target=case["ref"])
            flash("Request updated.", "success")
            return redirect(url_for("cases.view_case", case_id=case_id))
    return render_template("case_form.html", form=form, errors=errors, categories=CATEGORIES,
                           editing=True, case=case)


@bp.route("/cases/<int:case_id>/comment", methods=("POST",))
@login_required
def add_comment(case_id):
    case = _load_case(case_id)
    if case["archived"]:
        abort(404)
    body = request.form.get("body", "")
    v = Validator()
    body = v.check("body", clean_text, body, "Comment", 2, 2000, multiline=True)
    if _is_staff():
        visibility = v.check("visibility", clean_choice, request.form.get("visibility", ""),
                             VISIBILITIES, "visibility")
    else:
        visibility = "student"  # students can NEVER create internal notes
        if case["status"] == "Closed":
            v.errors["body"] = "This request is closed."
    if not v.ok:
        flash(" ".join(v.errors.values()), "error")
        return redirect(url_for("cases.view_case", case_id=case_id))
    cases_repo.add_comment(case_id, g.user["id"], g.user["role"], visibility, body)
    audit.record("comment_added", target=case["ref"], detail=visibility)
    if not _is_staff() and case["status"] == "Awaiting Student":
        cases_repo.set_status(case_id, "In Progress")  # student replied -> back to staff
    flash("Comment added.", "success")
    return redirect(url_for("cases.view_case", case_id=case_id))


@bp.route("/cases/<int:case_id>/update", methods=("POST",))
@roles_required("staff", "admin")
def staff_update(case_id):
    case = _load_case(case_id)
    if case["archived"]:
        abort(404)
    v = Validator()
    status = v.check("status", clean_choice, request.form.get("status", ""), STATUSES, "status")
    priority = v.check("priority", clean_choice, request.form.get("priority", ""), PRIORITIES, "priority")
    raw = request.form.get("assigned", "")
    assigned = None
    if raw:
        assigned = v.check("assigned", clean_int, raw, "Assignee")
        valid_ids = {s["id"] for s in users_repo.list_staff()}
        if assigned is not None and assigned not in valid_ids:
            v.errors["assigned"] = "Choose a valid staff member."
    # Staff may take an unassigned case or hand over their own; only admins may take
    # a case from someone else (not reachable for staff because _load_case hides it).
    if g.user["role"] == "staff" and assigned not in (None, g.user["id"]) and \
            case["assigned_staff_id"] not in (None, g.user["id"]):
        v.errors["assigned"] = "You cannot reassign this case."
    if not v.ok:
        flash(" ".join(v.errors.values()), "error")
        return redirect(url_for("cases.view_case", case_id=case_id))
    cases_repo.update_by_staff(case_id, status, priority, assigned)
    changes = []
    if status != case["status"]:
        changes.append(f"status {case['status']}->{status}")
    if priority != case["priority"]:
        changes.append(f"priority {case['priority']}->{priority}")
    if assigned != case["assigned_staff_id"]:
        changes.append(f"assigned {case['assigned_staff_id']}->{assigned}")
    audit.record("case_updated", target=case["ref"], detail="; ".join(changes) or "no change")
    flash("Case updated.", "success")
    return redirect(url_for("cases.view_case", case_id=case_id))


@bp.route("/cases/<int:case_id>/withdraw", methods=("POST",))
@roles_required("student")
def withdraw(case_id):
    """Student 'delete': soft-delete (archive) while the request is still New."""
    case = _load_case(case_id)
    if case["status"] != "New":
        flash("This request is already being handled and cannot be withdrawn.", "error")
        return redirect(url_for("cases.view_case", case_id=case_id))
    cases_repo.set_archived(case_id, True)
    audit.record("case_withdrawn", target=case["ref"])
    flash("Request withdrawn.", "success")
    return redirect(url_for("cases.list_cases"))


@bp.route("/cases/<int:case_id>/archive", methods=("POST",))
@roles_required("staff", "admin")
def archive(case_id):
    case = _load_case(case_id)
    cases_repo.set_archived(case_id, True)
    audit.record("case_archived", target=case["ref"])
    flash("Case archived.", "success")
    return redirect(url_for("cases.list_cases"))


@bp.route("/cases/<int:case_id>/restore", methods=("POST",))
@roles_required("admin")
def restore(case_id):
    case = _load_case(case_id)
    cases_repo.set_archived(case_id, False)
    audit.record("case_restored", target=case["ref"])
    flash("Case restored.", "success")
    return redirect(url_for("cases.view_case", case_id=case_id))


@bp.route("/cases/<int:case_id>/delete", methods=("POST",))
@roles_required("admin")
def delete(case_id):
    """Irreversible. Admin only, and only after the case has been archived."""
    case = _load_case(case_id)
    if not case["archived"]:
        flash("Archive the case before deleting it permanently.", "error")
        return redirect(url_for("cases.view_case", case_id=case_id))
    cases_repo.delete_case(case_id)
    audit.record("case_deleted", target=case["ref"])
    flash("Case permanently deleted.", "success")
    return redirect(url_for("cases.list_cases"))
