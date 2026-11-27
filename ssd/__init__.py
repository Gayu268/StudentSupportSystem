"""Application factory for the Student Support Case Management System.

Trust boundaries (see docs/03_design.md):
  Browser (untrusted)  ->  Flask app (validation, authn/authz, CSRF)  ->  databases
"""
import time

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

from . import admin, auth, cases, config, db, security, users_repo
from .security import RateLimiter


def create_app(test_config=None):
    test_config = dict(test_config or {})
    instance_path = test_config.pop("INSTANCE_PATH", config.INSTANCE_DIR)
    app = Flask(__name__, instance_path=instance_path,
                template_folder="../templates", static_folder="../static")
    config.load(app, test_config)
    db.init_dbs(app)
    security.init_crypto(app)
    app.extensions["ssd_limiter"] = RateLimiter()
    app.teardown_appcontext(db.close_dbs)
    app.jinja_env.globals["csrf_token"] = security.csrf_token  # used by every form

    @app.before_request
    def load_user():
        """Load the user from the DATABASE on every request. A deactivated account
        or changed role therefore takes effect immediately."""
        g.user = None
        uid = session.get("user_id")
        if uid is None:
            return
        age = time.time() - session.get("login_at", 0)
        user = users_repo.get_by_id(uid)
        if age > app.config["ABSOLUTE_SESSION_SECONDS"] or user is None or not user["is_active"]:
            session.clear()
            return
        g.user = user

    app.before_request(security.protect_csrf)

    @app.before_request
    def force_password_change():
        """Accounts created/reset by an admin must set their own password first."""
        if g.user and g.user["must_change_password"] and request.endpoint not in (
                "auth.change_password", "auth.logout", "static"):
            return redirect(url_for("auth.change_password"))

    app.after_request(security.add_security_headers)

    for blueprint in (auth.bp, cases.bp, admin.bp):
        app.register_blueprint(blueprint)

    # Generic error pages: never reveal stack traces or internals.
    messages = {400: "The request could not be verified.", 403: "You do not have permission to do that.",
                404: "We could not find that page.", 413: "That request was too large.",
                429: "Too many requests. Please wait a few minutes and try again."}

    def handle(error):
        code = getattr(error, "code", 500)
        return render_template("error.html", code=code,
                               message=messages.get(code, "Something went wrong.")), code

    for code in (400, 403, 404, 413, 429, 500):
        app.register_error_handler(code, handle)
    return app
