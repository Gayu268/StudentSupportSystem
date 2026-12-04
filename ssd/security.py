"""Security helpers: encryption, CSRF, rate limiting, validation, access control
decorators and HTTP security headers.

Each control is linked to the threat it mitigates in docs/04_threat_model_stride.md.
"""
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import abort, current_app, g, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Field-level encryption (Information Disclosure)
# --------------------------------------------------------------------------

def init_crypto(app):
    """Build a MultiFernet (AES-128-CBC + HMAC-SHA256) from the configured keys."""
    keys = [k.strip() for k in app.config["ENCRYPTION_KEYS"].split(",") if k.strip()]
    app.extensions["ssd_fernet"] = MultiFernet([Fernet(k.encode()) for k in keys])


def encrypt(text):
    """Encrypt a unicode string for storage; returns a url-safe token string."""
    return current_app.extensions["ssd_fernet"].encrypt(text.encode("utf-8")).decode("ascii")


def decrypt(token):
    """Decrypt a stored token. Tampered / wrong-key data is reported, not crashed."""
    try:
        return current_app.extensions["ssd_fernet"].decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        current_app.logger.error("Could not decrypt a stored value (wrong key or tampering)")
        return "[unreadable]"


# --------------------------------------------------------------------------
# Passwords (Spoofing)
# --------------------------------------------------------------------------
_COMMON = {"password", "password123", "123456789012", "qwertyuiop12", "letmein12345",
           "welcome12345", "admin1234567", "iloveyou1234"}


def hash_password(password):
    """Salted scrypt hash (werkzeug). Never store or log the plain password."""
    return generate_password_hash(password, method="scrypt")


_dummy = None


def dummy_check(password):
    """Spend the same time as a real check when the account does not exist, so
    response timing does not reveal which emails are registered."""
    global _dummy
    if _dummy is None:
        _dummy = hash_password("dummy-password-for-timing-only")
    check_password_hash(_dummy, password)


def password_problems(password, email="", full_name=""):
    """Return a list of reasons the password is unacceptable (empty list = OK)."""
    problems = []
    minimum = current_app.config["PASSWORD_MIN_LENGTH"]
    if len(password) < minimum:
        problems.append(f"Password must be at least {minimum} characters.")
    if len(password) > 128:  # stops very long inputs being used to burn CPU
        problems.append("Password must be at most 128 characters.")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        problems.append("Password must contain both letters and numbers.")
    if password.lower() in _COMMON:
        problems.append("That password is too common.")
    local = email.split("@")[0].lower() if email else ""
    if local and len(local) >= 4 and local in password.lower():
        problems.append("Password must not contain your email name.")
    return problems


# --------------------------------------------------------------------------
# CSRF protection (Tampering / Spoofing)
# --------------------------------------------------------------------------

def csrf_token():
    """Per-session random token, embedded in every form via the template global."""
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def protect_csrf():
    """Reject any state-changing request that lacks the matching token."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        expected = session.get("_csrf") or ""
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, description="Security token missing or invalid. Please go back and try again.")


# --------------------------------------------------------------------------
# Rate limiting (Denial of Service / brute force)
# --------------------------------------------------------------------------

class RateLimiter:
    """Tiny in-memory sliding-window limiter (fine for one process; see the
    evaluation report for the Redis alternative when scaling out)."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, limit, window_seconds):
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True


def rate_limited(name, config_key):
    """Decorator: limit POSTs to a view per client IP."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if request.method == "POST":
                limit, window = current_app.config[config_key]
                limiter = current_app.extensions["ssd_limiter"]
                if not limiter.allow(f"{name}:{request.remote_addr}", limit, window):
                    abort(429)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# --------------------------------------------------------------------------
# Input validation (Tampering / injection). Allow-list approach.
# --------------------------------------------------------------------------

class ValidationError(Exception):
    """Raised by validators with a user-friendly message."""


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
_STUDENT_ID = re.compile(r"^\d{6,10}$")


def clean_text(value, label, min_len, max_len, multiline=False):
    """Trim, normalise newlines, strip control characters and enforce length."""
    value = (value or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    value = _CONTROL.sub("", value)
    if not multiline:
        value = " ".join(value.split())
    if len(value) < min_len:
        raise ValidationError(f"{label} must be at least {min_len} characters.")
    if len(value) > max_len:
        raise ValidationError(f"{label} must be at most {max_len} characters.")
    return value


def clean_email(value, allowed_domain=None):
    value = (value or "").strip().lower()
    if not _EMAIL.match(value) or ".." in value:
        raise ValidationError("Enter a valid email address.")
    if allowed_domain and not value.endswith("@" + allowed_domain.lower()):
        raise ValidationError(f"Use your @{allowed_domain} email address.")
    return value


def clean_student_id(value):
    value = (value or "").strip()
    if not _STUDENT_ID.match(value):
        raise ValidationError("Student ID must be 6-10 digits.")
    return value


def clean_choice(value, allowed, label):
    if value not in allowed:
        raise ValidationError(f"Choose a valid {label}.")
    return value


def clean_int(value, label, minimum=1):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{label} is invalid.")
    if number < minimum:
        raise ValidationError(f"{label} is invalid.")
    return number


class Validator:
    """Collects field errors so a form can show every problem at once."""

    def __init__(self):
        self.errors = {}

    def check(self, field, func, *args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValidationError as exc:
            self.errors[field] = str(exc)
            return None

    @property
    def ok(self):
        return not self.errors


# --------------------------------------------------------------------------
# Access control (Elevation of Privilege)
# --------------------------------------------------------------------------

def login_required(view):
    """Require an authenticated, active user."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    """Require one of the given roles. The role is read from the DATABASE row
    loaded for this request - never from the cookie or a form field."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.get("user") is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] not in roles:
                from . import audit
                audit.record("access_denied", target=request.path,
                             detail=f"role {g.user['role']} not allowed")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# --------------------------------------------------------------------------
# HTTP security headers (Information Disclosure / clickjacking / XSS)
# --------------------------------------------------------------------------

def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if not request.path.startswith("/static/"):
        # Sensitive pages must not be stored by browsers or shared caches.
        response.headers["Cache-Control"] = "no-store"
    if current_app.config["ENV_NAME"] == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
