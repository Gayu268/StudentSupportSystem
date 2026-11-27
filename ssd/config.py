"""Configuration loading.

Secrets are NEVER hard-coded. In production they must come from environment
variables. In development they are generated once and stored in the
git-ignored ``instance/`` folder with owner-only file permissions.
"""
import os
import secrets
from datetime import timedelta

from cryptography.fernet import Fernet

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


def _persisted_secret(instance_path, filename, generator):
    """Return a development secret, generating and saving it on first use."""
    path = os.path.join(instance_path, filename)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    value = generator()
    # Create the file with 0600 so only the owner can read it (no-op on Windows).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value)
    return value


def load(app, overrides=None):
    """Populate ``app.config`` from defaults, environment and test overrides."""
    os.makedirs(app.instance_path, exist_ok=True)
    env = os.environ.get("SSD_ENV", "development")
    app.config.update(
        ENV_NAME=env,
        SECRET_KEY=os.environ.get("SSD_SECRET_KEY"),
        # Comma separated Fernet keys. First key encrypts, all keys can decrypt
        # (this allows key rotation without downtime).
        ENCRYPTION_KEYS=os.environ.get("SSD_ENCRYPTION_KEYS"),
        # Three SEPARATE databases (identity / case data / audit trail).
        USERS_DB=os.path.join(app.instance_path, "users.db"),
        CASES_DB=os.path.join(app.instance_path, "cases.db"),
        AUDIT_DB=os.path.join(app.instance_path, "audit.db"),
        # Session / cookie hardening
        SESSION_COOKIE_NAME="ssd_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=(env == "production"),  # requires HTTPS in production
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),  # idle timeout
        ABSOLUTE_SESSION_SECONDS=8 * 3600,  # hard limit even if active
        MAX_CONTENT_LENGTH=64 * 1024,  # reject large bodies (DoS)
        # Brute-force protection
        MAX_FAILED_LOGINS=5,
        LOCKOUT_MINUTES=15,
        LOGIN_RATE_LIMIT=(20, 300),  # 20 attempts / 5 min / IP
        REGISTER_RATE_LIMIT=(10, 3600),
        PASSWORD_MIN_LENGTH=12,
        ALLOWED_EMAIL_DOMAIN=os.environ.get("SSD_ALLOWED_EMAIL_DOMAIN") or None,
        PER_PAGE=15,
    )
    if overrides:
        app.config.update(overrides)

    # Fill in any secret that is still missing.
    if not app.config.get("SECRET_KEY"):
        if env == "production":
            raise RuntimeError("SSD_SECRET_KEY must be set in production")
        app.config["SECRET_KEY"] = _persisted_secret(
            app.instance_path, "secret_key", lambda: secrets.token_hex(32))
    if not app.config.get("ENCRYPTION_KEYS"):
        if env == "production":
            raise RuntimeError("SSD_ENCRYPTION_KEYS must be set in production")
        app.config["ENCRYPTION_KEYS"] = _persisted_secret(
            app.instance_path, "encryption.key", lambda: Fernet.generate_key().decode())
