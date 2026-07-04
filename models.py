"""
models.py — SQLAlchemy models.

Using the ORM everywhere means every query is automatically parameterized
-- this is the primary defense against SQL injection (OWASP A03:2021).
We never build SQL with string concatenation/f-strings anywhere in this app.
"""

import uuid
from datetime import datetime

import bcrypt
from .extensions import db


def utcnow():
    # NOTE: intentionally naive (no tzinfo). SQLite has no native timezone
    # type, so SQLAlchemy round-trips DateTime columns as naive UTC. Mixing
    # naive and aware datetimes raises TypeError on comparison, so every
    # datetime in this app is naive UTC, consistently, end to end.
    return datetime.utcnow()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")  # 'user' | 'admin'
    created_at = db.Column(db.DateTime, default=utcnow)

    # Account lockout bookkeeping (defense-in-depth against brute force)
    failed_login_count = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime, nullable=True)

    def set_password(self, plaintext: str) -> None:
        hashed = bcrypt.hashpw(plaintext.encode("utf-8"), bcrypt.gensalt(rounds=12))
        self.password_hash = hashed.decode("utf-8")

    def check_password(self, plaintext: str) -> bool:
        try:
            return bcrypt.checkpw(plaintext.encode("utf-8"), self.password_hash.encode("utf-8"))
        except ValueError:
            return False

    def is_locked(self) -> bool:
        return bool(self.lockout_until and self.lockout_until > utcnow())

    def to_public_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at.isoformat(),
        }


class TokenBlocklist(db.Model):
    """Revoked JWTs (used on logout) — checked on every protected request."""

    __tablename__ = "token_blocklist"

    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), nullable=False, index=True, unique=True)
    token_type = db.Column(db.String(10), nullable=False)  # access | refresh
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow)


SEVERITY_LEVELS = ("low", "medium", "high", "critical")

EVENT_TYPES = (
    "SQLI_ATTEMPT",
    "XSS_ATTEMPT",
    "PATH_TRAVERSAL_ATTEMPT",
    "COMMAND_INJECTION_ATTEMPT",
    "BRUTE_FORCE_LOGIN",
    "ACCOUNT_LOCKOUT",
    "AUTH_FAILURE",
    "INVALID_OR_REVOKED_TOKEN",
    "RATE_LIMIT_EXCEEDED",
    "SUSPICIOUS_USER_AGENT",
    "PRIVILEGE_ESCALATION_ATTEMPT",
    "CSRF_VALIDATION_FAILURE",
)


class SecurityEvent(db.Model):
    """
    Every suspicious action anywhere in the app is recorded here with rich
    metadata. This is what powers the monitoring dashboard and directly
    addresses OWASP A09:2021 (Security Logging & Monitoring Failures) —
    the most commonly *skipped* control in student/portfolio projects.
    """

    __tablename__ = "security_events"

    id = db.Column(db.Integer, primary_key=True)
    request_id = db.Column(db.String(36), default=lambda: str(uuid.uuid4()), index=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)

    event_type = db.Column(db.String(40), nullable=False, index=True)
    severity = db.Column(db.String(10), nullable=False, default="low", index=True)

    # Network / client metadata
    source_ip = db.Column(db.String(64), nullable=False, index=True)
    user_agent = db.Column(db.String(300))

    # Request metadata
    http_method = db.Column(db.String(10))
    endpoint = db.Column(db.String(200))
    matched_rule = db.Column(db.String(120))       # which detector/regex fired
    payload_snippet = db.Column(db.Text)            # truncated, escaped on render

    # Identity metadata (nullable — most attacks are unauthenticated)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username_attempted = db.Column(db.String(64), nullable=True)

    # Triage
    reviewed = db.Column(db.Boolean, default=False)
    notes = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "request_id": self.request_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
            "http_method": self.http_method,
            "endpoint": self.endpoint,
            "matched_rule": self.matched_rule,
            "payload_snippet": self.payload_snippet,
            "user_id": self.user_id,
            "username_attempted": self.username_attempted,
            "reviewed": self.reviewed,
            "notes": self.notes,
        }
