import hashlib
import hmac
import math
import os
import re
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from email.message import EmailMessage

import click
from dotenv import load_dotenv
from flask import (
    Flask, flash, redirect, render_template,
    request, session, url_for, has_request_context
)
from flask_login import (
    LoginManager, UserMixin, current_user, login_fresh,
    login_required, login_user, logout_user
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert as pg_insert, JSONB
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from otp_security import (
    generate_otp, hash_otp, otp_expiration_time, verify_otp
)
from security_settings import (
    MIN_USERNAME_LENGTH, MAX_USERNAME_LENGTH, MAX_NAME_LENGTH,
    FORGOT_PASSWORD_THRESHOLD, MIN_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH, OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS,
    OTP_MAX_RESENDS, OTP_RESEND_COOLDOWN_SECONDS,
    OTP_RESEND_WINDOW_MINUTES, LOGIN_LOCKOUT_TIERS,
    IP_BLOCK_THRESHOLD, IP_FAILURE_WINDOW_MINUTES,
    IP_BLOCK_DURATION_MINUTES
)

# ==========================================================
# CONFIGURATION
# ==========================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY"),
    SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL"),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv(
        "COOKIE_SECURE", "false"
    ).lower() == "true",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,
    MAIL_SERVER=os.getenv(
        "MAIL_SERVER", os.getenv("SMTP_HOST", "")
    ),
    MAIL_PORT=int(os.getenv(
        "MAIL_PORT", os.getenv("SMTP_PORT", "587")
    )),
    MAIL_USERNAME=os.getenv(
        "MAIL_USERNAME", os.getenv("SMTP_USER", "")
    ),
    MAIL_PASSWORD=os.getenv(
        "MAIL_PASSWORD", os.getenv("SMTP_PASSWORD", "")
    ),
    MAIL_FROM=(
        os.getenv("MAIL_FROM")
        or os.getenv("MAIL_USERNAME")
        or os.getenv("SMTP_USER", "")
    ),
    APP_BASE_URL=os.getenv(
        "APP_BASE_URL", "http://localhost:5001"
    ).rstrip("/")
)

app.config["REMEMBER_COOKIE_SECURE"] = (
    app.config["SESSION_COOKIE_SECURE"]
)

if not app.config["SECRET_KEY"] or not app.config["SQLALCHEMY_DATABASE_URI"]:
    raise RuntimeError(
        "Set SECRET_KEY and DATABASE_URL in .env first."
    )

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# ==========================================================
# SECURITY SETTINGS
# ==========================================================

STUDIO_TIMEZONE = ZoneInfo("Asia/Manila")


def studio_now():
    """Local Manila wall-clock time for date/time booking columns."""
    return datetime.now(STUDIO_TIMEZONE).replace(tzinfo=None)


SERVICES = (
    "Custom Tailoring",
    "Fitting Session",
    "Wedding Gown Consultation",
    "Suit Measurement"
)

EMAIL_PATTERN = re.compile(
    r"^[^\s@]+@[^\s@]+\.[^\s@]+$"
)
USERNAME_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9]{5,19}$"
)

FULL_NAME_PATTERN = re.compile(
    r"[A-Za-z]+(?: [A-Za-z]+)*"
)


def full_name_error(value):
    """Return the first exact registration name error, or None."""
    if not isinstance(value, str) or not value:
        return "Full Name is required."
    if len(value) < 2 or len(value) > MAX_NAME_LENGTH:
        return f"Full Name must be 2-{MAX_NAME_LENGTH} characters."
    if "  " in value:
        return "Double space is not allowed in Full Name."
    if any(character.isdigit() for character in value):
        return "Numbers are not allowed in Full Name."
    if re.search(r"[^A-Za-z ]", value):
        return "Special characters are not allowed in Full Name."
    if re.search(r"([A-Za-z])\1\1", value, flags=re.IGNORECASE):
        return "Three consecutive identical letters are not allowed."
    if value.isupper():
        return "Do not use all capital letters in Full Name."
    if not FULL_NAME_PATTERN.fullmatch(value):
        return "Full Name must contain letters and single spaces only."
    if value != value.title():
        return "First letter of each name must be capital."
    return None


def valid_full_name(value):
    return full_name_error(value) is None

def valid_username(value):
    return bool(
        isinstance(value, str)
        and MIN_USERNAME_LENGTH <= len(value) <= MAX_USERNAME_LENGTH
        and USERNAME_PATTERN.fullmatch(value)
    )


def user_for_login_identifier(value):
    """Accept usernames and existing email credentials."""
    if "@" in value:
        return User.query.filter_by(
            email=value.lower()
        ).first()

    return User.query.filter_by(
        username=value.lower()
    ).first()


LOGIN_FAILURE_WINDOW = timedelta(minutes=15)
IP_FAILED_LOGIN_LIMIT = IP_BLOCK_THRESHOLD
IP_FAILURE_WINDOW_SECONDS = IP_FAILURE_WINDOW_MINUTES * 60
IP_BLOCK_SECONDS = IP_BLOCK_DURATION_MINUTES * 60

CHALLENGE_MAX_AGE_SECONDS = 1200
RESET_GRANT_SECONDS = 300

# ==========================================================
# DATABASE MODELS
# ==========================================================

class User(UserMixin, db.Model):
    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    username = db.Column(
        db.String(20), unique=True, nullable=False
    )
    email = db.Column(
        db.String(120), unique=True, nullable=False
    )
    # Client personal information (nullable for previously registered users).
    client_id_number = db.Column(db.String(9), unique=True, nullable=True)
    first_name = db.Column(db.String(24), nullable=True)
    middle_name = db.Column(db.String(24), nullable=True)
    family_name = db.Column(db.String(24), nullable=True)
    name_extension = db.Column(db.String(12), nullable=True)
    birthdate = db.Column(db.Date, nullable=True)
    street = db.Column(db.String(50), nullable=True)
    barangay = db.Column(db.String(50), nullable=True)
    city = db.Column(db.String(50), nullable=True)
    province = db.Column(db.String(50), nullable=True)
    country = db.Column(db.String(50), nullable=True)
    zip_code = db.Column(db.String(4), nullable=True)
    privacy_consented_at = db.Column(db.DateTime(timezone=True), nullable=True)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(
        db.String(20), nullable=False, default="client"
    )
    email_verified_at = db.Column(db.DateTime(timezone=True))
    email_verification_required = db.Column(
        db.Boolean, nullable=False, default=False
    )

    appointments = db.relationship(
        "Appointment", backref="client", lazy=True
    )


class Appointment(db.Model):
    __tablename__ = "appointment"

    id = db.Column(db.Integer, primary_key=True)
    service = db.Column(db.String(100), nullable=False)
    date = db.Column(db.String(20), nullable=False)
    time = db.Column(db.String(20), nullable=False)
    notes = db.Column(db.Text)
    status = db.Column(db.String(20), default="Confirmed")
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )


class LoginGuard(db.Model):
    __tablename__ = "login_guard"

    identity_hash = db.Column(
        db.String(64), primary_key=True
    )
    failed_attempts = db.Column(
        db.Integer, nullable=False, default=0
    )
    last_failed_at = db.Column(db.DateTime)
    locked_until = db.Column(db.DateTime)


class IPLoginGuard(db.Model):
    __tablename__ = "ip_login_guard"

    ip_hash = db.Column(db.String(64), primary_key=True)
    failed_at = db.Column(
        JSONB, nullable=False, default=list
    )
    blocked_until = db.Column(db.DateTime(timezone=True))


class SecurityAudit(db.Model):
    __tablename__ = "security_audit_log"

    id = db.Column(
        db.BigInteger, primary_key=True, autoincrement=True
    )
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.current_timestamp(),
        index=True
    )
    event_type = db.Column(
        db.String(48), nullable=False, index=True
    )
    success = db.Column(db.Boolean, nullable=False)
    user_id = db.Column(db.Integer, nullable=True)
    identity_hash = db.Column(db.String(64), nullable=True)
    ip_hash = db.Column(db.String(64), nullable=True)
    username_typed = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    details = db.Column(
        db.String(120), nullable=False, default=""
    )


class EmailOTP(db.Model):
    __tablename__ = "email_otps"

    id = db.Column(db.BigInteger, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )
    purpose = db.Column(db.String(20), nullable=False)
    otp_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.current_timestamp()
    )
    expires_at = db.Column(
        db.DateTime(timezone=True), nullable=False
    )
    failed_attempts = db.Column(
        db.SmallInteger, nullable=False, default=0
    )
    is_resend = db.Column(
        db.Boolean, nullable=False, default=False
    )
    used_at = db.Column(db.DateTime(timezone=True))
    invalidated_at = db.Column(db.DateTime(timezone=True))


class PasswordHistory(db.Model):
    __tablename__ = "password_history"

    id = db.Column(
        db.BigInteger, primary_key=True, autoincrement=True
    )
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    password_hash = db.Column(
        db.String(255), nullable=False
    )
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=db.func.current_timestamp()
    )


# ==========================================================
# PASSWORD STRENGTH AND HISTORY
# ==========================================================

def password_strength(value):
    if not isinstance(value, str):
        return "Weak"

    if not MIN_PASSWORD_LENGTH <= len(value) <= MAX_PASSWORD_LENGTH:
        return "Weak"

    required = (
        re.search("[a-z]", value),
        re.search("[A-Z]", value),
        re.search("[0-9]", value),
        re.search("[^A-Za-z0-9]", value)
    )

    if not all(required):
        return "Weak"

    if len(value) >= 12:
        return "Strong"

    return "Medium"


def is_recent_password(user, candidate):
    if check_password_hash(user.password_hash, candidate):
        return True

    previous = db.session.scalars(
        db.select(PasswordHistory.password_hash)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.id.desc())
        .limit(3)
    ).all()

    return any(
        check_password_hash(old_hash, candidate)
        for old_hash in previous
    )


def save_previous_password(user):
    db.session.add(
        PasswordHistory(
            user_id=user.id,
            password_hash=user.password_hash
        )
    )
    db.session.flush()

    stale_ids = db.session.scalars(
        db.select(PasswordHistory.id)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.id.desc())
        .offset(3)
    ).all()

    if stale_ids:
        db.session.execute(
            db.delete(PasswordHistory)
            .where(PasswordHistory.id.in_(stale_ids))
        )


# ==========================================================
# USER AND SESSION HELPERS
# ==========================================================

@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (ValueError, TypeError):
        return None


def home_for(user):
    if user.role == "admin":
        return "admin_dashboard"
    return "client_dashboard"


def now_utc():
    return datetime.now(timezone.utc)


def now_naive_utc():
    return now_utc().replace(tzinfo=None)


def password_fingerprint(user):
    return hashlib.sha256(
        user.password_hash.encode("utf-8")
    ).hexdigest()


# ==========================================================
# LOGIN LOCKOUT
# ==========================================================

def guard_key(email):
    return hmac.new(
        app.config["SECRET_KEY"].encode("utf-8"),
        email.strip().lower().encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def get_guard_for_update(email):
    key = guard_key(email)

    db.session.execute(
        pg_insert(LoginGuard)
        .values(identity_hash=key, failed_attempts=0)
        .on_conflict_do_nothing(
            index_elements=["identity_hash"]
        )
    )

    return db.session.execute(
        db.select(LoginGuard)
        .where(LoginGuard.identity_hash == key)
        .with_for_update()
    ).scalar_one()


def lock_seconds_left(guard):
    if guard is None or guard.locked_until is None:
        return 0

    remaining = (
        guard.locked_until - now_naive_utc()
    ).total_seconds()

    return max(0, math.ceil(remaining))


def lockout_duration(attempts):
    if attempts >= 9:
        return LOGIN_LOCKOUT_TIERS[9]

    return LOGIN_LOCKOUT_TIERS.get(attempts, 0)


# ==========================================================
# IP BLOCKING
# ==========================================================

def client_ip_hash():
    ip = request.remote_addr or "unknown"

    return hmac.new(
        app.config["SECRET_KEY"].encode("utf-8"),
        ("ip-login:" + ip).encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def get_ip_guard_for_update():
    key = client_ip_hash()

    db.session.execute(
        pg_insert(IPLoginGuard)
        .values(ip_hash=key, failed_at=[])
        .on_conflict_do_nothing(
            index_elements=["ip_hash"]
        )
    )

    return db.session.execute(
        db.select(IPLoginGuard)
        .where(IPLoginGuard.ip_hash == key)
        .with_for_update()
    ).scalar_one()


def ip_lock_seconds_left(ip_guard, now=None):
    if ip_guard is None or ip_guard.blocked_until is None:
        return 0

    now = now if now is not None else now_utc()

    remaining = (
        ip_guard.blocked_until - now
    ).total_seconds()

    return max(0, math.ceil(remaining))


def register_ip_failed_password(ip_guard, now=None):
    now = now if now is not None else now_utc()
    earliest = (
        now.timestamp() - IP_FAILURE_WINDOW_SECONDS
    )

    events = [
        timestamp
        for timestamp in (ip_guard.failed_at or [])
        if isinstance(timestamp, (int, float))
        and earliest < timestamp <= now.timestamp()
    ]

    events.append(now.timestamp())
    ip_guard.failed_at = events

    if len(events) >= IP_FAILED_LOGIN_LIMIT:
        ip_guard.blocked_until = (
            now + timedelta(seconds=IP_BLOCK_SECONDS)
        )
        return IP_BLOCK_SECONDS

    return 0


def ip_block_message(seconds):
    return (
        "Too many incorrect sign-ins from this network. "
        f"Try again in {seconds} seconds."
    )


# ==========================================================
# SECURITY AUDIT LOGGING
# ==========================================================

AUDIT_EVENT_ALIASES = {
    "ACCOUNT_REGISTERED": "REGISTERED",
    "OTP_EMAIL_SENT": "OTP_SENT",
    "OTP_REJECTED": "OTP_FAILED",
    "CAPTCHA_REJECTED": "CAPTCHA_FAILED"
}


def audit_event(
    event_type, *, success, user=None, email=None,
    details="", username_typed=None
):
    account_email = (
        email or (user.email if user is not None else None)
    )

    if has_request_context():
        ip_address = request.remote_addr or "unknown"
        user_agent = (
            request.headers.get("User-Agent") or ""
        )[:512]
        protected_ip = client_ip_hash()

        if username_typed is not None:
            attempted_username = username_typed

        elif request.endpoint in (
            "login", "register", "forgot_password"
        ):
            attempted_username = (
                request.form.get("email") or account_email
            )
        else:
            attempted_username = account_email
    else:
        ip_address = None
        user_agent = None
        protected_ip = None
        attempted_username = (
            username_typed
            if username_typed is not None
            else account_email
        )

    if attempted_username is not None:
        attempted_username = str(
            attempted_username
        )[:1024]

    safe_details = str(
        details if details is not None else ""
    )[:120]

    record_values = {
        "success": bool(success),
        "user_id": user.id if user is not None else None,
        "identity_hash": (
            guard_key(account_email)
            if account_email else None
        ),
        "ip_hash": protected_ip,
        "username_typed": attempted_username,
        "ip_address": ip_address,
        "user_agent": user_agent,
        "details": safe_details
    }

    db.session.add(
        SecurityAudit(
            event_type=event_type,
            **record_values
        )
    )

    canonical_event = AUDIT_EVENT_ALIASES.get(
        event_type
    )

    if (
        canonical_event is not None
        and canonical_event != event_type
    ):
        db.session.add(
            SecurityAudit(
                event_type=canonical_event,
                **record_values
            )
        )


def audit_commit(
    event_type, *, success, user=None,
    email=None, details=""
):
    audit_event(
        event_type,
        success=success,
        user=user,
        email=email,
        details=details
    )
    db.session.commit()


# ==========================================================
# SMTP EMAIL
# ==========================================================

def email_is_configured():
    required = (
        "MAIL_SERVER",
        "MAIL_USERNAME",
        "MAIL_PASSWORD",
        "MAIL_FROM"
    )
    return all(app.config.get(key) for key in required)


def smtp_send(message):
    if not email_is_configured():
        raise RuntimeError(
            "SMTP settings are missing from .env."
        )

    host = app.config["MAIL_SERVER"]
    port = app.config["MAIL_PORT"]
    context = ssl.create_default_context()

    if port == 465:
        with smtplib.SMTP_SSL(
            host, port, context=context, timeout=20
        ) as mail:
            mail.login(
                app.config["MAIL_USERNAME"],
                app.config["MAIL_PASSWORD"]
            )
            mail.send_message(message)
    else:
        with smtplib.SMTP(
            host, port, timeout=20
        ) as mail:
            mail.ehlo()
            mail.starttls(context=context)
            mail.ehlo()
            mail.login(
                app.config["MAIL_USERNAME"],
                app.config["MAIL_PASSWORD"]
            )
            mail.send_message(message)


def send_otp_email(user, purpose, code):
    descriptions = {
        "register": "Verify your Atelier account",
        "login": "Your Atelier sign-in code",
        "reset": "Reset your Atelier password"
    }

    if purpose not in descriptions:
        raise ValueError("Unknown OTP purpose.")

    message = EmailMessage()
    message["From"] = app.config["MAIL_FROM"]
    message["To"] = user.email
    message["Subject"] = (
        "Atelier Studio | " + descriptions[purpose]
    )

    message.set_content(
        f"Hello {user.full_name},\n\n"
        f"Your {purpose} verification code is: {code}\n\n"
        f"This code expires in {OTP_EXPIRY_MINUTES} minutes. "
        "Do not share it with anyone.\n\n"
        "If you did not request this, ignore this email.\n\n"
        "Atelier Studio"
    )
    smtp_send(message)


def send_password_changed_email(user):
    message = EmailMessage()
    message["From"] = app.config["MAIL_FROM"]
    message["To"] = user.email
    message["Subject"] = (
        "Atelier Studio | Your password was changed"
    )
    message.set_content(
        f"Hello {user.full_name},\n\n"
        "Your Atelier account password was changed.\n\n"
        "If you did not make this change, "
        "contact the studio immediately.\n\n"
        "Atelier Studio"
    )
    smtp_send(message)


# ==========================================================
# OTP ISSUANCE
# ==========================================================

def newest_otp(user_id, purpose):
    return db.session.execute(
        db.select(EmailOTP)
        .where(
            EmailOTP.user_id == user_id,
            EmailOTP.purpose == purpose
        )
        .order_by(
            EmailOTP.created_at.desc(),
            EmailOTP.id.desc()
        )
        .limit(1)
    ).scalar_one_or_none()


def cooldown_seconds(user_id, purpose):
    latest = newest_otp(user_id, purpose)

    if latest is None or latest.used_at is not None:
        return 0

    limit = latest.created_at + timedelta(
        seconds=OTP_RESEND_COOLDOWN_SECONDS
    )

    return max(
        0,
        math.ceil((limit - now_utc()).total_seconds())
    )


def issue_otp(user, purpose, *, resend=False):
    if purpose not in ("register", "login", "reset"):
        raise ValueError("Unsupported OTP purpose.")

    db.session.execute(
        db.select(User.id)
        .where(User.id == user.id)
        .with_for_update()
    ).scalar_one()

    now = now_utc()
    latest = newest_otp(user.id, purpose)

    if latest is not None:
        active = (
            latest.used_at is None
            and latest.invalidated_at is None
            and latest.expires_at > now
            and latest.failed_attempts < OTP_MAX_ATTEMPTS
        )
        age = (now - latest.created_at).total_seconds()

        if active and not resend:
            db.session.commit()
            return "existing", None

        if (
            latest.used_at is None
            and age < OTP_RESEND_COOLDOWN_SECONDS
        ):
            db.session.commit()
            return "wait", None

    is_resend = (
        resend or (
            latest is not None and latest.used_at is None
        )
    )

    if is_resend:
        window_start = now - timedelta(
            minutes=OTP_RESEND_WINDOW_MINUTES
        )

        resend_count = db.session.scalar(
            db.select(func.count(EmailOTP.id))
            .where(
                EmailOTP.user_id == user.id,
                EmailOTP.purpose == purpose,
                EmailOTP.is_resend.is_(True),
                EmailOTP.created_at >= window_start
            )
        ) or 0

        if resend_count >= OTP_MAX_RESENDS:
            db.session.commit()
            return "limit", None

    if (
        latest is not None
        and latest.used_at is None
        and latest.invalidated_at is None
    ):
        latest.invalidated_at = now
        db.session.flush()

    code = generate_otp()

    db.session.add(
        EmailOTP(
            user_id=user.id,
            purpose=purpose,
            otp_hash=hash_otp(
                user.id, purpose, code
            ),
            expires_at=otp_expiration_time(),
            failed_attempts=0,
            is_resend=bool(is_resend)
        )
    )

    db.session.commit()
    return "sent", code


def send_issued_code(user, purpose, code):
    try:
        send_otp_email(user, purpose, code)
        audit_commit(
            "OTP_EMAIL_SENT",
            success=True,
            user=user,
            details=purpose
        )
        flash(
            "A six-digit verification code "
            "was sent to your email.",
            "success"
        )
    except (
        OSError, smtplib.SMTPException,
        RuntimeError, ssl.SSLError
    ):
        app.logger.exception(
            "Failed to email %s OTP", purpose
        )
        audit_commit(
            "OTP_EMAIL_FAILED",
            success=False,
            user=user,
            details=purpose
        )
        flash(
            "The code email could not be delivered. "
            "Try resending when the countdown ends.",
            "danger"
        )


def verify_submitted_otp(user, purpose, code):
    db.session.execute(
        db.select(User.id)
        .where(User.id == user.id)
        .with_for_update()
    ).scalar_one()

    record = db.session.execute(
        db.select(EmailOTP)
        .where(
            EmailOTP.user_id == user.id,
            EmailOTP.purpose == purpose,
            EmailOTP.used_at.is_(None),
            EmailOTP.invalidated_at.is_(None)
        )
        .with_for_update()
    ).scalar_one_or_none()

    now = now_utc()

    if record is None:
        audit_event(
            "OTP_REJECTED", success=False,
            user=user, details=purpose + ": no active code"
        )
        db.session.commit()
        flash(
            "No active code found. Request another code.",
            "danger"
        )
        return False

    if now >= record.expires_at:
        record.invalidated_at = now
        audit_event(
            "OTP_REJECTED", success=False,
            user=user, details=purpose + ": expired"
        )
        db.session.commit()
        flash(
            "This code has expired. Request another code.",
            "danger"
        )
        return False

    if record.failed_attempts >= OTP_MAX_ATTEMPTS:
        record.invalidated_at = now
        audit_event(
            "OTP_REJECTED", success=False,
            user=user, details=purpose + ": attempts exceeded"
        )
        db.session.commit()
        flash(
            "Too many incorrect attempts. Request another code.",
            "danger"
        )
        return False

    if not verify_otp(
        user.id, purpose, code, record.otp_hash
    ):
        record.failed_attempts += 1
        remaining = OTP_MAX_ATTEMPTS - record.failed_attempts

        if remaining <= 0:
            record.invalidated_at = now

        audit_event(
            "OTP_REJECTED", success=False,
            user=user, details=purpose + ": incorrect"
        )
        db.session.commit()
        flash(
            f"Incorrect code. {max(0, remaining)} "
            "attempt(s) remaining.",
            "danger"
        )
        return False

    record.used_at = now

    if purpose == "register":
        user.email_verified_at = now
        audit_event(
            "ACCOUNT_VERIFIED",
            success=True,
            user=user,
            details="Registration email OTP verified"
        )

    audit_event(
        "OTP_VERIFIED",
        success=True,
        user=user,
        details=purpose
    )
    db.session.commit()
    return True


# ==========================================================
# PENDING LOGIN HELPERS
# ==========================================================

def clear_pending_login():
    for key in (
        "pending_login_user_id",
        "pending_login_at",
        "pending_login_password_stamp"
    ):
        session.pop(key, None)


def begin_pending_login(user):
    session["pending_login_user_id"] = user.id
    session["pending_login_at"] = int(now_utc().timestamp())
    session["pending_login_password_stamp"] = (
        password_fingerprint(user)
    )


def pending_login_user():
    user_id = session.get("pending_login_user_id")
    started = session.get("pending_login_at")
    stamp = session.get("pending_login_password_stamp")

    if not (
        isinstance(user_id, int)
        and isinstance(started, int)
        and isinstance(stamp, str)
    ):
        clear_pending_login()
        return None

    age = now_utc().timestamp() - started

    if not 0 <= age <= CHALLENGE_MAX_AGE_SECONDS:
        clear_pending_login()
        return None

    user = db.session.get(User, user_id)

    if (
        user is None
        or (
            user.email_verification_required
            and user.email_verified_at is None
        )
        or not hmac.compare_digest(
            stamp,
            password_fingerprint(user)
        )
    ):
        clear_pending_login()
        return None

    return user


def registration_verification_user():
    user_id = session.get(
        "pending_registration_verification"
    )

    if not isinstance(user_id, int):
        return None

    user = db.session.get(User, user_id)

    if (
        user
        and user.email_verification_required
        and user.email_verified_at is None
    ):
        return user

    return None


# ==========================================================
# RESET SESSION HELPERS
# ==========================================================

def clear_reset_flow():
    for key in (
        "pending_reset_user_id",
        "pending_reset_started",
        "reset_verified_user_id",
        "reset_verified_at",
        "reset_verified_password_stamp",
        "fake_reset_attempts"
    ):
        session.pop(key, None)


def pending_reset_state():
    started = session.get("pending_reset_started")
    user_id = session.get("pending_reset_user_id")

    if not (
        isinstance(started, int)
        and isinstance(user_id, int)
    ):
        clear_reset_flow()
        return False, None

    age = now_utc().timestamp() - started

    if not 0 <= age <= CHALLENGE_MAX_AGE_SECONDS:
        clear_reset_flow()
        return False, None

    user = (
        db.session.get(User, user_id)
        if user_id > 0 else None
    )
    return True, user


def reset_authorized_user():
    user_id = session.get("reset_verified_user_id")
    verified_at = session.get("reset_verified_at")
    stamp = session.get(
        "reset_verified_password_stamp"
    )

    if not (
        isinstance(user_id, int)
        and isinstance(verified_at, int)
        and isinstance(stamp, str)
    ):
        return None

    age = now_utc().timestamp() - verified_at

    if not 0 <= age <= RESET_GRANT_SECONDS:
        clear_reset_flow()
        return None

    user = db.session.get(User, user_id)

    if (
        user is None
        or not hmac.compare_digest(
            stamp,
            password_fingerprint(user)
        )
    ):
        clear_reset_flow()
        return None

    return user


# ==========================================================
# VERIFIED LOGIN SESSION PROTECTION
# ==========================================================

@app.before_request
def enforce_verified_login_session():
    if current_user.is_authenticated:
        valid = (
            login_fresh()
            and session.get(
                "otp_authenticated_user_id"
            ) == current_user.id
            and hmac.compare_digest(
                str(session.get(
                    "authenticated_password_stamp", ""
                )),
                password_fingerprint(current_user)
            )
        )

        if not valid:
            logout_user()
            session.pop("otp_authenticated_user_id", None)
            session.pop("authenticated_password_stamp", None)


# ==========================================================
# SECURITY HEADERS
# ==========================================================

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    protected_pages = (
        "login", "register", "verify_email",
        "verify_login", "forgot_password",
        "verify_security_answer", "verify_reset_otp",
        "change_password", "client_dashboard",
        "admin_dashboard", "admin_security_logs"
    )

    if request.endpoint in protected_pages:
        response.headers["Cache-Control"] = "no-store"

    return response


# ==========================================================
# CSRF ERROR HANDLING
# ==========================================================

@app.errorhandler(CSRFError)
def csrf_error(error):
    audit_commit(
        "CSRF_REJECTED",
        success=False,
        details="Missing, expired, or invalid CSRF token"
    )

    flash(
        "Your form expired. Refresh the page and try again.",
        "danger"
    )

    if current_user.is_authenticated:
        return redirect(
            url_for(home_for(current_user))
        )

    if request.path == "/register":
        return redirect(
            url_for("login", mode="register")
        )

    redirects = {
        "/verify-email": "verify_email",
        "/resend-verification-code": "verify_email",
        "/verify-login": "verify_login",
        "/resend-login-code": "verify_login",
        "/verify-security-answer": "verify_security_answer",
        "/verify-reset-otp": "verify_reset_otp",
        "/resend-reset-code": "verify_reset_otp",
        "/change-password": "change_password"
    }

    return redirect(
        url_for(redirects.get(request.path, "login"))
    )


# ==========================================================
# LOGIN
# ==========================================================

@app.route("/", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(
            url_for(home_for(current_user))
        )

    if request.method == "POST":
        clear_pending_login()

        ip_guard = get_ip_guard_for_update()
        ip_wait = ip_lock_seconds_left(ip_guard)

        if ip_wait:
            audit_event(
                "IP_BLOCK_DENIED",
                success=False,
                details="active IP block"
            )
            db.session.commit()
            flash(ip_block_message(ip_wait), "danger")
            return redirect(url_for("login"))

        identifier = (
            request.form.get("email") or ""
        ).strip().lower()

        password = request.form.get("password") or ""
        user = (
            user_for_login_identifier(identifier)
            if identifier else None
        )

        email = (
            user.email if user is not None else identifier
        )

        if not identifier or len(identifier) > 120:
            ip_block = register_ip_failed_password(ip_guard)

            audit_event(
                "LOGIN_FAILED",
                success=False,
                details="invalid sign-in identifier"
            )

            if ip_block:
                audit_event(
                    "IP_BLOCKED",
                    success=False,
                    details=(
                        f"{IP_BLOCK_THRESHOLD} failures in "
                        f"{IP_FAILURE_WINDOW_MINUTES} minutes"
                    )
                )

            db.session.commit()

            flash(
                ip_block_message(ip_block)
                if ip_block
                else "Invalid username or password.",
                "danger"
            )
            return redirect(url_for("login"))

        session["lockout_identity"] = identifier
        guard = get_guard_for_update(email)

        now = now_naive_utc()
        remaining_lock = lock_seconds_left(guard)

        if remaining_lock > 0:
            audit_event(
                "ACCOUNT_LOCK_DENIED",
                success=False,
                email=email,
                details="active account lock"
            )
            db.session.commit()

            flash(
                "Too many failed attempts. "
                f"Try again in {remaining_lock} seconds.",
                "danger"
            )
            return redirect(url_for("login"))

        if (
            guard.last_failed_at
            and now - guard.last_failed_at
            >= LOGIN_FAILURE_WINDOW
        ):
            guard.failed_attempts = 0
            guard.last_failed_at = None

        guard.locked_until = None

        if user and check_password_hash(
            user.password_hash, password
        ):
            audit_event(
                "PASSWORD_ACCEPTED",
                success=True,
                user=user
            )
            db.session.commit()
            session.pop("lockout_identity", None)

            if (
                user.email_verification_required
                and user.email_verified_at is None
            ):
                session[
                    "pending_registration_verification"
                ] = user.id
                flash(
                    "Verify your email before signing in.",
                    "danger"
                )
                return redirect(url_for("verify_email"))

            if not email_is_configured():
                flash(
                    "Email sign-in verification "
                    "is unavailable. Check SMTP settings.",
                    "danger"
                )
                return redirect(url_for("login"))

            begin_pending_login(user)
            status, code = issue_otp(user, "login")

            if status == "sent":
                send_issued_code(user, "login", code)
            elif status == "existing":
                flash(
                    "Use the code already emailed to you, "
                    "or select Resend Code.",
                    "success"
                )
            elif status == "wait":
                flash(
                    "Wait for the resend countdown "
                    "before requesting a new code.",
                    "danger"
                )
            else:
                flash(
                    "OTP resend limit reached. "
                    "Try again later.",
                    "danger"
                )

            return redirect(url_for("verify_login"))

        guard.failed_attempts += 1
        guard.last_failed_at = now

        duration = lockout_duration(
            guard.failed_attempts
        )

        if duration:
            guard.locked_until = (
                now + timedelta(seconds=duration)
            )

        ip_block = register_ip_failed_password(ip_guard)

        audit_event(
            "LOGIN_FAILED",
            success=False,
            user=user,
            email=email,
            details="bad credentials"
        )

        if duration:
            audit_event(
                "ACCOUNT_LOCKED",
                success=False,
                user=user,
                email=email,
                details=(
                    f"{guard.failed_attempts} failures; "
                    f"{duration}s"
                )
            )

        if guard.failed_attempts in (3, 6, 9):
            tier_number = {
                3: 1, 6: 2, 9: 3
            }[guard.failed_attempts]

            audit_event(
                f"LOCKOUT_TIER_{tier_number}",
                success=False,
                user=user,
                email=email,
                details=(
                    f"Tier {tier_number}; "
                    f"{guard.failed_attempts} failures"
                )
            )

        if ip_block:
            audit_event(
                "IP_BLOCKED",
                success=False,
                user=user,
                email=email,
                details=(
                    f"{IP_BLOCK_THRESHOLD} failures in "
                    f"{IP_FAILURE_WINDOW_MINUTES} minutes"
                )
            )

        db.session.commit()


        if ip_block:
            flash(ip_block_message(ip_block), "danger")
        elif duration:
            flash(
                "Too many failed attempts. "
                f"Try again in {duration} seconds.",
                "danger"
            )
        else:
            next_tier = next(
                (
                    threshold
                    for threshold in LOGIN_LOCKOUT_TIERS
                    if threshold > guard.failed_attempts
                ),
                9
            )

            flash(
                "Invalid username or password. "
                f"{next_tier - guard.failed_attempts} "
                "attempt(s) before the next lockout.",
                "danger"
            )

        return redirect(url_for("login"))

    identity = session.get("lockout_identity", "")
    identity_user = (
        user_for_login_identifier(identity)
        if identity else None
    )

    guard_identity = (
        identity_user.email
        if identity_user is not None else identity
    )


    guard = (
        db.session.get(
            LoginGuard, guard_key(guard_identity)
        )
        if guard_identity else None
    )

    seconds = lock_seconds_left(guard)

    return render_template(
        "login.html",
        last_login_email=identity if seconds else "",
        locked_email=identity if seconds else "",
        lock_seconds=seconds,
        show_forgot_password=bool(
            guard is not None
            and guard.failed_attempts
            >= FORGOT_PASSWORD_THRESHOLD
        ),
        question_bank=QUESTIONS,
        max_name_length=MAX_NAME_LENGTH
    )


# ==========================================================
# LIVE USERNAME AVAILABILITY
# ==========================================================

@app.route("/check-username", methods=["GET"])
def check_username():
    from flask import jsonify

    username = (
        request.args.get("username") or ""
    ).strip().lower()

    if not valid_username(username):
        return jsonify(
            valid=False,
            available=False,
            message=(
                f"Use {MIN_USERNAME_LENGTH}-"
                f"{MAX_USERNAME_LENGTH} letters and "
                "digits, starting with a letter."
            )
        )

    taken = db.session.scalar(
        db.select(User.id)
        .where(User.username == username)
        .limit(1)
    ) is not None

    response = jsonify(
        valid=True,
        available=not taken,
        message=(
            "Username is available."
            if not taken
            else "Username is already taken."
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return response


# ==========================================================
# REGISTRATION
# ==========================================================

@app.route("/register", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(
            url_for(home_for(current_user))
        )

    from datetime import date

    # Collect personal information separately. The original full_name
    # column remains populated for existing dashboards and emails.
    personal = {
        key: (request.form.get(key) or "").strip()
        for key in (
            "client_id_number", "first_name", "middle_name",
            "family_name", "name_extension", "birthdate",
            "street", "barangay", "city", "province",
            "country", "zip_code"
        )
    }

    # The extension selection is either Jr./Sr. or Other + Roman numerals.
    extension_was_other = personal["name_extension"] == "Other"
    if extension_was_other:
        personal["name_extension"] = (
            request.form.get("name_extension_other") or ""
        ).strip()

    name = " ".join(part for part in (
        personal["first_name"], personal["middle_name"],
        personal["family_name"]
    ) if part)
    if personal["name_extension"]:
        name += " " + personal["name_extension"]

    email = (
        request.form.get("email") or ""
    ).strip().lower()
    username = (
        request.form.get("username") or ""
    ).strip().lower()

    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""

    accepted = request.form.get(
        "accept_terms"
    ) in ("yes", "on", "true", "1")

    security_answers = collect_security_answers(
        request.form
    )

    # Save a field-specific error so the redirected registration
    # page can display it directly below the corresponding input.
    def reject(field, message):
        session["atelier_registration_field_error"] = {
            "field": field,
            "message": message
        }

    session.pop("atelier_registration_field_error", None)

    def validate_personal():
        """Check every newly required field on the server."""
        if not re.fullmatch(r"[0-9]{4}-[0-9]{4}", personal["client_id_number"]):
            return "client_id_number", "ID Number must follow xxxx-xxxx."

        if User.query.filter_by(client_id_number=personal["client_id_number"]).first():
            return "client_id_number", "This ID Number is already registered."

        for key, label, required in (
            ("first_name", "First Name", True),
            ("middle_name", "Middle Name", False),
            ("family_name", "Family Name", True),
        ):
            value = personal[key]
            if not value and not required:
                continue
            issue = full_name_error(value)
            if issue:
                return key, issue.replace("Full Name", label)

        if extension_was_other and personal["name_extension"] not in ("I", "II", "III", "IV", "IX", "X"):
            return "name_extension_other", "Enter a valid Roman numeral: I, II, III, IV, IX or X."
        if personal["name_extension"] not in ("", "Jr.", "Sr.", "I", "II", "III", "IV", "IX", "X"):
            return "name_extension", "Choose a valid name extension."

        try:
            birthday = date.fromisoformat(personal["birthdate"])
        except ValueError:
            return "birthdate", "Enter a valid birthdate."
        today = date.today()
        age = today.year - birthday.year - (
            (today.month, today.day) < (birthday.month, birthday.day)
        )
        if birthday > today:
            return "birthdate", "Birthdate cannot be in the future."
        if age < 18:
            return "birthdate", "You must be at least 18 years old to register."

        if not re.fullmatch(r"[A-Za-z0-9]+(?: [A-Za-z0-9]+)*", personal["street"]) or not (3 <= len(personal["street"]) <= 50):
            return "street", "Purok / Street must be 3–50 letters, digits, and single spaces."

        for key, label in (
            ("barangay", "Barangay"),
            ("city", "Municipality / City"),
            ("province", "Province"),
            ("country", "Country"),
        ):
            value = personal[key]
            if not (2 <= len(value) <= 50) or not re.fullmatch(r"[A-Za-z]+(?: [A-Za-z]+)*", value) or value != value.title():
                return key, f"{label} must be 2–50 letters in Title Case with single spaces."

        if not re.fullmatch(r"[0-9]{4}", personal["zip_code"]):
            return "zip_code", "ZIP Code must contain exactly 4 digits."

        # Database uses the parsed birth date, never an untrusted age input.
        personal["parsed_birthdate"] = birthday
        return None

    personal_issue = validate_personal()
    name_issue = None  # Component names are validated individually above.

    if personal_issue:
        reject(*personal_issue)
    elif name_issue:
        reject("first_name", name_issue)

    elif not valid_username(username):
        reject(
            "username",
            f"Username must be {MIN_USERNAME_LENGTH}-"
            f"{MAX_USERNAME_LENGTH} letters or digits "
            "and start with a letter."
        )

    elif not (
        3 <= len(email) <= 120
        and EMAIL_PATTERN.fullmatch(email)
    ):
        reject("email", "Please enter a valid email address.")

    elif not (
        MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        reject(
            "password",
            f"Password must be {MIN_PASSWORD_LENGTH}-"
            f"{MAX_PASSWORD_LENGTH} characters."
        )

    elif password_strength(password) == "Weak":
        reject(
            "password",
            "Weak passwords are not accepted. "
            "Use uppercase and lowercase letters, "
            "a number, and a symbol."
        )

    elif password != confirm:
        reject("confirm_password", "Passwords do not match.")

    elif security_answers is None:
        reject(
            "security_answer_1",
            "All three security questions need different selections "
            "and answers of 2-50 letters with single spaces only."
        )

    elif not accepted:
        reject(
            "accept_terms",
            "You must agree to the Privacy Notice to register."
        )

    elif User.query.filter_by(email=email).first():
        reject("email", "This email is already registered.")

    elif User.query.filter_by(username=username).first():
        reject("username", "This username is already taken.")

    elif not email_is_configured():
        reject(
            "email",
            "Email verification is unavailable. Check SMTP settings."
        )

    else:
        user = User(
            full_name=name,
            client_id_number=personal["client_id_number"],
            first_name=personal["first_name"],
            middle_name=personal["middle_name"] or None,
            family_name=personal["family_name"],
            name_extension=personal["name_extension"] or None,
            birthdate=personal["parsed_birthdate"],
            street=personal["street"],
            barangay=personal["barangay"],
            city=personal["city"],
            province=personal["province"],
            country=personal["country"],
            zip_code=personal["zip_code"],
            privacy_consented_at=now_utc(),
            username=username,
            email=email,
            password_hash=generate_password_hash(
                password
            ),
            role="client",
            email_verification_required=True,
            email_verified_at=None
        )

        try:
            db.session.add(user)
            db.session.flush()

            for number, answer in security_answers.items():
                db.session.add(
                    SecurityAnswer(
                        user_id=user.id,
                        question_number=number,
                        answer_hash=generate_password_hash(
                            answer
                        )
                    )
                )

            code = generate_otp()

            db.session.add(
                EmailOTP(
                    user_id=user.id,
                    purpose="register",
                    otp_hash=hash_otp(
                        user.id, "register", code
                    ),
                    expires_at=otp_expiration_time(),
                    failed_attempts=0,
                    is_resend=False
                )
            )

            audit_event(
                "ACCOUNT_REGISTERED",
                success=True,
                user=user
            )
            db.session.commit()

        except IntegrityError:
            db.session.rollback()
            reject(
                "email",
                "Email or username is already registered."
            )

        else:
            session[
                "pending_registration_verification"
            ] = user.id
            send_issued_code(
                user, "register", code
            )
            return redirect(url_for("verify_email"))

    return redirect(
        url_for("login", mode="register")
    )


# ==========================================================
# REGISTRATION EMAIL VERIFICATION
# ==========================================================

@app.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    if current_user.is_authenticated:
        return redirect(
            url_for(home_for(current_user))
        )

    user = registration_verification_user()

    if user is None:
        session.pop(
            "pending_registration_verification", None
        )
        flash(
            "Sign in to resume email verification.",
            "danger"
        )
        return redirect(url_for("login"))

    if request.method == "POST":
        code = (
            request.form.get("otp") or ""
        ).strip()

        if verify_submitted_otp(
            user, "register", code
        ):
            session.pop(
                "pending_registration_verification", None
            )
            flash(
                "Email verified successfully! "
                "You may now sign in.",
                "success"
            )
            return redirect(url_for("login"))

        return redirect(url_for("verify_email"))

    return render_template(
        "verify_email.html",
        resend_cooldown=cooldown_seconds(
            user.id, "register"
        )
    )


@app.route(
    "/resend-verification-code",
    methods=["POST"]
)
def resend_verification_code():
    user = registration_verification_user()

    if user is None:
        flash(
            "Sign in to resume email verification.",
            "danger"
        )
        return redirect(url_for("login"))

    status, code = issue_otp(
        user, "register", resend=True
    )

    if status == "sent":
        send_issued_code(user, "register", code)
    elif status == "wait":
        flash(
            "Wait for the resend countdown to finish.",
            "danger"
        )
    else:
        flash(
            "OTP resend limit reached. "
            "Try again after 15 minutes.",
            "danger"
        )

    return redirect(url_for("verify_email"))


# ==========================================================
# LOGIN OTP
# ==========================================================

@app.route("/verify-login", methods=["GET", "POST"])
def verify_login():
    if current_user.is_authenticated:
        return redirect(
            url_for(home_for(current_user))
        )

    user = pending_login_user()

    if user is None:
        flash(
            "Sign-in verification session ended. "
            "Sign in again.",
            "danger"
        )
        return redirect(url_for("login"))

    if request.method == "POST":
        code = (
            request.form.get("otp") or ""
        ).strip()

        if verify_submitted_otp(
            user, "login", code
        ):
            session.clear()
            login_user(
                user, remember=False, fresh=True
            )

            session["otp_authenticated_user_id"] = user.id
            session["authenticated_password_stamp"] = (
                password_fingerprint(user)
            )
            # Start the server-enforced idle timer at completed OTP login.
            session["atelier_last_active_at"] = int(
                now_utc().timestamp()
            )

            db.session.execute(
                db.delete(LoginGuard)
                .where(
                    LoginGuard.identity_hash
                    == guard_key(user.email)
                )
            )

            audit_commit(
                "LOGIN_SUCCESS",
                success=True,
                user=user,
                details="Password and login OTP verified"
            )

            flash(
                f"Welcome back, {user.full_name}!",
                "success"
            )

            return redirect(
                url_for(home_for(user))
            )

        return redirect(url_for("verify_login"))

    return render_template(
        "verify_login.html",
        resend_cooldown=cooldown_seconds(
            user.id, "login"
        )
    )


@app.route(
    "/resend-login-code",
    methods=["POST"]
)
def resend_login_code():
    user = pending_login_user()

    if user is None:
        flash(
            "Sign-in verification session ended. "
            "Sign in again.",
            "danger"
        )
        return redirect(url_for("login"))

    status, code = issue_otp(
        user, "login", resend=True
    )

    if status == "sent":
        send_issued_code(user, "login", code)
    elif status == "wait":
        flash(
            "Wait for the resend countdown "
            "before requesting a new code.",
            "danger"
        )
    else:
        flash(
            "OTP resend limit reached. "
            "Try again after 15 minutes.",
            "danger"
        )

    return redirect(url_for("verify_login"))


# ==========================================================
# FORGOT PASSWORD
# ==========================================================

@app.route(
    "/forgot-password",
    methods=["GET", "POST"]
)
def forgot_password():
    if request.method == "POST":
        email = (
            request.form.get("email") or ""
        ).strip().lower()

        if not (
            3 <= len(email) <= 120
            and EMAIL_PATTERN.fullmatch(email)
        ):
            flash(
                "Enter a valid email address.",
                "danger"
            )
            return redirect(
                url_for("forgot_password")
            )

        if not email_is_configured():
            flash(
                "Password recovery is temporarily unavailable.",
                "danger"
            )
            return redirect(
                url_for("forgot_password")
            )

        if current_user.is_authenticated:
            logout_user()

        clear_reset_flow()

        user = User.query.filter_by(
            email=email
        ).first()

        session["pending_reset_user_id"] = (
            user.id if user else 0
        )
        session["pending_reset_started"] = int(
            now_utc().timestamp()
        )

        if user:
            status, code = issue_otp(
                user, "reset"
            )

            if status == "sent":
                try:
                    send_otp_email(
                        user, "reset", code
                    )
                    audit_commit(
                        "OTP_EMAIL_SENT",
                        success=True,
                        user=user,
                        details="reset"
                    )
                except (
                    OSError, smtplib.SMTPException,
                    RuntimeError, ssl.SSLError
                ):
                    app.logger.exception(
                        "Password reset OTP email failed"
                    )
                    audit_commit(
                        "OTP_EMAIL_FAILED",
                        success=False,
                        user=user,
                        details="reset"
                    )

        audit_commit(
            "RESET_REQUESTED",
            success=True,
            user=user,
            email=email,
            details="password recovery initiated"
        )

        flash(
            "If an account exists, a six-digit "
            "reset code has been emailed. "
            "Check your inbox.",
            "success"
        )
        return redirect(
            url_for("verify_reset_otp")
        )

    return render_template("forgot_password.html")


# ==========================================================
# RESET OTP VERIFICATION
# ==========================================================

@app.route(
    "/verify-reset-otp",
    methods=["GET", "POST"]
)
def verify_reset_otp():
    active, user = pending_reset_state()

    if not active:
        flash(
            "Start a new password reset request.",
            "danger"
        )
        return redirect(
            url_for("forgot_password")
        )

    if request.method == "POST":
        code = (
            request.form.get("otp") or ""
        ).strip()

        if user and verify_submitted_otp(
            user, "reset", code
        ):
            session["reset_verified_user_id"] = user.id
            session["reset_verified_at"] = int(
                now_utc().timestamp()
            )
            session["reset_verified_password_stamp"] = (
                password_fingerprint(user)
            )
            session.pop("pending_reset_user_id", None)
            session.pop("pending_reset_started", None)
            return redirect(
                url_for("change_password")
            )

        if user is None:
            attempts = session.get(
                "fake_reset_attempts", 0
            )
            session["fake_reset_attempts"] = min(
                attempts + 1, OTP_MAX_ATTEMPTS
            )
            flash(
                "Incorrect or expired code. "
                "Request another code if needed.",
                "danger"
            )

        return redirect(
            url_for("verify_reset_otp")
        )

    return render_template(
        "verify_reset_otp.html",
        resend_cooldown=(
            cooldown_seconds(user.id, "reset")
            if user else 0
        )
    )


@app.route(
    "/resend-reset-code",
    methods=["POST"]
)
def resend_reset_code():
    active, user = pending_reset_state()

    if not active:
        flash(
            "Start a new password reset request.",
            "danger"
        )
        return redirect(
            url_for("forgot_password")
        )

    if user:
        status, code = issue_otp(
            user, "reset", resend=True
        )

        if status == "sent":
            try:
                send_otp_email(
                    user, "reset", code
                )
                audit_commit(
                    "OTP_EMAIL_SENT",
                    success=True,
                    user=user,
                    details="reset resend"
                )
            except (
                OSError, smtplib.SMTPException,
                RuntimeError, ssl.SSLError
            ):
                app.logger.exception(
                    "Password reset OTP resend failed"
                )
                audit_commit(
                    "OTP_EMAIL_FAILED",
                    success=False,
                    user=user,
                    details="reset resend"
                )
        elif status == "wait":
            flash(
                "Wait for the resend countdown to finish.",
                "danger"
            )
        elif status == "limit":
            flash(
                "Resend limit reached. "
                "Try again after 15 minutes.",
                "danger"
            )
    else:
        flash(
            "If the email is registered, "
            "a new code has been requested.",
            "success"
        )

    return redirect(
        url_for("verify_reset_otp")
    )


# ==========================================================
# CHANGE PASSWORD
# ==========================================================

@app.route(
    "/change-password",
    methods=["GET", "POST"]
)
def change_password():
    user = reset_authorized_user()

    if user is None:
        flash(
            "Verify a password-reset code "
            "before changing your password.",
            "danger"
        )
        return redirect(
            url_for("forgot_password")
        )

    if request.method == "POST":
        password = (
            request.form.get("password") or ""
        )
        confirm = (
            request.form.get("confirm_password") or ""
        )

        if not (
            MIN_PASSWORD_LENGTH
            <= len(password)
            <= MAX_PASSWORD_LENGTH
        ):
            flash(
                f"Password must be {MIN_PASSWORD_LENGTH}-"
                f"{MAX_PASSWORD_LENGTH} characters.",
                "danger"
            )
            return redirect(
                url_for("change_password")
            )

        if password_strength(password) == "Weak":
            flash(
                "Weak passwords are not accepted. "
                "Use uppercase and lowercase letters, "
                "a number, and a symbol.",
                "danger"
            )
            return redirect(
                url_for("change_password")
            )

        if password != confirm:
            flash("Mismatch Password.", "danger")
            return redirect(
                url_for("change_password")
            )

        db.session.execute(
            db.select(User)
            .where(User.id == user.id)
            .with_for_update()
            .execution_options(
                populate_existing=True
            )
        ).scalar_one()

        user = reset_authorized_user()

        if user is None:
            db.session.rollback()
            flash(
                "This reset is no longer valid. "
                "Start a new password reset.",
                "danger"
            )
            return redirect(
                url_for("forgot_password")
            )

        if is_recent_password(user, password):
            db.session.rollback()
            flash(
                "You cannot reuse a recent password.",
                "danger"
            )
            return redirect(
                url_for("change_password")
            )

        save_previous_password(user)

        user.password_hash = generate_password_hash(
            password
        )

        db.session.execute(
            db.update(EmailOTP)
            .where(
                EmailOTP.user_id == user.id,
                EmailOTP.used_at.is_(None),
                EmailOTP.invalidated_at.is_(None)
            )
            .values(invalidated_at=now_utc())
        )

        db.session.execute(
            db.delete(LoginGuard)
            .where(
                LoginGuard.identity_hash
                == guard_key(user.email)
            )
        )

        audit_event(
            "PASSWORD_CHANGED",
            success=True,
            user=user,
            details="reset OTP; password history checked"
        )
        db.session.commit()
        session.clear()

        try:
            send_password_changed_email(user)
        except (
            OSError, smtplib.SMTPException,
            RuntimeError, ssl.SSLError
        ):
            app.logger.exception(
                "Password changed, "
                "but notification email failed"
            )
        else:
            try:
                audit_commit(
                    "ALERT_EMAIL_SENT",
                    success=True,
                    user=user,
                    details="password change notification"
                )
            except Exception:
                db.session.rollback()
                app.logger.exception(
                    "Password change notification sent, "
                    "but audit logging failed"
                )

        flash(
            "Successfully Change Password. "
            "Sign in using your new password.",
            "success"
        )
        return redirect(url_for("login"))

    return render_template(
        "reset_password.html"
    )


# ==========================================================
# LEGACY RESET LINK
# ==========================================================

@app.route(
    "/reset-password/<token>",
    methods=["GET", "POST"]
)
def reset_password(token):
    flash(
        "Password reset links have been replaced "
        "with email verification codes.",
        "danger"
    )
    return redirect(
        url_for("forgot_password")
    )


# ==========================================================
# CLIENT DASHBOARD
# ==========================================================

@app.route("/dashboard/client")
@login_required
def client_dashboard():
    if current_user.role != "client":
        return redirect(
            url_for("admin_dashboard")
        )

    appointments = (
        Appointment.query
        .filter_by(user_id=current_user.id)
        .order_by(
            Appointment.date.asc(),
            Appointment.time.asc()
        )
        .all()
    )

    return render_template(
        "dashboard_client.html",
        appointments=appointments,
        services=SERVICES,
        today=studio_now().strftime("%Y-%m-%d"),
        now_ph_key=studio_now().strftime("%Y-%m-%d %H:%M")
    )


# ==========================================================
# APPOINTMENT BOOKING
# ==========================================================

@app.route("/book", methods=["POST"])
@login_required
def book_appointment():
    if current_user.role != "client":
        flash(
            "Only clients can book appointments.",
            "danger"
        )
        return redirect(
            url_for("admin_dashboard")
        )

    service = (
        request.form.get("service") or ""
    ).strip()
    date_str = (
        request.form.get("date") or ""
    ).strip()
    time_str = (
        request.form.get("time") or ""
    ).strip()
    notes = (
        request.form.get("notes") or ""
    ).strip()

    if service not in SERVICES:
        flash(
            "Select a valid service.",
            "danger"
        )
        return redirect(
            url_for("client_dashboard")
        )

    if len(notes) > 2000:
        flash(
            "Notes must be at most 2,000 characters.",
            "danger"
        )
        return redirect(
            url_for("client_dashboard")
        )

    try:
        booking = datetime.strptime(
            f"{date_str} {time_str}",
            "%Y-%m-%d %H:%M"
        )
    except ValueError:
        flash(
            "Enter a valid appointment date and time.",
            "danger"
        )
        return redirect(
            url_for("client_dashboard")
        )

    if booking <= studio_now():
        flash(
            "Choose a future appointment date and time.",
            "danger"
        )
        return redirect(
            url_for("client_dashboard")
        )

    appointment = Appointment(
        service=service,
        date=booking.strftime("%Y-%m-%d"),
        time=booking.strftime("%H:%M"),
        notes=notes or None,
        status="Confirmed",
        user_id=current_user.id
    )

    db.session.add(appointment)
    db.session.commit()

    flash(
        "Appointment booked successfully!",
        "success"
    )
    return redirect(
        url_for("client_dashboard")
    )


# ==========================================================
# CLIENT APPOINTMENT CANCELLATION
# ==========================================================

@app.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
def cancel_appointment(appointment_id):
    """Cancel one upcoming, confirmed appointment owned by this client."""
    if current_user.role != "client":
        flash("Only clients can cancel their own appointments.", "danger")
        return redirect(url_for("admin_dashboard"))

    # Lock the record until the status is committed; ownership is part
    # of the query so another client's appointment is never exposed.
    appointment = db.session.execute(
        db.select(Appointment)
        .where(
            Appointment.id == appointment_id,
            Appointment.user_id == current_user.id
        )
        .with_for_update()
    ).scalar_one_or_none()

    if appointment is None:
        db.session.rollback()
        flash("Appointment not found.", "danger")
        return redirect(url_for("client_dashboard"))

    if appointment.status != "Confirmed":
        db.session.rollback()
        flash("Only confirmed appointments can be cancelled.", "danger")
        return redirect(url_for("client_dashboard"))

    try:
        appointment_time = datetime.strptime(
            f"{appointment.date} {appointment.time}",
            "%Y-%m-%d %H:%M"
        )
    except ValueError:
        db.session.rollback()
        flash("This appointment cannot be cancelled online.", "danger")
        return redirect(url_for("client_dashboard"))

    if appointment_time <= studio_now():
        db.session.rollback()
        flash("Past or started appointments cannot be cancelled.", "danger")
        return redirect(url_for("client_dashboard"))

    appointment.status = "Cancelled"
    audit_event(
        "APPOINTMENT_CANCELLED",
        success=True,
        user=current_user._get_current_object(),
        details=f"appointment_id={appointment.id}"
    )
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Appointment cancellation failed")
        flash("Could not cancel this appointment. Please try again.", "danger")
        return redirect(url_for("client_dashboard"))

    flash("Your appointment has been cancelled.", "success")
    return redirect(url_for("client_dashboard"))


# ==========================================================
# ADMIN DASHBOARD
# ==========================================================

@app.route("/dashboard/admin")
@login_required
def admin_dashboard():
    if current_user.role != "admin":
        audit_commit(
            "ADMIN_ACCESS_DENIED",
            success=False,
            user=current_user._get_current_object(),
            details="admin dashboard"
        )
        return redirect(
            url_for("client_dashboard")
        )

    audit_commit(
        "ADMIN_VIEWED_DASHBOARD",
        success=True,
        user=current_user._get_current_object(),
        details="Admin dashboard opened"
    )

    appointments = (
        Appointment.query
        .order_by(
            Appointment.date.asc(),
            Appointment.time.asc()
        )
        .all()
    )

    now = studio_now().strftime(
        "%Y-%m-%d %H:%M"
    )

    stats = {
        "total": len(appointments),
        "upcoming": sum(
            1
            for appointment in appointments
            if (
                f"{appointment.date} {appointment.time}" >= now
                and appointment.status == "Confirmed"
            )
        ),
        "confirmed": sum(
            1
            for appointment in appointments
            if appointment.status == "Confirmed"
        ),
        "today": sum(
            1
            for appointment in appointments
            if appointment.date == now[:10]
            and appointment.status == "Confirmed"
        ),
        "clients": User.query.filter_by(
            role="client"
        ).count()
    }

    return render_template(
        "dashboard_admin.html",
        appointments=appointments,
        stats=stats
    )


# ==========================================================
# ADMIN SECURITY ACTIVITY
# ==========================================================

@app.route("/dashboard/admin/security")
@login_required
def admin_security_logs():
    if current_user.role != "admin":
        audit_commit(
            "ADMIN_ACCESS_DENIED",
            success=False,
            user=current_user._get_current_object(),
            details="security audit page"
        )
        flash("Access denied.", "danger")
        return redirect(
            url_for("client_dashboard")
        )

    audit_commit(
        "ADMIN_VIEWED_DASHBOARD",
        success=True,
        user=current_user._get_current_object(),
        details="Security activity dashboard opened"
    )

    events = db.session.scalars(
        db.select(SecurityAudit)
        .order_by(
            SecurityAudit.created_at.desc(),
            SecurityAudit.id.desc()
        )
        .limit(100)
    ).all()

    cutoff = now_utc() - timedelta(hours=24)

    def count_24h(*types):
        return (
            db.session.scalar(
                db.select(func.count(SecurityAudit.id))
                .where(
                    SecurityAudit.created_at >= cutoff,
                    SecurityAudit.event_type.in_(types)
                )
            ) or 0
        )

    stats = {
        "failed": count_24h("LOGIN_FAILED"),
        "account_locks": count_24h("ACCOUNT_LOCKED"),
        "ip_blocks": count_24h("IP_BLOCKED"),
        "otp_rejected": count_24h("OTP_FAILED"),
        "otp_verified": count_24h("OTP_VERIFIED")
    }

    return render_template(
        "security_logs.html",
        events=events,
        stats=stats
    )


# ==========================================================
# LOGOUT
# ==========================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit_commit(
        "LOGOUT",
        success=True,
        user=current_user._get_current_object()
    )

    logout_user()
    session.clear()

    flash(
        "You have signed out successfully.",
        "success"
    )
    return redirect(url_for("login"))


# ==========================================================
# DATABASE INITIALIZATION
# ==========================================================

@app.cli.command("init-db")
def init_db():
    db.create_all()
    click.echo(
        "Tables ready. Existing data was not deleted."
    )
    click.echo(
        "Password history and private note tables are ready."
    )


# ==========================================================
# ADMIN ACCOUNT CREATION
# ==========================================================

@app.cli.command("create-admin")
@click.option("--name", prompt="Admin full name")
@click.option("--email", prompt="Admin email")
@click.option("--username", prompt="Admin username")
@click.password_option()
def create_admin(name, email, username, password):
    name = name.strip()
    email = email.strip().lower()
    username = username.strip().lower()

    if not valid_full_name(name):
        raise click.ClickException(
            f"Name must be 2-{MAX_NAME_LENGTH} characters "
            "and use correctly capitalized words with letters "
            "and single spaces only."
        )

    if not valid_username(username):
        raise click.ClickException(
            f"Username must be {MIN_USERNAME_LENGTH}-"
            f"{MAX_USERNAME_LENGTH} letters and digits, "
            "starting with a letter."
        )

    if not (
        3 <= len(email) <= 120
        and EMAIL_PATTERN.fullmatch(email)
    ):
        raise click.ClickException(
            "Enter a valid email address."
        )

    if not (
        MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        raise click.ClickException(
            f"Password must be {MIN_PASSWORD_LENGTH}-"
            f"{MAX_PASSWORD_LENGTH} characters."
        )

    if password_strength(password) == "Weak":
        raise click.ClickException(
            "Weak passwords are not accepted. "
            "Use uppercase and lowercase letters, "
            "a number, and a symbol."
        )

    if User.query.filter_by(email=email).first():
        raise click.ClickException(
            "Email already registered."
        )

    if User.query.filter_by(username=username).first():
        raise click.ClickException(
            "Username already registered."
        )

    user = User(
        full_name=name,
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role="admin",
        email_verification_required=False
    )

    db.session.add(user)
    db.session.flush()

    audit_event(
        "ADMIN_CREATED",
        success=True,
        user=user,
        details="CLI create-admin"
    )
    db.session.commit()

    click.echo(
        "Admin account created successfully."
    )


# ==========================================================
# STEP 10 — SESSION TIMEOUT
# ==========================================================

from idle_timeout import install_idle_timeout

install_idle_timeout(
    app,
    audit_event=audit_event,
    database=db
)


# ==========================================================
# STEP 11 — SECURITY ALERT EMAILS
# ==========================================================

from security_alerts import install_security_alerts

audit_event = install_security_alerts(
    app,
    db,
    User,
    audit_event,
    smtp_send,
    email_is_configured
)


# ==========================================================
# STEP 12 — SECURITY QUESTIONS
# ==========================================================

from security_questions import (
    register_security_questions,
    collect_security_answers,
    QUESTIONS,
    normalize_answer
)

SecurityAnswer = register_security_questions(
    app,
    db,
    User,
    audit_event
)


# ==========================================================
# STEP 12B — PASSWORD RECOVERY
# ==========================================================

from security_recovery import enable_security_recovery

enable_security_recovery(
    app,
    db=db,
    User=User,
    SecurityAnswer=SecurityAnswer,
    questions=QUESTIONS,
    normalize_answer=normalize_answer,
    clear_reset_flow=clear_reset_flow,
    audit_event=audit_event,
    audit_commit=audit_commit,
    now_utc=now_utc,
    now_naive_utc=now_naive_utc,
    get_guard_for_update=get_guard_for_update,
    lock_seconds_left=lock_seconds_left,
    lockout_duration=lockout_duration,
    get_ip_guard_for_update=get_ip_guard_for_update,
    ip_lock_seconds_left=ip_lock_seconds_left,
    register_ip_failed_password=register_ip_failed_password,
    ip_block_message=ip_block_message,
    issue_otp=issue_otp,
    send_otp_email=send_otp_email,
    email_is_configured=email_is_configured,
    email_pattern=EMAIL_PATTERN,
    login_failure_window=LOGIN_FAILURE_WINDOW,
    challenge_max_age_seconds=CHALLENGE_MAX_AGE_SECONDS
)


# ==========================================================
# STEP 15A — REGISTRATION HONEYPOT
# ==========================================================

@app.before_request
def block_registration_honeypot():
    if request.method != "POST":
        return None

    if request.endpoint != "register":
        return None

    honeypot_value = (
        request.form.get("website") or ""
    ).strip()

    if not honeypot_value:
        return None

    audit_commit(
        "HONEYPOT_REJECTED",
        success=False,
        details="Registration honeypot triggered"
    )

    return redirect(
        url_for("login", mode="register"),
        code=303
    )


# ==========================================================
# STEP 13 — GOOGLE RECAPTCHA V2
# ==========================================================

from captcha_guard import install_captcha_guard

install_captcha_guard(
    app,
    audit_commit
)


# ==========================================================
# STEP 15B — AES-256 PRIVATE FITTING NOTES
# ==========================================================

from private_notes import install_private_notes

PrivateFittingNote = install_private_notes(
    app,
    db,
    audit_commit
)


# ==========================================================
# STEP 15D — SECURITY MONITORING DASHBOARD
# ==========================================================

from security_dashboard import install_security_dashboard

SecurityFlag = install_security_dashboard(
    app,
    db,
    SecurityAudit,
    LoginGuard,
    IPLoginGuard,
    audit_commit
)


# ==========================================================
# STEP 15F — FINAL SECURITY HARDENING
# ==========================================================

from security_hardening import install_security_hardening

install_security_hardening(
    app,
    db
)


# ==========================================================
# RUN ATELIER ON PORT 5001
# ==========================================================

if __name__ == "__main__":
    app.run(
        debug=False,
        port=5001
    )
