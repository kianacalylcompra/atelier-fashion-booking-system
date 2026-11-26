
"""
Atelier Fashion Booking System
Step 14 — Password Strength and Password History

Rules:
- Weak passwords are rejected.
- Medium and Strong passwords are accepted.
- Current password cannot be reused.
- Previous three password hashes are checked.
- Old password hashes are retained securely.
"""

import re

from datetime import timezone

from werkzeug.security import check_password_hash

from security_settings import (
    MIN_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH
)


def password_strength(password):
    """
    Return Weak, Medium or Strong.

    Medium:
      Valid length, uppercase, lowercase,
      digit and symbol.

    Strong:
      Same requirements, at least 12 characters.
    """

    if not isinstance(password, str):
        return "Weak"

    if not (
        MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    ):
        return "Weak"

    required = (
        re.search(r"[a-z]", password),
        re.search(r"[A-Z]", password),
        re.search(r"[0-9]", password),
        re.search(r"[^A-Za-z0-9]", password)
    )

    if not all(required):
        return "Weak"

    if len(password) >= 12:
        return "Strong"

    return "Medium"


def configure_password_history(db):
    """
    Register the password history table and
    return helper functions used by app.py.
    """

    class PasswordHistory(db.Model):

        __tablename__ = "password_history"

        id = db.Column(
            db.BigInteger,
            primary_key=True,
            autoincrement=True
        )

        user_id = db.Column(
            db.Integer,
            db.ForeignKey(
                "user.id",
                ondelete="CASCADE"
            ),
            nullable=False,
            index=True
        )

        password_hash = db.Column(
            db.String(255),
            nullable=False
        )

        created_at = db.Column(
            db.DateTime(timezone=True),
            nullable=False,
            server_default=db.func.current_timestamp()
        )

    def was_recent_password(user, candidate):
        """
        Compare the candidate against the current
        password and the three previous passwords.
        """

        if check_password_hash(
            user.password_hash,
            candidate
        ):
            return True

        previous_hashes = db.session.scalars(
            db.select(PasswordHistory.password_hash)
            .where(
                PasswordHistory.user_id == user.id
            )
            .order_by(
                PasswordHistory.id.desc()
            )
            .limit(3)
        ).all()

        for old_hash in previous_hashes:

            if check_password_hash(
                old_hash,
                candidate
            ):
                return True

        return False

    def remember_previous_password(user):
        """
        Save the outgoing password hash before
        replacing it with the new password hash.

        Keep only the three most recent
        previous password hashes.
        """

        db.session.add(
            PasswordHistory(
                user_id=user.id,
                password_hash=user.password_hash
            )
        )

        db.session.flush()

        old_ids = db.session.scalars(
            db.select(PasswordHistory.id)
            .where(
                PasswordHistory.user_id == user.id
            )
            .order_by(
                PasswordHistory.id.desc()
            )
            .offset(3)
        ).all()

        if old_ids:

            db.session.execute(
                db.delete(PasswordHistory)
                .where(
                    PasswordHistory.id.in_(old_ids)
                )
            )

    return (
        PasswordHistory,
        was_recent_password,
        remember_previous_password
    )
