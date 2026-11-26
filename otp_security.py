
# ==========================================
# ATELIER FASHION BOOKING SYSTEM
# IT 107 - EMAIL OTP SECURITY
# ==========================================

import os
import hmac
import hashlib
import secrets

from pathlib import Path
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

from security_settings import (
    OTP_LENGTH,
    OTP_EXPIRY_MINUTES,
    OTP_MAX_ATTEMPTS,
    OTP_RESEND_COOLDOWN_SECONDS,
    OTP_MAX_RESENDS,
    OTP_RESEND_WINDOW_MINUTES
)


# ==========================================
# ENVIRONMENT CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is missing from your .env file."
    )


# ==========================================
# SUPPORTED OTP PURPOSES
# ==========================================

OTP_PURPOSES = {
    "register",
    "login",
    "reset"
}


# ==========================================
# GENERATE SIX-DIGIT OTP
# ==========================================

def generate_otp():

    """
    Generate a cryptographically secure,
    six-digit one-time password.
    """

    maximum = 10 ** OTP_LENGTH

    number = secrets.randbelow(maximum)

    return str(number).zfill(OTP_LENGTH)


# ==========================================
# HASH OTP BEFORE DATABASE STORAGE
# ==========================================

def hash_otp(user_id, purpose, otp):

    """
    Create a keyed SHA-256 hash.

    The OTP itself must never be stored
    as plain text in PostgreSQL.
    """

    if purpose not in OTP_PURPOSES:
        raise ValueError("Invalid OTP purpose.")

    message = f"{user_id}:{purpose}:{otp}"

    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


# ==========================================
# VERIFY OTP
# ==========================================

def verify_otp(user_id, purpose, entered_otp, stored_hash):

    """
    Compare the entered OTP with
    the hash stored in PostgreSQL.
    """

    if purpose not in OTP_PURPOSES:
        return False

    if not isinstance(entered_otp, str):
        return False

    if not isinstance(stored_hash, str):
        return False

    if not (
        len(entered_otp) == OTP_LENGTH
        and entered_otp.isascii()
        and entered_otp.isdigit()
    ):
        return False

    expected_hash = hash_otp(
        user_id,
        purpose,
        entered_otp
    )

    return hmac.compare_digest(
        expected_hash,
        stored_hash
    )


# ==========================================
# OTP EXPIRATION
# ==========================================

def otp_expiration_time():

    """
    Return the expiry timestamp in UTC.
    """

    return datetime.now(timezone.utc) + timedelta(
        minutes=OTP_EXPIRY_MINUTES
    )


# ==========================================
# CHECK EXPIRATION
# ==========================================

def is_otp_expired(expires_at):

    """
    Return True when an OTP
    has expired.
    """

    if expires_at is None:
        return True

    if expires_at.tzinfo is None:
        raise ValueError(
            "OTP expiration must use a timezone-aware timestamp."
        )

    now = datetime.now(timezone.utc)

    return now >= expires_at.astimezone(timezone.utc)


# ==========================================
# OTP SETTINGS SUMMARY
# ==========================================

def show_otp_settings():

    print("\nATELIER OTP SECURITY")

    print("=" * 35)

    print(f"OTP length: {OTP_LENGTH} digits")

    print(
        f"OTP expiration: "
        f"{OTP_EXPIRY_MINUTES} minutes"
    )

    print(
        f"Maximum incorrect attempts: "
        f"{OTP_MAX_ATTEMPTS}"
    )

    print(
        f"Resend cooldown: "
        f"{OTP_RESEND_COOLDOWN_SECONDS} seconds"
    )

    print(
        f"Maximum resends: "
        f"{OTP_MAX_RESENDS}"
    )

    print(
        f"Resend window: "
        f"{OTP_RESEND_WINDOW_MINUTES} minutes"
    )

    print("\nOTP security module loaded successfully!")


if __name__ == "__main__":
    show_otp_settings()
