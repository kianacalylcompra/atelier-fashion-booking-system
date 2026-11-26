
"""
Atelier Fashion Booking System
Step 13 — Google reCAPTCHA v2

Server-side protection for:
- Sign In
- Create Account
- Forgot Password

CAPTCHA failures are audited separately.
They do not increase password failure counters.
"""

import json
import os
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from flask import flash, redirect, request, url_for


SITE_VERIFY_URL = (
    "https://www.google.com/recaptcha/api/siteverify"
)

PROTECTED_ENDPOINTS = {
    "login",
    "register",
    "forgot_password",
}


def install_captcha_guard(app, audit_commit):
    """Attach CAPTCHA verification to existing Flask routes."""

    site_key = (
        os.getenv("RECAPTCHA_SITE_KEY") or ""
    ).strip()

    secret_key = (
        os.getenv("RECAPTCHA_SECRET_KEY") or ""
    ).strip()

    allowed_hostnames = {
        name.strip().lower()
        for name in os.getenv(
            "RECAPTCHA_ALLOWED_HOSTNAMES",
            "localhost,127.0.0.1"
        ).split(",")
        if name.strip()
    }

    @app.context_processor
    def provide_recaptcha_key():
        return {
            "recaptcha_site_key": site_key
        }

    def verify_captcha():
        """Verify the submitted token directly with Google."""

        if not site_key or not secret_key:
            app.logger.error(
                "reCAPTCHA keys are missing from .env."
            )
            return False

        token = (
            request.form.get("g-recaptcha-response") or ""
        ).strip()

        # No token, or an unexpectedly large token,
        # must never allow the protected action.

        if not token or len(token) > 4096:
            return False

        payload = urlencode({
            "secret": secret_key,
            "response": token,
        }).encode("utf-8")

        verification_request = Request(
            SITE_VERIFY_URL,
            data=payload,
            method="POST",
            headers={
                "Content-Type": (
                    "application/x-www-form-urlencoded"
                )
            }
        )

        try:
            with urlopen(
                verification_request,
                timeout=6
            ) as response:

                result = json.load(response)

        except (
            URLError,
            OSError,
            TimeoutError,
            ValueError
        ):
            app.logger.exception(
                "Server-side reCAPTCHA verification failed."
            )

            return False

        if result.get("success") is not True:
            app.logger.warning(
                "reCAPTCHA token rejected: %s",
                result.get("error-codes", [])
            )

            return False

        verified_hostname = (
            result.get("hostname") or ""
        ).strip().lower()

        # Independently verify the hostname returned
        # by Google's SiteVerify endpoint.
        #
        # For production, replace the localhost entries
        # in .env with your real website hostname.

        if verified_hostname not in allowed_hostnames:
            app.logger.warning(
                "Unexpected reCAPTCHA hostname."
            )
            return False

        return True

    @app.before_request
    def enforce_captcha():

        if request.method != "POST":
            return None

        if request.endpoint not in PROTECTED_ENDPOINTS:
            return None

        if verify_captcha():
            return None

        # Record the rejection without storing CAPTCHA
        # tokens, passwords or security-question answers.

        email = (
            request.form.get("email") or ""
        ).strip().lower()[:120]

        audit_commit(
            "CAPTCHA_REJECTED",
            success=False,
            email=email or None,
            details=(
                f"form={request.endpoint}"
            )
        )

        if not site_key or not secret_key:
            flash(
                "CAPTCHA is not configured. "
                "Please contact the administrator.",
                "danger"
            )
        else:
            flash(
                "Please complete the CAPTCHA verification "
                "and try again.",
                "danger"
            )

        if request.endpoint == "register":
            return redirect(
                url_for("login", mode="register")
            )

        if request.endpoint == "forgot_password":
            return redirect(
                url_for("forgot_password")
            )

        return redirect(
            url_for("login")
        )
