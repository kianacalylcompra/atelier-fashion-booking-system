
"""
ATELIER FASHION BOOKING SYSTEM
STEP 15F — FINAL SECURITY HARDENING

Provides:
- Private error logging
- Generic server error messages
- Security response headers
- Cache protection
- Secure cookie settings
"""

import logging

from pathlib import Path
from logging.handlers import RotatingFileHandler

from flask import Response, request


def install_security_hardening(app, db):

    # ======================================================
    # PRIVATE ERROR LOGGING
    # ======================================================

    log_dir = Path(app.root_path) / "logs"

    log_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    log_file = (
        log_dir / "atelier_errors.log"
    ).resolve()

    if app.static_folder:

        static_dir = Path(
            app.static_folder
        ).resolve()

        if (
            static_dir == log_file.parent
            or static_dir in log_file.parents
        ):

            raise RuntimeError(
                "Security logs cannot be stored "
                "inside the static directory."
            )

    existing_handler = any(
        isinstance(handler, RotatingFileHandler)
        and Path(
            handler.baseFilename
        ).resolve() == log_file
        for handler in app.logger.handlers
    )

    if not existing_handler:

        handler = RotatingFileHandler(
            str(log_file),
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8"
        )

        handler.setLevel(
            logging.ERROR
        )

        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | "
                "%(levelname)s | "
                "%(name)s | "
                "%(message)s"
            )
        )

        app.logger.addHandler(
            handler
        )

    # ======================================================
    # SECURE COOKIE SETTINGS
    # ======================================================

    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax"
    )

    # SESSION_COOKIE_SECURE remains controlled
    # by COOKIE_SECURE in the existing app.py.
    #
    # Local HTTP: false
    # Production HTTPS: true

    # ======================================================
    # HTTP SECURITY HEADERS
    # ======================================================

    @app.after_request
    def final_security_headers(response):

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "Referrer-Policy"
        ] = "no-referrer"

        response.headers[
            "Permissions-Policy"
        ] = (
            "camera=(), "
            "microphone=(), "
            "geolocation=()"
        )

        if request.endpoint != "static":

            response.headers[
                "Cache-Control"
            ] = "no-store, private"

            response.headers[
                "Pragma"
            ] = "no-cache"

            response.headers[
                "Expires"
            ] = "0"

        return response

    # ======================================================
    # SAFE SERVER ERROR HANDLING
    # ======================================================

    @app.errorhandler(500)
    def internal_server_error(error):

        try:

            db.session.rollback()

        except Exception:

            app.logger.error(
                "Database rollback failed."
            )

        original_error = getattr(
            error,
            "original_exception",
            None
        )

        endpoint_name = (
            request.endpoint or "unknown"
        )

        if original_error is not None:

            app.logger.error(
                "Unhandled exception in endpoint %s",
                endpoint_name,
                exc_info=(
                    type(original_error),
                    original_error,
                    original_error.__traceback__
                )
            )

        else:

            app.logger.error(
                "Server error in endpoint %s",
                endpoint_name
            )

        return Response(
            "An unexpected error occurred. "
            "Please try again later.",
            status=500,
            mimetype="text/plain"
        )

    return log_file
