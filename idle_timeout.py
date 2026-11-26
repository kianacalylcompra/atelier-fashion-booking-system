
"""Server-enforced 10-second absolute session timeout for Atelier.

Temporary test configuration:
- Session duration: 10 seconds after successful login OTP
- Warning: final 5 seconds
- User activity and background requests do not extend the session
"""

import re
import time

from flask import (
    flash,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)
from flask_login import current_user, logout_user
from flask_wtf.csrf import generate_csrf


# TEMPORARY TEST SETTINGS
SESSION_SECONDS = 10
WARNING_SECONDS = 5

STATUS_ENDPOINT = "atelier_idle_status"
STAY_ENDPOINT = "atelier_idle_stay"

JSON_ENDPOINTS = {
    STATUS_ENDPOINT,
    STAY_ENDPOINT,
    "admin_security_data",
}


def install_idle_timeout(app, audit_event=None, database=None):
    """Register the server-enforced absolute timeout."""

    @app.before_request
    def atelier_enforce_idle_timeout():

        if not current_user.is_authenticated:
            return None

        now = int(time.time())

        # app.py already initializes this immediately after
        # successful password + login OTP verification.
        started = session.get("atelier_last_active_at")

        if not isinstance(started, int):
            # Compatibility with sessions created before
            # the timeout feature was installed.
            started = now
            session["atelier_last_active_at"] = started

        # IMPORTANT:
        # This timestamp must never be refreshed by
        # ordinary user activity or background requests.
        elapsed = now - started

        if elapsed >= SESSION_SECONDS:

            user = current_user._get_current_object()

            if audit_event is not None and database is not None:
                try:
                    audit_event(
                        "SESSION_EXPIRED",
                        success=False,
                        user=user,
                        details="10-second absolute session timeout",
                    )
                    database.session.commit()

                except Exception:
                    database.session.rollback()
                    app.logger.exception(
                        "Could not record session expiration"
                    )

            logout_user()
            session.clear()

            if request.endpoint in JSON_ENDPOINTS:
                answer = jsonify(
                    authenticated=False,
                    remaining=0,
                    expired=True,
                )
                answer.headers["Cache-Control"] = "no-store"
                return answer, 401

            flash(
                "Your 10-second test session has expired. "
                "Please sign in again.",
                "danger",
            )

            return redirect(url_for("login"))

        return None

    @app.route(
        "/session-idle/status",
        methods=["GET"],
        endpoint=STATUS_ENDPOINT,
    )
    def atelier_idle_status():

        if not current_user.is_authenticated:
            answer = jsonify(
                authenticated=False,
                remaining=0,
                expired=True,
            )
            answer.headers["Cache-Control"] = "no-store"
            return answer, 401

        now = int(time.time())

        started = session.get("atelier_last_active_at")

        if not isinstance(started, int):
            started = now
            session["atelier_last_active_at"] = started

        remaining = max(
            0,
            SESSION_SECONDS - (now - started),
        )

        answer = jsonify(
            authenticated=True,
            remaining=remaining,
            warning_seconds=WARNING_SECONDS,
            csrf_token=generate_csrf(),
            extendable=False,
        )

        answer.headers["Cache-Control"] = "no-store"
        return answer

    @app.route(
        "/session-idle/stay",
        methods=["POST"],
        endpoint=STAY_ENDPOINT,
    )
    def atelier_idle_stay():

        if not current_user.is_authenticated:
            answer = jsonify(
                authenticated=False,
                remaining=0,
                expired=True,
            )
            answer.headers["Cache-Control"] = "no-store"
            return answer, 401

        # Absolute timeout: do not reset login time.
        now = int(time.time())
        started = session.get("atelier_last_active_at", now)

        remaining = max(
            0,
            SESSION_SECONDS - (now - started),
        )

        answer = jsonify(
            authenticated=True,
            remaining=remaining,
            extended=False,
            extendable=False,
            message=(
                "This is a fixed 10-second session. "
                "Please sign in again when it expires."
            ),
        )

        answer.headers["Cache-Control"] = "no-store"
        return answer, 200

    @app.after_request
    def atelier_add_idle_warning(response):

        pages = {
            "admin_dashboard",
            "client_dashboard",
            "admin_security_logs",
        }

        if (
            request.method != "GET"
            or request.endpoint not in pages
            or response.status_code != 200
            or response.mimetype != "text/html"
            or not current_user.is_authenticated
        ):
            return response

        html = response.get_data(as_text=True)

        if (
            "</body>" not in html.lower()
            or 'src="/static/idle_timeout.js"' in html
        ):
            return response

        script = (
            '<script defer src="'
            + url_for("static", filename="idle_timeout.js")
            + '"></script>'
        )

        html = re.sub(
            r"</body\s*>",
            lambda _: script + "</body>",
            html,
            count=1,
            flags=re.I,
        )

        response.set_data(html)
        response.headers["Cache-Control"] = "no-store"

        return response
